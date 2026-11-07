<?php

declare(strict_types=1);

/**
 * Derafu: XAdES - Library for XAdES electronic signatures.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\Xades\Support;

use DateTimeZone;
use Derafu\Certificate\Contract\CertificateInterface;
use Derafu\Signature\Support\Algorithms;
use Derafu\Xades\Contract\VersionInterface;
use Derafu\Xades\Property\CommitmentType;
use Derafu\Xades\Property\DataObjectFormat;
use Derafu\Xades\Property\ObjectIdentifier;
use Derafu\Xades\Property\PolicyQualifier;
use Derafu\Xades\Property\SignaturePolicy;
use DOMElement;
use Psr\Clock\ClockInterface;

/**
 * Writes the `QualifyingProperties` of a signature: the properties that XAdES
 * adds to it, and that the signature signs.
 */
final class QualifyingPropertiesBuilder
{
    /**
     * The `Type` of the reference of the signature to the signed properties.
     */
    public const string SIGNED_PROPERTIES_TYPE = 'http://uri.etsi.org/01903#SignedProperties';

    public function __construct(private readonly ClockInterface $clock)
    {
    }

    /**
     * Writes the properties.
     *
     * @param VersionInterface $version The version of XAdES.
     * @param CertificateInterface $certificate The certificate of the signer.
     * @param XadesOptions $options The options of the properties.
     * @param string $signatureId The `Id` of the signature that the properties
     * are of.
     * @param string $signedPropertiesId The `Id` of the signed properties.
     * @return string The XML of the `QualifyingProperties`, that declares the
     * prefixes that it uses.
     */
    public function build(
        VersionInterface $version,
        CertificateInterface $certificate,
        XadesOptions $options,
        string $signatureId,
        string $signedPropertiesId
    ): string {
        $writer = new XmlWriter($version->getNamespace());

        $signatureProperties = [
            $writer->element('SigningTime', [], ($options->signingTime ?? $this->clock->now())
                ->setTimezone(new DateTimeZone('UTC'))
                ->format('Y-m-d\TH:i:s\Z')),
            $version->writeSigningCertificate(
                $writer,
                $certificate,
                $options->certificateDigestAlgorithm,
                $options->certificateChain
            ),
        ];
        if ($options->signaturePolicy !== null) {
            $signatureProperties[] = $this->writePolicy($writer, $options->signaturePolicy);
        }
        if ($options->productionPlace !== null) {
            $signatureProperties[] = $version->writeProductionPlace($writer, $options->productionPlace);
        }
        if ($options->signerRole !== null) {
            $signatureProperties[] = $version->writeSignerRole($writer, $options->signerRole);
        }

        $signedProperties = [$writer->element('SignedSignatureProperties', [], $signatureProperties)];
        $dataObjectProperties = [
            ...array_map(fn (DataObjectFormat $format): DOMElement => $this->writeFormat($writer, $format), $options->dataObjectFormats),
            ...array_map(fn (CommitmentType $commitment): DOMElement => $this->writeCommitment($writer, $commitment), $options->commitments),
        ];
        if ($dataObjectProperties !== []) {
            $signedProperties[] = $writer->element('SignedDataObjectProperties', [], $dataObjectProperties);
        }

        return $writer->save($writer->root(
            'QualifyingProperties',
            ['Target' => '#' . $signatureId, 'Id' => $options->qualifyingPropertiesId],
            [$writer->element('SignedProperties', ['Id' => $signedPropertiesId], $signedProperties)]
        ));
    }

    /**
     * Writes the policy of the signature.
     */
    private function writePolicy(XmlWriter $writer, SignaturePolicy $policy): DOMElement
    {
        if ($policy->identifier === null) {
            return $writer->element('SignaturePolicyIdentifier', [], [$writer->element('SignaturePolicyImplied')]);
        }

        $items = [$this->writeIdentifier($writer, 'SigPolicyId', $policy->identifier)];
        if ($policy->transforms !== []) {
            $items[] = $writer->ds('Transforms', [], array_map(
                fn (string $algorithm): DOMElement => $writer->ds('Transform', ['Algorithm' => $algorithm]),
                $policy->transforms
            ));
        }
        $items[] = $writer->element('SigPolicyHash', [], $writer->digest(Algorithms::DIGESTS[$policy->digestAlgorithm]['uri'], $policy->digest));
        if ($policy->qualifiers !== []) {
            $items[] = $writer->element('SigPolicyQualifiers', [], array_map(
                fn (PolicyQualifier $qualifier): DOMElement => $writer->element('SigPolicyQualifier', [], [$this->writeQualifier($writer, $qualifier)]),
                $policy->qualifiers
            ));
        }

        return $writer->element('SignaturePolicyIdentifier', [], [$writer->element('SignaturePolicyId', [], $items)]);
    }

    /**
     * Writes a qualifier of the policy.
     */
    private function writeQualifier(XmlWriter $writer, PolicyQualifier $qualifier): DOMElement
    {
        if ($qualifier->notice === null) {
            return $writer->element('SPURI', [], (string) $qualifier->uri);
        }

        $notice = $qualifier->notice;
        $items = [];
        if ($notice->organization !== null) {
            $items[] = $writer->element('NoticeRef', [], [
                $writer->element('Organization', [], $notice->organization),
                $writer->element('NoticeNumbers', [], array_map(
                    fn (int $number): DOMElement => $writer->element('int', [], (string) $number),
                    $notice->numbers
                )),
            ]);
        }
        if ($notice->text !== null) {
            $items[] = $writer->element('ExplicitText', [], $notice->text);
        }

        return $writer->element('SPUserNotice', [], $items);
    }

    /**
     * Writes the format of a data object.
     */
    private function writeFormat(XmlWriter $writer, DataObjectFormat $format): DOMElement
    {
        $items = [];
        if ($format->description !== null) {
            $items[] = $writer->element('Description', [], $format->description);
        }
        if ($format->objectIdentifier !== null) {
            $items[] = $this->writeIdentifier($writer, 'ObjectIdentifier', $format->objectIdentifier);
        }
        if ($format->mimeType !== null) {
            $items[] = $writer->element('MimeType', [], $format->mimeType);
        }
        if ($format->encoding !== null) {
            $items[] = $writer->element('Encoding', [], $format->encoding);
        }

        return $writer->element('DataObjectFormat', ['ObjectReference' => $format->objectReference], $items);
    }

    /**
     * Writes a commitment of the signer.
     */
    private function writeCommitment(XmlWriter $writer, CommitmentType $commitment): DOMElement
    {
        $items = [$this->writeIdentifier($writer, 'CommitmentTypeId', $commitment->type)];
        if ($commitment->objectReferences === []) {
            $items[] = $writer->element('AllSignedDataObjects');
        }
        foreach ($commitment->objectReferences as $reference) {
            $items[] = $writer->element('ObjectReference', [], $reference);
        }
        if ($commitment->qualifiers !== []) {
            $items[] = $writer->element('CommitmentTypeQualifiers', [], array_map(
                fn ($qualifier): DOMElement => $writer->element('CommitmentTypeQualifier', [], $writer->content($qualifier)),
                $commitment->qualifiers
            ));
        }

        return $writer->element('CommitmentTypeIndication', [], $items);
    }

    /**
     * Writes an identifier of an object, in an element of its name.
     */
    private function writeIdentifier(XmlWriter $writer, string $name, ObjectIdentifier $identifier): DOMElement
    {
        $items = [$writer->element('Identifier', ['Qualifier' => $identifier->qualifier], $identifier->identifier)];
        if ($identifier->description !== null) {
            $items[] = $writer->element('Description', [], $identifier->description);
        }
        if ($identifier->documentationReferences !== []) {
            $items[] = $writer->element('DocumentationReferences', [], array_map(
                fn (string $reference): DOMElement => $writer->element('DocumentationReference', [], $reference),
                $identifier->documentationReferences
            ));
        }

        return $writer->element($name, [], $items);
    }
}
