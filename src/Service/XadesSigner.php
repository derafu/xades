<?php

declare(strict_types=1);

/**
 * Derafu: XAdES - Library for XAdES electronic signatures.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\Xades\Service;

use Derafu\Array\ArrayReader;
use Derafu\Certificate\Contract\CertificateInterface;
use Derafu\Config\Contract\OptionsInterface;
use Derafu\Date\Service\SystemClock;
use Derafu\Signature\Contract\SignatureGeneratorInterface;
use Derafu\Xades\Contract\VersionRegistryInterface;
use Derafu\Xades\Contract\XadesSignerInterface;
use Derafu\Xades\Exception\XadesException;
use Derafu\Xades\Support\QualifyingPropertiesBuilder;
use Derafu\Xades\Support\XadesOptions;
use Derafu\Xml\Contract\XmlDocumentInterface;
use Psr\Clock\ClockInterface;

/**
 * Class that signs with XAdES: the properties that XAdES defines are written in
 * an `Object` of the signature, and the signature signs them with a reference
 * to them.
 *
 * The signature is made by `derafu/signature`: this class gives it the `Id` of
 * the signature, the `Object` and the reference.
 */
final class XadesSigner implements XadesSignerInterface
{
    private const string DEFAULT_SIGNATURE_ID = 'xades-signature-1';

    private readonly QualifyingPropertiesBuilder $builder;

    public function __construct(
        private readonly SignatureGeneratorInterface $generator,
        private readonly VersionRegistryInterface $versions = new VersionRegistry(),
        ClockInterface $clock = new SystemClock(),
    ) {
        $this->builder = new QualifyingPropertiesBuilder($clock);
    }

    /**
     * {@inheritDoc}
     */
    public function options(CertificateInterface $certificate, array|OptionsInterface $options = []): array
    {
        return $this->make($certificate, XadesOptions::resolve($options, $this->versions));
    }

    /**
     * {@inheritDoc}
     */
    public function sign(
        XmlDocumentInterface|string $xml,
        CertificateInterface $certificate,
        array|OptionsInterface $options = []
    ): string {
        $settings = XadesOptions::resolve($options, $this->versions);
        $xades = $this->make($certificate, $settings);

        $signature = $settings->signature;
        $given = $signature['signature_id'] ?? null;
        if ($given !== null && $given !== $xades['signature_id']) {
            throw new XadesException(
                'The "signature_id" of the options of the signature is not the Id of the signature that the XAdES properties are of: use the "signature_id" of the options.'
            );
        }

        // The references of the signature are a list, with the one to the
        // properties at the end.
        $references = $signature['references'] ?? null;
        if ($references === null) {
            $reference = $signature['reference'] ?? null;
            $references = [['uri' => is_string($reference) && $reference !== '' ? '#' . ltrim($reference, '#') : '']];
        }
        unset($signature['reference']);
        $this->assertObjectReferences($settings, is_array($references) ? $references : []);
        $objects = $signature['objects'] ?? [];

        $options = [
            ...$signature + $this->defaults($certificate) + ['include_certificate_chain' => $settings->certificateChain],
            'signature_id' => $xades['signature_id'],
            'objects' => [...(is_array($objects) ? $objects : []), ...$xades['objects']],
            'references' => [...(is_array($references) ? $references : []), ...$xades['references']],
        ];

        return $this->generator->signXml($xml, $certificate, $options);
    }

    /**
     * Checks that the data objects that the properties are about are references
     * of the signature, with the `Id` that the properties say.
     *
     * @param array<array-key, mixed> $references The references of the
     * signature.
     * @throws XadesException If a data object is not one of them.
     */
    private function assertObjectReferences(XadesOptions $settings, array $references): void
    {
        $ids = [];
        foreach ($references as $reference) {
            $id = is_array($reference) ? ($reference['id'] ?? null) : null;
            if (is_string($id)) {
                $ids[] = '#' . $id;
            }
        }

        $objects = [];
        foreach ($settings->dataObjectFormats as $format) {
            $objects[] = ['DataObjectFormat', $format->objectReference];
        }
        foreach ($settings->commitments as $commitment) {
            foreach ($commitment->objectReferences as $reference) {
                $objects[] = ['CommitmentTypeIndication', $reference];
            }
        }
        foreach ($objects as [$element, $reference]) {
            if (!in_array($reference, $ids, true)) {
                throw new XadesException([
                    'The ObjectReference "{reference}" of a {element} is not the Id of a reference of the signature: give the reference with that "id" in the "references" of the signature.',
                    'reference' => $reference,
                    'element' => $element,
                ]);
            }
        }
    }

    /**
     * Makes the options of the signature.
     *
     * @return array{signature_id: string, objects: list<array{xml: string}>, references: list<array<string, mixed>>}
     */
    private function make(CertificateInterface $certificate, XadesOptions $settings): array
    {
        $version = $this->versions->get($settings->version);
        $signatureId = $settings->signatureId ?? self::DEFAULT_SIGNATURE_ID;
        $signedPropertiesId = $settings->signedPropertiesId ?? $signatureId . '-signed-properties';

        return [
            'signature_id' => $signatureId,
            'objects' => [['xml' => $this->builder->build($version, $certificate, $settings, $signatureId, $signedPropertiesId)]],
            'references' => [[
                'uri' => '#' . $signedPropertiesId,
                'type' => QualifyingPropertiesBuilder::SIGNED_PROPERTIES_TYPE,
                'transforms' => ['c14n'],
            ]],
        ];
    }

    /**
     * Gives the options of the signature that are chosen when they are not
     * given.
     *
     * @return array<string, mixed>
     */
    private function defaults(CertificateInterface $certificate): array
    {
        $type = ArrayReader::fromArray($certificate->getPublicKeyDetails())->getInt('type', OPENSSL_KEYTYPE_RSA);

        return [
            'signature_prefix' => 'ds',
            'digest_algorithm' => 'sha256',
            'signature_algorithm' => match ($type) {
                OPENSSL_KEYTYPE_EC => 'ecdsa-sha256',
                OPENSSL_KEYTYPE_DSA => 'dsa-sha256',
                default => 'rsa-sha256',
            },
        ];
    }
}
