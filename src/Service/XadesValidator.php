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

use Derafu\Certificate\Certificate;
use Derafu\Certificate\Exception\CertificateException;
use Derafu\Config\Contract\OptionsInterface;
use Derafu\Date\Exception\DateException;
use Derafu\Date\Service\DateParser;
use Derafu\Signature\Contract\SignatureValidatorInterface;
use Derafu\Signature\Support\SignatureElements;
use Derafu\Xades\Contract\VersionRegistryInterface;
use Derafu\Xades\Contract\XadesValidatorInterface;
use Derafu\Xades\Exception\XadesException;
use Derafu\Xades\Support\Dom;
use Derafu\Xades\Support\QualifyingPropertiesBuilder;
use Derafu\Xades\Support\XadesReport;
use Derafu\Xades\Support\XmlWriter;
use Derafu\Xades\Version\AbstractVersion;
use Derafu\Xml\Contract\XmlDocumentInterface;
use Derafu\Xml\XmlDocument;
use DOMDocument;
use DOMElement;
use LibXMLError;

/**
 * Class that validates XAdES signatures: the signatures are validated by
 * `derafu/signature`, and the properties of each one are checked against what
 * XAdES requires of them.
 *
 * What it does not check: the signature policy (its hash is not compared with
 * its document, that is not in the signature), the roles of the signer, and
 * the levels above B-B (time-stamps and the data of revocation).
 */
final class XadesValidator implements XadesValidatorInterface
{
    private const string XSD_DATE_TIME = '/^-?\d{4,}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?$/';

    public function __construct(
        private readonly SignatureValidatorInterface $validator,
        private readonly VersionRegistryInterface $versions = new VersionRegistry(),
        private readonly bool $checkSchema = true,
    ) {
    }

    /**
     * {@inheritDoc}
     */
    public function validate(XmlDocumentInterface|string $xml, array|OptionsInterface $options = []): XadesReport
    {
        $text = $xml instanceof XmlDocumentInterface ? $xml->saveXml() : $xml;
        $results = $this->validator->validateXml($text, $options);

        $document = new XmlDocument();
        $document->loadXml($text);

        $issues = [];
        foreach (SignatureElements::find($document, true) as $index => $signature) {
            $result = $results[$index] ?? null;
            $issues[$index] = $this->check($signature, $result?->getSignatureNode()->getX509Certificate());
        }

        return new XadesReport($results, $issues);
    }

    /**
     * Checks the XAdES properties of a signature.
     *
     * @param string|null $x509 The certificate of the signature, in base64.
     * @return list<XadesException>
     */
    private function check(DOMElement $signature, ?string $x509): array
    {
        $properties = $this->findProperties($signature);
        if ($properties === null) {
            return [new XadesException('The signature does not have XAdES properties.')];
        }

        $issues = [];
        $id = $signature->getAttribute('Id');
        if ($id === '') {
            $issues[] = new XadesException(
                'The signature does not have an Id, so the XAdES properties can not have it as their target.'
            );
        } elseif ($properties->getAttribute('Target') !== '#' . $id) {
            $issues[] = new XadesException([
                'The target "{target}" of the XAdES properties is not the Id of their signature ("#{id}").',
                'target' => $properties->getAttribute('Target'),
                'id' => $id,
            ]);
        }

        $signed = Dom::child($properties, 'SignedProperties', AbstractVersion::NAMESPACE);
        if ($signed === null) {
            return [...$issues, new XadesException('The XAdES properties do not have SignedProperties.')];
        }

        $ids = $this->referenceIds($signature);
        $signedId = $signed->getAttribute('Id');
        if ($signedId === '') {
            $issues[] = new XadesException('The SignedProperties do not have an Id.');
        } elseif (!$this->signsTheProperties($signature, $signedId)) {
            $issues[] = new XadesException([
                'The signature does not sign the SignedProperties: it has no Reference of their type to "#{id}".',
                'id' => $signedId,
            ]);
        }

        return [
            ...$issues,
            ...$this->checkSignatureProperties($signed, $x509),
            ...$this->checkDataObjects($signed, $ids),
            ...($this->checkSchema ? $this->checkSchema($properties, $signed) : []),
        ];
    }

    /**
     * Checks the `QualifyingProperties` against the schemas of the versions: they
     * follow XAdES if they are valid for the schema of at least one version.
     * The issues are the ones of the version that the signed properties have (or
     * of the default one, if they do not have the certificate of any).
     *
     * @return list<XadesException>
     */
    private function checkSchema(DOMElement $properties, DOMElement $signed): array
    {
        $isolated = new DOMDocument();
        $isolated->appendChild($isolated->importNode($properties, true));

        $reported = $this->versions->get();
        $signature = Dom::child($signed, 'SignedSignatureProperties', AbstractVersion::NAMESPACE);
        foreach ($this->versions->all() as $version) {
            if ($signature !== null && Dom::child($signature, $version->getSigningCertificateName(), $version->getNamespace()) !== null) {
                $reported = $version;
                break;
            }
        }

        $internal = libxml_use_internal_errors(true);
        try {
            $errors = [];
            foreach ($this->versions->all() as $version) {
                libxml_clear_errors();
                if ($isolated->schemaValidate($version->getSchema())) {
                    return [];
                }
                if ($version === $reported) {
                    $errors = array_map(static fn (LibXMLError $error): string => trim($error->message), libxml_get_errors());
                }
            }
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($internal);
        }

        return array_map(static fn (string $error): XadesException => new XadesException([
            'The XAdES properties do not follow the schema of the version {version}: {error}',
            'version' => $reported->getId(),
            'error' => $error,
        ]), $errors);
    }

    /**
     * Checks the signed signature properties: the signing time and the
     * certificate of the signer.
     *
     * @return list<XadesException>
     */
    private function checkSignatureProperties(DOMElement $signed, ?string $x509): array
    {
        $properties = Dom::child($signed, 'SignedSignatureProperties', AbstractVersion::NAMESPACE);
        if ($properties === null) {
            return [new XadesException('The SignedProperties do not have SignedSignatureProperties.')];
        }

        $issues = $this->checkSigningTime($properties);

        // The versions can be mixed: each element is checked as its version says.
        $found = false;
        foreach ($this->versions->all() as $version) {
            $certificate = Dom::child($properties, $version->getSigningCertificateName(), $version->getNamespace());
            if ($certificate === null) {
                continue;
            }
            $found = true;
            if ($x509 === null) {
                $issues[] = new XadesException(
                    'The signature does not have a certificate to check the one of the signed properties.'
                );
                continue;
            }

            try {
                array_push($issues, ...$version->checkSigningCertificate($certificate, new Certificate($x509)));
            } catch (CertificateException $e) {
                $issues[] = new XadesException(
                    'The certificate of the signature can not be read to check the one of the signed properties.',
                    previous: $e
                );
            }
        }
        if (!$found) {
            $issues[] = new XadesException(
                'The signed properties do not have the certificate of the signer (SigningCertificate or SigningCertificateV2).'
            );
        }

        return $issues;
    }

    /**
     * Checks the signing time.
     *
     * @return list<XadesException>
     */
    private function checkSigningTime(DOMElement $properties): array
    {
        $time = Dom::text($properties, 'SigningTime', AbstractVersion::NAMESPACE);
        if ($time === null) {
            return [new XadesException('The SigningTime of the signed properties is missing.')];
        }

        try {
            if (preg_match(self::XSD_DATE_TIME, $time) === 1) {
                (new DateParser())->parse($time);

                return [];
            }
        } catch (DateException) {
        }

        return [new XadesException([
            'The SigningTime "{time}" of the signed properties is not a date and time.',
            'time' => $time,
        ])];
    }

    /**
     * Checks that the data objects that the properties are about are references
     * of the signature: their `ObjectReference` is `#` and the `Id` of a
     * `Reference`.
     *
     * @param list<string> $ids `#` and the `Id` of the references of the signature.
     * @return list<XadesException>
     */
    private function checkDataObjects(DOMElement $signed, array $ids): array
    {
        $objects = Dom::child($signed, 'SignedDataObjectProperties', AbstractVersion::NAMESPACE);
        if ($objects === null) {
            return [];
        }

        $references = [];
        foreach (Dom::children($objects, 'DataObjectFormat', AbstractVersion::NAMESPACE) as $format) {
            $references[] = ['DataObjectFormat', $format->getAttribute('ObjectReference')];
        }
        foreach (Dom::children($objects, 'CommitmentTypeIndication', AbstractVersion::NAMESPACE) as $commitment) {
            foreach (Dom::children($commitment, 'ObjectReference', AbstractVersion::NAMESPACE) as $reference) {
                $references[] = ['CommitmentTypeIndication', trim($reference->textContent)];
            }
        }

        $issues = [];
        foreach ($references as [$element, $reference]) {
            if (!in_array($reference, $ids, true)) {
                $issues[] = new XadesException([
                    'The ObjectReference "{reference}" of a {element} is not the Id of a Reference of the signature.',
                    'reference' => $reference,
                    'element' => $element,
                ]);
            }
        }

        return $issues;
    }

    /**
     * Finds the `QualifyingProperties` that a signature has in its objects.
     */
    private function findProperties(DOMElement $signature): ?DOMElement
    {
        foreach (Dom::children($signature, 'Object', XmlWriter::DS) as $object) {
            $properties = Dom::child($object, 'QualifyingProperties', AbstractVersion::NAMESPACE);
            if ($properties !== null) {
                return $properties;
            }
        }

        return null;
    }

    /**
     * Gives `#` and the `Id` of the references of a signature that have one.
     *
     * @return list<string>
     */
    private function referenceIds(DOMElement $signature): array
    {
        $signedInfo = Dom::child($signature, 'SignedInfo', XmlWriter::DS);

        $ids = [];
        foreach ($signedInfo !== null ? Dom::children($signedInfo, 'Reference', XmlWriter::DS) : [] as $reference) {
            if ($reference->getAttribute('Id') !== '') {
                $ids[] = '#' . $reference->getAttribute('Id');
            }
        }

        return $ids;
    }

    /**
     * Indicates if a signature has the reference to its signed properties.
     */
    private function signsTheProperties(DOMElement $signature, string $signedId): bool
    {
        $signedInfo = Dom::child($signature, 'SignedInfo', XmlWriter::DS);
        foreach ($signedInfo !== null ? Dom::children($signedInfo, 'Reference', XmlWriter::DS) : [] as $reference) {
            if ($reference->getAttribute('Type') === QualifyingPropertiesBuilder::SIGNED_PROPERTIES_TYPE
                && $reference->getAttribute('URI') === '#' . $signedId
            ) {
                return true;
            }
        }

        return false;
    }
}
