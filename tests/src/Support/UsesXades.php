<?php

declare(strict_types=1);

/**
 * Derafu: XAdES - Library for XAdES electronic signatures.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsXades\Support;

use Derafu\Certificate\Contract\CertificateInterface;
use Derafu\Certificate\Service\CertificateFaker;
use Derafu\Certificate\Service\CertificateLoader;
use Derafu\Date\Service\FixedClock;
use Derafu\Signature\Service\SignatureGenerator;
use Derafu\Signature\Service\SignatureValidator;
use Derafu\Xades\Service\VersionRegistry;
use Derafu\Xades\Service\XadesSigner;
use Derafu\Xades\Service\XadesValidator;
use Derafu\Xml\Service\XmlDecoder;
use Derafu\Xml\Service\XmlEncoder;
use Derafu\Xml\Service\XmlService;
use Derafu\Xml\Service\XmlValidator;
use DOMDocument;
use DOMElement;
use DOMNodeList;
use DOMXPath;

/**
 * Services, certificate and documents that the tests of the package use.
 */
trait UsesXades
{
    protected const string NS = 'http://uri.etsi.org/01903/v1.3.2#';

    protected const string DOCUMENT = '<Root><Doc Id="A"><V>1</V></Doc></Root>';

    private SignatureGenerator $generator;

    private XadesSigner $signer;

    private XadesValidator $validator;

    /** Validates the schema too. */
    private XadesValidator $strictValidator;

    private CertificateInterface $certificate;

    private function createServices(): void
    {
        $xml = new XmlService(new XmlEncoder(), new XmlDecoder(), new XmlValidator());
        $this->generator = $generator = new SignatureGenerator($xml);
        $this->signer = new XadesSigner($generator, new VersionRegistry(), new FixedClock('2026-01-02 03:04:05 UTC'));
        $this->validator = new XadesValidator(new SignatureValidator($generator, $xml), checkSchema: false);
        $this->strictValidator = new XadesValidator(new SignatureValidator($generator, $xml));
        $this->certificate = (new CertificateFaker(new CertificateLoader()))->createFake();
    }

    /**
     * Gives the versions of XAdES that the package has.
     *
     * @return array<string, array{string}>
     */
    public static function versionProvider(): array
    {
        return ['1.3.2' => ['1.3.2'], '1.3.2-201601' => ['1.3.2-201601']];
    }

    /**
     * Gives the options with every optional property that a version has.
     *
     * @return array<string, mixed>
     */
    private static function fullOptions(string $version): array
    {
        $options = [
            'version' => $version,
            'signature_policy' => [
                'identifier' => 'urn:oid:1.2.3',
                'identifier_qualifier' => 'OIDAsURN',
                'description' => 'A policy',
                'documentation_references' => ['http://example.com/doc'],
                'document' => 'policy text',
                'transforms' => ['http://www.w3.org/TR/2001/REC-xml-c14n-20010315'],
                'qualifiers' => ['http://example.com/policy', ['user_notice' => ['organization' => 'Org', 'numbers' => [1, 2], 'text' => 'Read it']]],
            ],
            'signature_production_place' => ['city' => 'Santiago', 'state_or_province' => 'RM', 'postal_code' => '8320000', 'country_name' => 'Chile'],
            'signer_role' => ['claimed_roles' => ['Manager', ['xml' => '<r:Role xmlns:r="urn:r">x</r:Role>'], ['xml' => '<Role xmlns="urn:d"><Name>y</Name></Role>']]],
            'data_object_formats' => [['reference' => '#ref-a', 'description' => 'The doc', 'mime_type' => 'text/xml', 'encoding' => 'UTF-8', 'object_identifier' => ['identifier' => 'urn:oid:1.9']]],
            'commitment_type_indications' => [
                ['type' => ['identifier' => 'http://uri.etsi.org/01903/v1.2.2#ProofOfOrigin'], 'object_references' => ['#ref-a'], 'qualifiers' => ['q1']],
                ['type' => ['identifier' => 'urn:c2']],
            ],
            'signature' => ['references' => [['uri' => '#A', 'id' => 'ref-a']]],
            'certificate_chain' => true,
        ];
        if ($version === '1.3.2-201601') {
            $options['signature_production_place']['street_address'] = 'Calle 1';
            $options['signer_role']['signed_assertions'] = [['xml' => '<a:Assertion xmlns:a="urn:a"/>']];
            $options['signer_role']['certified_roles'] = [['certificate' => base64_encode('attribute certificate'), 'id' => 'attr-1', 'encoding' => 'DER']];
        } else {
            $options['signer_role']['certified_roles'] = [base64_encode('attribute certificate')];
        }

        return $options;
    }

    /**
     * Validates the `QualifyingProperties` of a signed document with the XSD
     * of its version.
     *
     * @return list<string> The errors.
     */
    private function xsdErrors(string $signed, string $version): array
    {
        $document = new DOMDocument();
        $document->loadXML($signed);
        $properties = $document->getElementsByTagNameNS(self::NS, 'QualifyingProperties')->item(0);
        self::assertInstanceOf(DOMElement::class, $properties);
        $isolated = new DOMDocument();
        $isolated->appendChild($isolated->importNode($properties, true));

        $internal = libxml_use_internal_errors(true);
        libxml_clear_errors();
        $isolated->schemaValidate(dirname(__DIR__, 3) . '/resources/schemas/' . ($version === '1.3.2' ? 'XAdES.xsd' : 'XAdES01903v132-201601.xsd'));
        $errors = array_map(static fn ($error): string => trim($error->message), libxml_get_errors());
        libxml_clear_errors();
        libxml_use_internal_errors($internal);

        return $errors;
    }

    /**
     * Changes a signed document with its DOM, to break one of its properties.
     * The signature of the result is not valid.
     *
     * @param callable(DOMXPath, DOMDocument): mixed $change
     */
    private static function mutate(string $signed, callable $change): string
    {
        $document = new DOMDocument();
        $document->loadXML($signed);
        $xpath = new DOMXPath($document);
        $xpath->registerNamespace('xades', self::NS);
        $xpath->registerNamespace('ds', 'http://www.w3.org/2000/09/xmldsig#');
        $change($xpath, $document);

        return (string) $document->saveXML();
    }

    /**
     * Gives the first node of an XPath, that has to exist.
     */
    private static function node(DOMXPath $xpath, string $query): DOMElement
    {
        $nodes = $xpath->query($query);
        self::assertInstanceOf(DOMNodeList::class, $nodes, $query);
        $node = $nodes->item(0);
        self::assertInstanceOf(DOMElement::class, $node, $query);

        return $node;
    }

    /**
     * Removes the nodes of an XPath.
     */
    private static function remove(DOMXPath $xpath, string $query): void
    {
        $node = self::node($xpath, $query);
        $node->parentNode?->removeChild($node);
    }
}
