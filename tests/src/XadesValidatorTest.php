<?php

declare(strict_types=1);

/**
 * Derafu: XAdES - Library for XAdES electronic signatures.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsXades;

use Derafu\TestsXades\Support\UsesXades;
use Derafu\Xades\Exception\XadesException;
use Derafu\Xades\Service\XadesValidator;
use Derafu\Xades\Support\XadesReport;
use Derafu\Xades\Version\AbstractVersion;
use Derafu\Xades\Version\Version132;
use Derafu\Xades\Version\Version132Rev201601;
use Derafu\Xml\XmlDocument;
use DOMDocument;
use DOMXPath;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesNamespace;
use PHPUnit\Framework\TestCase;

#[CoversClass(XadesValidator::class)]
#[CoversClass(XadesReport::class)]
#[CoversClass(AbstractVersion::class)]
#[CoversClass(Version132::class)]
#[CoversClass(Version132Rev201601::class)]
#[UsesNamespace('Derafu')]
final class XadesValidatorTest extends TestCase
{
    use UsesXades;

    protected function setUp(): void
    {
        $this->createServices();
    }

    private function sign(string $version = '1.3.2'): string
    {
        return $this->signer->sign(self::DOCUMENT, $this->certificate, [
            'version' => $version,
            'data_object_formats' => [['reference' => '#r']],
            'commitment_type_indications' => [['type' => ['identifier' => 'urn:c'], 'object_references' => ['#r']]],
            'signature' => ['references' => [['uri' => '#A', 'id' => 'r']]],
        ]);
    }

    /**
     * @return list<string>
     */
    private function messages(string $signed): array
    {
        return array_map(static fn (XadesException $e): string => $e->getMessage(), $this->validator->validate($signed)->getIssues());
    }

    #[DataProvider('versionProvider')]
    public function testValidSignatureHasNoIssues(string $version): void
    {
        $report = $this->validator->validate($this->sign($version));

        $this->assertTrue($report->isValid());
        $this->assertTrue($report->areSignaturesValid());
        $this->assertTrue($report->areConformant());
        $this->assertSame([], $report->getIssues());
        $this->assertSame([], $report->getIssuesOf(0));
        $this->assertCount(1, $report->getSignatures());
    }

    public function testXmlDocumentIsValidated(): void
    {
        $document = new XmlDocument();
        $document->loadXml($this->sign());

        $this->assertTrue($this->validator->validate($document)->isValid());
    }

    public function testChangedDocumentIsNotValidButItsPropertiesAreConformant(): void
    {
        $signed = str_replace('<V>1</V>', '<V>2</V>', $this->sign());

        $report = $this->validator->validate($signed);

        $this->assertFalse($report->isValid());
        $this->assertFalse($report->areSignaturesValid());
        $this->assertTrue($report->areConformant());
    }

    public function testChangedPropertiesAreNotValid(): void
    {
        $signed = self::mutate($this->sign(), static function (DOMXPath $x): void {
            self::node($x, '//xades:SigningTime')->nodeValue = '2030-01-01T00:00:00Z';
        });

        $report = $this->validator->validate($signed);

        $this->assertFalse($report->areSignaturesValid());
        $this->assertTrue($report->areConformant());
    }

    public function testSignatureWithoutXadesProperties(): void
    {
        $plain = $this->generator->signXml(self::DOCUMENT, $this->certificate, ['reference' => 'A']);

        $this->assertSame(['The signature does not have XAdES properties.'], $this->messages($plain));
    }

    public function testSignatureWithoutId(): void
    {
        $signed = self::mutate($this->sign(), static fn (DOMXPath $x) => self::node($x, '//ds:Signature')->removeAttribute('Id'));

        $this->assertContains('The signature does not have an Id, so the XAdES properties can not have it as their target.', $this->messages($signed));
    }

    public function testTargetThatIsNotTheSignature(): void
    {
        $signed = self::mutate($this->sign(), static fn (DOMXPath $x) => self::node($x, '//xades:QualifyingProperties')->setAttribute('Target', '#other'));

        $this->assertSame(['The target "#other" of the XAdES properties is not the Id of their signature ("#xades-signature-1").'], $this->messages($signed));
    }

    public function testPropertiesWithoutSignedProperties(): void
    {
        $signed = self::mutate($this->sign(), static function (DOMXPath $x): void {
            self::remove($x, '//xades:SignedProperties');
            self::remove($x, '//ds:Reference[@Type]');
        });

        $this->assertSame(['The XAdES properties do not have SignedProperties.'], $this->messages($signed));
    }

    public function testSignedPropertiesWithoutId(): void
    {
        $signed = self::mutate($this->sign(), static function (DOMXPath $x): void {
            self::node($x, '//xades:SignedProperties')->removeAttribute('Id');
            self::remove($x, '//ds:Reference[@Type]');
        });

        $this->assertSame(['The SignedProperties do not have an Id.'], $this->messages($signed));
    }

    public function testSignedPropertiesThatTheSignatureDoesNotSign(): void
    {
        $signed = self::mutate($this->sign(), static fn (DOMXPath $x) => self::remove($x, '//ds:Reference[@Type]'));

        $this->assertSame(['The signature does not sign the SignedProperties: it has no Reference of their type to "#xades-signature-1-signed-properties".'], $this->messages($signed));
    }

    public function testReferenceOfTheTypeToAnotherElementDoesNotSignTheProperties(): void
    {
        $signed = self::mutate($this->sign(), static fn (DOMXPath $x) => self::node($x, '//ds:Reference[@Type]')->setAttribute('URI', '#A'));

        $this->assertCount(1, $this->messages($signed));
    }

    public function testSignedPropertiesWithoutSignatureProperties(): void
    {
        $signed = self::mutate($this->sign(), static fn (DOMXPath $x) => self::remove($x, '//xades:SignedSignatureProperties'));

        $this->assertContains('The SignedProperties do not have SignedSignatureProperties.', $this->messages($signed));
    }

    public function testSigningTimeMissing(): void
    {
        $signed = self::mutate($this->sign(), static fn (DOMXPath $x) => self::remove($x, '//xades:SigningTime'));

        $this->assertSame(['The SigningTime of the signed properties is missing.'], $this->messages($signed));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function badTimeProvider(): array
    {
        return ['text' => ['yesterday'], 'without time' => ['2026-01-02'], 'impossible date' => ['2026-13-45T00:00:00Z']];
    }

    #[DataProvider('badTimeProvider')]
    public function testSigningTimeThatIsNotADateTime(string $time): void
    {
        $signed = self::mutate($this->sign(), static fn (DOMXPath $x) => self::node($x, '//xades:SigningTime')->nodeValue = $time);

        $this->assertSame(['The SigningTime "' . $time . '" of the signed properties is not a date and time.'], $this->messages($signed));
    }

    public function testSigningTimeWithAnOffsetIsAccepted(): void
    {
        $signed = self::mutate($this->sign(), static fn (DOMXPath $x) => self::node($x, '//xades:SigningTime')->nodeValue = '2026-01-02T03:04:05.123+01:00');

        $this->assertSame([], $this->messages($signed));
    }

    public function testSignedPropertiesWithoutTheCertificate(): void
    {
        $signed = self::mutate($this->sign(), static fn (DOMXPath $x) => self::remove($x, '//xades:SigningCertificate'));

        $this->assertSame(['The signed properties do not have the certificate of the signer (SigningCertificate or SigningCertificateV2).'], $this->messages($signed));
    }

    public function testSignatureWithoutItsCertificate(): void
    {
        $signed = self::mutate($this->sign(), static fn (DOMXPath $x) => self::remove($x, '//ds:KeyInfo'));

        $this->assertContains('The signature does not have a certificate to check the one of the signed properties.', $this->messages($signed));
    }

    public function testCertificateThatCanNotBeRead(): void
    {
        // The digest of the certificate is the one of its bytes, so the
        // properties can match something that is not a certificate.
        $signed = self::mutate($this->sign(), static function (DOMXPath $x): void {
            self::node($x, '//ds:X509Certificate')->nodeValue = 'AAAA';
            self::node($x, '//xades:CertDigest/ds:DigestValue')->nodeValue = base64_encode(hash('sha256', (string) base64_decode('AAAA'), true));
        });

        $this->assertContains('The certificate of the signature can not be read to check the one of the signed properties.', $this->messages($signed));
    }

    #[DataProvider('versionProvider')]
    public function testCertWithoutDigest(string $version): void
    {
        $signed = self::mutate($this->sign($version), static fn (DOMXPath $x) => self::remove($x, '//xades:CertDigest'));

        $this->assertSame(['The Cert of the signature properties does not have its CertDigest.'], $this->messages($signed));
    }

    #[DataProvider('versionProvider')]
    public function testSigningCertificateWithoutCert(string $version): void
    {
        $name = $version === '1.3.2' ? 'SigningCertificate' : 'SigningCertificateV2';
        $signed = self::mutate($this->sign($version), static fn (DOMXPath $x) => self::remove($x, '//xades:' . $name . '/xades:Cert'));

        $this->assertSame(['The ' . $name . ' of the signature properties does not have a Cert.'], $this->messages($signed));
    }

    #[DataProvider('versionProvider')]
    public function testDigestAlgorithmThatIsNotSupported(string $version): void
    {
        $signed = self::mutate($this->sign($version), static fn (DOMXPath $x) => self::node($x, '//xades:CertDigest/ds:DigestMethod')->setAttribute('Algorithm', 'urn:md5'));

        $this->assertSame(['The digest algorithm "urn:md5" of the certificate of the signer is not supported.'], $this->messages($signed));
    }

    #[DataProvider('versionProvider')]
    public function testDigestOfAnotherCertificate(string $version): void
    {
        $signed = self::mutate($this->sign($version), static fn (DOMXPath $x) => self::node($x, '//xades:CertDigest/ds:DigestValue')->nodeValue = base64_encode(hash('sha256', 'other', true)));

        $this->assertSame(['The digest of the certificate of the signer that the signature properties have is not the one of the certificate of the signature.'], $this->messages($signed));
    }

    public function testIssuerSerialMissing(): void
    {
        $signed = self::mutate($this->sign(), static fn (DOMXPath $x) => self::remove($x, '//xades:IssuerSerial'));

        $this->assertSame(['The Cert of the signature properties does not have its IssuerSerial.'], $this->messages($signed));
    }

    public function testSerialThatIsNotTheOneOfTheCertificate(): void
    {
        $signed = self::mutate($this->sign(), static fn (DOMXPath $x) => self::node($x, '//ds:X509SerialNumber')->nodeValue = '1');

        $messages = $this->messages($signed);
        $this->assertCount(1, $messages);
        $this->assertStringContainsString('The serial number "1"', $messages[0]);
    }

    public function testIssuerThatIsNotTheOneOfTheCertificate(): void
    {
        $signed = self::mutate($this->sign(), static fn (DOMXPath $x) => self::node($x, '//ds:X509IssuerName')->nodeValue = 'CN=Other');

        $messages = $this->messages($signed);
        $this->assertCount(1, $messages);
        $this->assertStringContainsString('The issuer "CN=Other"', $messages[0]);
    }

    public function testIssuerWrittenInAnotherFormatIsAccepted(): void
    {
        $signed = self::mutate($this->sign(), static function (DOMXPath $x): void {
            $name = self::node($x, '//ds:X509IssuerName');
            $name->nodeValue = implode(',', array_reverse(explode(',', (string) $name->nodeValue)));
        });

        $this->assertSame([], $this->messages($signed));
    }

    public function testIssuerSerialV2ThatIsNotTheOneOfTheCertificate(): void
    {
        $signed = self::mutate($this->sign('1.3.2-201601'), static fn (DOMXPath $x) => self::node($x, '//xades:IssuerSerialV2')->nodeValue = base64_encode('other'));

        $this->assertSame(['The issuer and the serial number (IssuerSerialV2) that the signature properties have for the certificate of the signer are not the ones of the certificate.'], $this->messages($signed));
    }

    public function testIssuerSerialV2IsOptional(): void
    {
        $signed = self::mutate($this->sign('1.3.2-201601'), static fn (DOMXPath $x) => self::remove($x, '//xades:IssuerSerialV2'));

        $this->assertSame([], $this->messages($signed));
    }

    public function testObjectReferenceThatIsNotAnIdOfAReference(): void
    {
        $signed = self::mutate($this->sign(), static function (DOMXPath $x): void {
            self::node($x, '//xades:DataObjectFormat')->setAttribute('ObjectReference', '#A');
            self::node($x, '//xades:CommitmentTypeIndication/xades:ObjectReference')->nodeValue = '#nope';
        });

        $this->assertSame([
            'The ObjectReference "#A" of a DataObjectFormat is not the Id of a Reference of the signature.',
            'The ObjectReference "#nope" of a CommitmentTypeIndication is not the Id of a Reference of the signature.',
        ], $this->messages($signed));
    }

    public function testReferencesWithoutIdAreNotDataObjects(): void
    {
        $signed = self::mutate($this->sign(), static fn (DOMXPath $x) => self::node($x, '//ds:Reference[@Id]')->removeAttribute('Id'));

        $this->assertCount(2, $this->messages($signed));
    }

    public function testSignatureWithoutDataObjectsIsConformant(): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate);

        $this->assertSame([], $this->messages($signed));
    }

    public function testIssuesAreOfTheirSignature(): void
    {
        $first = $this->signer->sign(self::DOCUMENT, $this->certificate, ['signature_id' => 'first']);
        $both = $this->signer->sign($first, $this->certificate, ['signature_id' => 'second', 'signature' => ['signature_location' => ['xpath' => '/Root']]]);
        $both = self::mutate($both, static fn (DOMXPath $x) => self::node($x, '//xades:QualifyingProperties[@Target="#second"]')->setAttribute('Target', '#other'));

        $report = $this->validator->validate($both);

        $this->assertCount(2, $report->getSignatures());
        $this->assertSame([], $report->getIssuesOf(0));
        $this->assertCount(1, $report->getIssuesOf(1));
        $this->assertCount(1, $report->getIssues());
        $this->assertSame([], $report->getIssuesOf(5));
    }

    public function testSignatureThatIsNotXadesIsReported(): void
    {
        $plain = $this->generator->signXml(self::DOCUMENT, $this->certificate);

        $report = $this->validator->validate($plain);

        $this->assertFalse($report->areConformant());
        $this->assertFalse($report->isValid());
    }

    #[DataProvider('versionProvider')]
    public function testPropertiesWithEveryOptionalElementFollowTheSchema(string $version): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, self::fullOptions($version));

        $report = $this->strictValidator->validate($signed);

        $this->assertSame([], array_map(static fn (XadesException $e): string => $e->getMessage(), $report->getIssues()));
        $this->assertTrue($report->isValid());
    }

    public function testPropertiesThatDoNotFollowTheSchemaAreReportedWithTheVersionOfTheirCertificate(): void
    {
        $signed = self::mutate($this->sign('1.3.2-201601'), static function (DOMXPath $x, DOMDocument $document): void {
            self::node($x, '//xades:SignedSignatureProperties')->appendChild($document->createElementNS(self::NS, 'xades:Unexpected'));
        });

        $issues = $this->strictValidator->validate($signed)->getIssues();

        $this->assertNotSame([], $issues);
        $this->assertStringStartsWith('The XAdES properties do not follow the schema of the version 1.3.2-201601: ', $issues[0]->getMessage());
        $this->assertStringContainsString('Unexpected', $issues[0]->getMessage());
    }

    public function testPropertiesWithoutTheCertificateAreReportedWithTheDefaultVersion(): void
    {
        $signed = self::mutate($this->sign(), static function (DOMXPath $x, DOMDocument $document): void {
            self::remove($x, '//xades:SigningCertificate');
            self::node($x, '//xades:SignedSignatureProperties')->appendChild($document->createElementNS(self::NS, 'xades:Unexpected'));
        });

        $messages = array_map(static fn (XadesException $e): string => $e->getMessage(), $this->strictValidator->validate($signed)->getIssues());

        $this->assertContains('The signed properties do not have the certificate of the signer (SigningCertificate or SigningCertificateV2).', $messages);
        $this->assertNotSame([], array_filter($messages, static fn (string $m): bool => str_starts_with($m, 'The XAdES properties do not follow the schema of the version 1.3.2: ')));
    }

    public function testPropertiesWithoutSignedSignaturePropertiesAreReportedAgainstTheSchema(): void
    {
        $signed = self::mutate($this->sign(), static function (DOMXPath $x, DOMDocument $document): void {
            self::remove($x, '//xades:SignedSignatureProperties');
            self::node($x, '//xades:SignedProperties')->appendChild($document->createElementNS(self::NS, 'xades:Unexpected'));
        });

        $messages = array_map(static fn (XadesException $e): string => $e->getMessage(), $this->strictValidator->validate($signed)->getIssues());

        $this->assertNotSame([], array_filter($messages, static fn (string $m): bool => str_starts_with($m, 'The XAdES properties do not follow the schema of the version 1.3.2: ')));
    }

    public function testSchemaIsNotCheckedIfTheValidatorIsBuiltWithout(): void
    {
        $signed = self::mutate($this->sign(), static function (DOMXPath $x, DOMDocument $document): void {
            self::node($x, '//xades:SignedSignatureProperties')->appendChild($document->createElementNS(self::NS, 'xades:Unexpected'));
        });

        $this->assertSame([], $this->messages($signed));
    }

    public function testSignatureThatIsTheRootOfTheDocumentIsChecked(): void
    {
        $signed = self::mutate($this->signer->sign(self::DOCUMENT, $this->certificate), static fn (DOMXPath $x) => self::remove($x, '//ds:Object'));
        $source = new DOMDocument();
        $source->loadXML($signed);
        $signature = $source->getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'Signature')->item(0);
        $this->assertNotNull($signature);
        $alone = new DOMDocument();
        $alone->appendChild($alone->importNode($signature, true));

        $report = $this->validator->validate((string) $alone->saveXML());

        $this->assertCount(1, $report->getSignatures());
        $this->assertSame(['The signature does not have XAdES properties.'], array_map(static fn (XadesException $e): string => $e->getMessage(), $report->getIssues()));
    }

    public function testIssuesBeforeTheMissingSignedPropertiesAreKept(): void
    {
        $signed = self::mutate($this->sign(), static function (DOMXPath $x): void {
            self::node($x, '//xades:QualifyingProperties')->setAttribute('Target', '#other');
            self::remove($x, '//xades:SignedProperties');
            self::remove($x, '//ds:Reference[@Type]');
        });

        $this->assertSame([
            'The target "#other" of the XAdES properties is not the Id of their signature ("#xades-signature-1").',
            'The XAdES properties do not have SignedProperties.',
        ], $this->messages($signed));
    }

    public function testEveryIssueOfTheSignatureProperties(): void
    {
        $signed = self::mutate($this->sign(), static function (DOMXPath $x): void {
            self::node($x, '//xades:SigningTime')->nodeValue = 'tomorrow';
            self::remove($x, '//xades:SigningCertificate');
        });

        $this->assertSame([
            'The SigningTime "tomorrow" of the signed properties is not a date and time.',
            'The signed properties do not have the certificate of the signer (SigningCertificate or SigningCertificateV2).',
        ], $this->messages($signed));
    }

    public function testEveryCertificateOfTheMixedVersionsIsCheckedAgainstTheMissingCertificateOfTheSignature(): void
    {
        $signed = self::mutate($this->sign(), static function (DOMXPath $x, DOMDocument $document): void {
            $v1 = self::node($x, '//xades:SigningCertificate');
            $v2 = $document->createElementNS(self::NS, 'xades:SigningCertificateV2');
            $v1->parentNode?->appendChild($v2);
            self::remove($x, '//ds:KeyInfo');
        });

        $messages = array_filter($this->messages($signed), static fn (string $m): bool => $m === 'The signature does not have a certificate to check the one of the signed properties.');

        $this->assertCount(2, $messages);
    }

    public function testPropertiesWithTheCertificatesOfTwoVersionsAreReportedWithTheFirstOne(): void
    {
        $signed = self::mutate($this->sign(), static function (DOMXPath $x, DOMDocument $document): void {
            $v1 = self::node($x, '//xades:SigningCertificate');
            $v1->parentNode?->appendChild($document->createElementNS(self::NS, 'xades:SigningCertificateV2'));
        });

        $messages = array_map(static fn (XadesException $e): string => $e->getMessage(), $this->strictValidator->validate($signed)->getIssues());
        $schema = array_values(array_filter($messages, static fn (string $m): bool => str_contains($m, 'do not follow the schema')));

        $this->assertNotSame([], $schema);
        $this->assertStringStartsWith('The XAdES properties do not follow the schema of the version 1.3.2: ', $schema[0]);
    }

    public function testPropertiesThatFollowTheSchemaOfAnotherVersionAreConformant(): void
    {
        // The street address is only in the schema of the revision of 2016.
        $signed = self::mutate($this->sign(), static function (DOMXPath $x, DOMDocument $document): void {
            $place = $document->createElementNS(self::NS, 'xades:SignatureProductionPlaceV2');
            $place->appendChild($document->createElementNS(self::NS, 'xades:StreetAddress', 'Calle 1'));
            self::node($x, '//xades:SigningCertificate')->after($place);
        });

        $this->assertSame([], array_map(static fn (XadesException $e): string => $e->getMessage(), $this->strictValidator->validate($signed)->getIssues()));
    }

    public function testMessagesOfTheSchemaHaveNoTrailingWhitespace(): void
    {
        $signed = self::mutate($this->sign(), static function (DOMXPath $x, DOMDocument $document): void {
            self::node($x, '//xades:SignedSignatureProperties')->appendChild($document->createElementNS(self::NS, 'xades:Unexpected'));
        });

        $messages = array_map(static fn (XadesException $e): string => $e->getMessage(), $this->strictValidator->validate($signed)->getIssues());

        $this->assertNotSame([], $messages);
        foreach ($messages as $message) {
            $this->assertSame(rtrim($message), $message);
        }
    }

    /**
     * @return array<string, array{bool}>
     */
    public static function libxmlProvider(): array
    {
        return ['internal errors on' => [true], 'internal errors off' => [false]];
    }

    #[DataProvider('libxmlProvider')]
    public function testErrorsOfLibxmlAreLeftAsTheyWere(bool $internal): void
    {
        $broken = self::mutate($this->sign(), static function (DOMXPath $x, DOMDocument $document): void {
            self::node($x, '//xades:SignedSignatureProperties')->appendChild($document->createElementNS(self::NS, 'xades:Unexpected'));
        });
        $valid = $this->sign();

        $before = libxml_use_internal_errors($internal);
        try {
            foreach ([$valid, $broken] as $signed) {
                $this->strictValidator->validate($signed);

                $this->assertSame($internal, libxml_use_internal_errors());
                $this->assertSame([], libxml_get_errors());
            }
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($before);
        }
    }

    public function testReferencesAreFoundByAnyOfTheirIds(): void
    {
        $signed = $this->signer->sign('<Root><Doc Id="A"/><Doc Id="B"/></Root>', $this->certificate, [
            'data_object_formats' => [['reference' => '#second']],
            'commitment_type_indications' => [['type' => ['identifier' => 'urn:c'], 'object_references' => ['#first', '#second']]],
            'signature' => ['references' => [['uri' => '#A', 'id' => 'first'], ['uri' => '#B', 'id' => 'second']]],
        ]);

        $this->assertSame([], $this->messages($signed));
    }

    public function testObjectReferencesAreReadWithoutTheWhitespaceAround(): void
    {
        $signed = self::mutate($this->sign(), static fn (DOMXPath $x) => self::node($x, '//xades:CommitmentTypeIndication/xades:ObjectReference')->nodeValue = "\n  #r  \n");

        $this->assertSame([], $this->messages($signed));
    }

    public function testSignaturesOfTheReportAreAListWhateverTheirKeys(): void
    {
        $results = $this->validator->validate($this->sign())->getSignatures();

        $report = new XadesReport([7 => $results[0]], [3 => []]);

        $this->assertSame([0], array_keys($report->getSignatures()));
    }

    public function testIssuerSerialWithOnlyOneOfItsPartsIsMissingItsElement(): void
    {
        $withoutIssuer = self::mutate($this->sign(), static fn (DOMXPath $x) => self::remove($x, '//xades:IssuerSerial/ds:X509IssuerName'));
        $withoutSerial = self::mutate($this->sign(), static fn (DOMXPath $x) => self::remove($x, '//xades:IssuerSerial/ds:X509SerialNumber'));

        $expected = ['The Cert of the signature properties does not have its IssuerSerial.'];
        $this->assertSame($expected, $this->messages($withoutIssuer));
        $this->assertSame($expected, $this->messages($withoutSerial));
    }

    public function testSerialAndIssuerThatAreNotTheOnesOfTheCertificateAreBothReported(): void
    {
        $signed = self::mutate($this->sign(), static function (DOMXPath $x): void {
            self::node($x, '//xades:IssuerSerial/ds:X509IssuerName')->nodeValue = 'CN=Other';
            self::node($x, '//xades:IssuerSerial/ds:X509SerialNumber')->nodeValue = '1';
        });

        $messages = $this->messages($signed);

        $this->assertCount(2, $messages);
        $this->assertStringStartsWith('The serial number "1"', $messages[0]);
        $this->assertStringStartsWith('The issuer "CN=Other"', $messages[1]);
    }
}
