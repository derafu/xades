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

use Derafu\Certificate\Service\CertificateFaker;
use Derafu\Certificate\Service\CertificateLoader;
use Derafu\Date\Service\FixedClock;
use Derafu\Signature\Service\SignatureGenerator;
use Derafu\TestsXades\Support\UsesXades;
use Derafu\TestsXades\Support\Xpath;
use Derafu\Xades\Exception\XadesException;
use Derafu\Xades\Property\AttributeCertificate;
use Derafu\Xades\Property\CommitmentType;
use Derafu\Xades\Property\DataObjectFormat;
use Derafu\Xades\Property\ObjectIdentifier;
use Derafu\Xades\Property\PolicyQualifier;
use Derafu\Xades\Property\ProductionPlace;
use Derafu\Xades\Property\SignaturePolicy;
use Derafu\Xades\Property\SignerRole;
use Derafu\Xades\Property\UserNotice;
use Derafu\Xades\Property\XmlContent;
use Derafu\Xades\Service\VersionRegistry;
use Derafu\Xades\Service\XadesSigner;
use Derafu\Xades\Support\QualifyingPropertiesBuilder;
use Derafu\Xades\Support\XadesOptions;
use Derafu\Xades\Support\XmlWriter;
use Derafu\Xades\Version\AbstractVersion;
use Derafu\Xades\Version\Version132;
use Derafu\Xades\Version\Version132Rev201601;
use Derafu\Xml\Service\XmlDecoder;
use Derafu\Xml\Service\XmlEncoder;
use Derafu\Xml\Service\XmlService;
use Derafu\Xml\Service\XmlValidator;
use Derafu\Xml\XmlDocument;
use OpenSSLAsymmetricKey;
use OpenSSLCertificateSigningRequest;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesNamespace;
use PHPUnit\Framework\TestCase;

#[CoversClass(XadesSigner::class)]
#[CoversClass(QualifyingPropertiesBuilder::class)]
#[CoversClass(XmlWriter::class)]
#[CoversClass(AttributeCertificate::class)]
#[CoversClass(CommitmentType::class)]
#[CoversClass(DataObjectFormat::class)]
#[CoversClass(ObjectIdentifier::class)]
#[CoversClass(PolicyQualifier::class)]
#[CoversClass(ProductionPlace::class)]
#[CoversClass(SignaturePolicy::class)]
#[CoversClass(SignerRole::class)]
#[CoversClass(UserNotice::class)]
#[CoversClass(XmlContent::class)]
#[CoversClass(AbstractVersion::class)]
#[CoversClass(Version132::class)]
#[CoversClass(Version132Rev201601::class)]
#[UsesNamespace('Derafu')]
final class XadesSignerTest extends TestCase
{
    use UsesXades;

    protected function setUp(): void
    {
        $this->createServices();
    }

    private function xpath(string $xml): Xpath
    {
        return new Xpath($xml);
    }

    #[DataProvider('versionProvider')]
    public function testSignedDocumentIsValidForItsVersion(string $version): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, ['version' => $version, 'signature' => ['reference' => 'A']]);

        $report = $this->validator->validate($signed);
        $this->assertTrue($report->isValid(), implode("\n", array_map(static fn ($e) => $e->getMessage(), $report->getIssues())));
        $this->assertCount(1, $report->getSignatures());
        $this->assertSame([], $this->xsdErrors($signed, $version));
    }

    #[DataProvider('versionProvider')]
    public function testEveryOptionalPropertyIsWrittenAndValid(string $version): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, self::fullOptions($version));

        $report = $this->validator->validate($signed);
        $this->assertSame([], array_map(static fn ($e) => $e->getMessage(), $report->getIssues()));
        $this->assertTrue($report->areSignaturesValid());
        $this->assertSame([], $this->xsdErrors($signed, $version));

        $xpath = $this->xpath($signed);
        $v2 = $version === '1.3.2-201601';
        $this->assertSame('2026-01-02T03:04:05Z', $xpath->text('//xades:SigningTime'));
        $this->assertSame(1, $xpath->count('//xades:' . ($v2 ? 'SigningCertificateV2' : 'SigningCertificate')));
        $this->assertSame(0, $xpath->count('//xades:' . ($v2 ? 'SigningCertificate' : 'SigningCertificateV2')));
        $this->assertSame(1, $xpath->count('//xades:' . ($v2 ? 'SignerRoleV2' : 'SignerRole')));
        $this->assertSame(1, $xpath->count('//xades:' . ($v2 ? 'SignatureProductionPlaceV2' : 'SignatureProductionPlace')));
        $this->assertSame('urn:oid:1.2.3', $xpath->text('//xades:SigPolicyId/xades:Identifier'));
        $this->assertSame('OIDAsURN', $xpath->text('//xades:SigPolicyId/xades:Identifier/@Qualifier'));
        $this->assertSame(base64_encode(hash('sha256', 'policy text', true)), $xpath->text('//xades:SigPolicyHash/ds:DigestValue'));
        $this->assertSame('http://example.com/policy', $xpath->text('//xades:SPURI'));
        $this->assertSame('Org', $xpath->text('//xades:NoticeRef/xades:Organization'));
        $this->assertSame('Read it', $xpath->text('//xades:ExplicitText'));
        $this->assertSame('#ref-a', $xpath->text('//xades:DataObjectFormat/@ObjectReference'));
        $this->assertSame(1, $xpath->count('//xades:CommitmentTypeIndication/xades:AllSignedDataObjects'));
    }

    public function testPolicyImpliedAndMinimalFormatsAreWritten(): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, [
            'signature_policy' => 'implied',
            'data_object_formats' => [['reference' => '#r']],
            'commitment_type_indications' => [['type' => ['identifier' => 'urn:c']]],
            'signature' => ['references' => [['uri' => '#A', 'id' => 'r']]],
        ]);

        $xpath = $this->xpath($signed);
        $this->assertSame(1, $xpath->count('//xades:SignaturePolicyImplied'));
        $this->assertSame([], $this->xsdErrors($signed, '1.3.2'));
        $this->assertTrue($this->validator->validate($signed)->isValid());
    }

    public function testNoticeWithoutOrganizationAndPolicyWithoutQualifiersAreWritten(): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, ['signature_policy' => [
            'identifier' => 'urn:p',
            'digest' => base64_encode(hash('sha256', 'x', true)),
            'qualifiers' => [['user_notice' => ['text' => 'Only text']]],
        ]]);

        $this->assertSame('Only text', $this->xpath($signed)->text('//xades:ExplicitText'));
        $this->assertSame(0, $this->xpath($signed)->count('//xades:NoticeRef'));
        $this->assertSame([], $this->xsdErrors($signed, '1.3.2'));
    }

    #[DataProvider('versionProvider')]
    public function testRoleWithoutClaimedRolesIsWritten(string $version): void
    {
        $role = ['certified_roles' => [base64_encode('attribute certificate')]];
        if ($version === '1.3.2-201601') {
            $role['signed_assertions'] = [['xml' => '<a:Assertion xmlns:a="urn:a"/>']];
        }
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, ['version' => $version, 'signer_role' => $role]);

        $this->assertSame(0, $this->xpath($signed)->count('//xades:ClaimedRoles'));
        $this->assertSame([], $this->xsdErrors($signed, $version));
        $this->assertTrue($this->validator->validate($signed)->isValid());
    }

    public function testSigningTimeIsWrittenInUtc(): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, ['signing_time' => '2026-03-04 10:00:00-04:00']);

        $this->assertSame('2026-03-04T14:00:00Z', $this->xpath($signed)->text('//xades:SigningTime'));
    }

    public function testSigningTimeTakesADateTime(): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, ['signing_time' => new \DateTimeImmutable('2026-05-06 07:08:09 UTC')]);

        $this->assertSame('2026-05-06T07:08:09Z', $this->xpath($signed)->text('//xades:SigningTime'));
    }

    public function testTheClockGivesTheSigningTimeByDefault(): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate);

        $this->assertSame('2026-01-02T03:04:05Z', $this->xpath($signed)->text('//xades:SigningTime'));
    }

    public function testDefaultSignerUsesTheSystemClock(): void
    {
        $xml = new XmlService(new XmlEncoder(), new XmlDecoder(), new XmlValidator());
        $signer = new XadesSigner(new SignatureGenerator($xml));

        $signed = $signer->sign(self::DOCUMENT, $this->certificate);

        $time = $this->xpath($signed)->text('//xades:SigningTime');
        $this->assertEqualsWithDelta(time(), strtotime((string) $time), 5);
    }

    public function testIdsAreChosenByTheOptions(): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, [
            'signature_id' => 'sig-9',
            'signed_properties_id' => 'props-9',
            'qualifying_properties_id' => 'qp-9',
        ]);

        $xpath = $this->xpath($signed);
        $this->assertSame('sig-9', $xpath->text('//ds:Signature/@Id'));
        $this->assertSame('#sig-9', $xpath->text('//xades:QualifyingProperties/@Target'));
        $this->assertSame('qp-9', $xpath->text('//xades:QualifyingProperties/@Id'));
        $this->assertSame('props-9', $xpath->text('//xades:SignedProperties/@Id'));
        $this->assertSame('#props-9', $xpath->text('//ds:Reference[@Type="' . QualifyingPropertiesBuilder::SIGNED_PROPERTIES_TYPE . '"]/@URI'));
    }

    public function testDefaultsOfTheSignature(): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate);

        $xpath = $this->xpath($signed);
        $this->assertSame('http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', $xpath->text('//ds:SignatureMethod/@Algorithm'));
        $this->assertSame('http://www.w3.org/2001/04/xmlenc#sha256', $xpath->text('//ds:Reference[1]/ds:DigestMethod/@Algorithm'));
        $this->assertSame('', $xpath->text('//ds:Reference[1]/@URI'));
        $this->assertSame('xades-signature-1', $xpath->text('//ds:Signature/@Id'));
        $this->assertSame(1, $xpath->count('//ds:Signature/ds:Object/xades:QualifyingProperties'));
    }

    public function testTheOptionsOfTheSignatureAreGivenToTheGenerator(): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, ['signature' => [
            'reference' => '#A',
            'digest_algorithm' => 'sha512',
            'signature_prefix' => 'sig',
        ]]);

        $xpath = $this->xpath($signed);
        $this->assertSame('http://www.w3.org/2001/04/xmlenc#sha512', $xpath->text('//ds:Reference[1]/ds:DigestMethod/@Algorithm'));
        $this->assertSame('#A', $xpath->text('//ds:Reference[1]/@URI'));
        $this->assertStringContainsString('<sig:Signature', $signed);
        $this->assertTrue($this->validator->validate($signed)->isValid());
    }

    public function testOtherObjectsOfTheSignatureAreKept(): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, ['signature' => ['objects' => [['xml' => '<Extra>1</Extra>']]]]);

        $this->assertSame(2, $this->xpath($signed)->count('//ds:Signature/ds:Object'));
        $this->assertTrue($this->validator->validate($signed)->isValid());
    }

    public function testXmlDocumentIsSigned(): void
    {
        $document = new XmlDocument();
        $document->loadXml(self::DOCUMENT);

        $signed = $this->signer->sign($document, $this->certificate);

        $this->assertTrue($this->validator->validate($signed)->isValid());
    }

    public function testChainOfTheCertificateIsInTheSignedProperties(): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, ['certificate_chain' => true]);

        $this->assertTrue($this->validator->validate($signed)->isValid());
        $this->assertGreaterThanOrEqual(1, $this->xpath($signed)->count('//xades:Cert'));
    }

    public function testCertificateDigestAlgorithmIsChosen(): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, ['certificate_digest_algorithm' => 'sha512']);

        $this->assertSame('http://www.w3.org/2001/04/xmlenc#sha512', $this->xpath($signed)->text('//xades:Cert/xades:CertDigest/ds:DigestMethod/@Algorithm'));
        $this->assertTrue($this->validator->validate($signed)->isValid());
    }

    public function testOptionsGiveWhatToPassToTheGenerator(): void
    {
        $options = $this->signer->options($this->certificate, ['signature_id' => 's1']);

        $this->assertSame('s1', $options['signature_id']);
        $this->assertCount(1, $options['objects']);
        $this->assertStringContainsString('<xades:QualifyingProperties', $options['objects'][0]['xml']);
        $this->assertSame('#s1-signed-properties', $options['references'][0]['uri']);
        $this->assertSame(QualifyingPropertiesBuilder::SIGNED_PROPERTIES_TYPE, $options['references'][0]['type']);
    }

    public function testOptionsAreForOneSignatureOnly(): void
    {
        $first = $this->signer->options($this->certificate, ['signature_id' => 's1']);
        $second = $this->signer->options($this->certificate);

        $this->assertSame('s1', $first['signature_id']);
        $this->assertSame('xades-signature-1', $second['signature_id']);
    }

    public function testOptionsGiveTheVersionThatTheyAskFor(): void
    {
        $options = $this->signer->options($this->certificate, ['version' => '1.3.2-201601']);

        $this->assertStringContainsString('SigningCertificateV2', $options['objects'][0]['xml']);
    }

    public function testTheDefaultVersionOfTheRegistryIsUsed(): void
    {
        $xml = new XmlService(new XmlEncoder(), new XmlDecoder(), new XmlValidator());
        $signer = new XadesSigner(new SignatureGenerator($xml), new VersionRegistry('1.3.2-201601'), new FixedClock('2026-01-01 UTC'));

        $options = $signer->options($this->certificate);

        $this->assertStringContainsString('SigningCertificateV2', $options['objects'][0]['xml']);
    }

    public function testResolvedOptionsAreAccepted(): void
    {
        $resolved = new \Derafu\Config\Options(['signature_id' => 'from-options'], [
            'signature_id' => ['types' => 'string', 'default' => null],
        ]);

        $this->assertSame('from-options', $this->signer->options($this->certificate, $resolved)['signature_id']);
    }

    public function testSignatureIdOfTheSignatureOptionsIsAcceptedIfItIsTheSame(): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, ['signature_id' => 's', 'signature' => ['signature_id' => 's']]);

        $this->assertSame('s', $this->xpath($signed)->text('//ds:Signature/@Id'));
    }

    public function testSignatureIdThatIsNotTheOneOfThePropertiesIsRefused(): void
    {
        $this->expectException(XadesException::class);
        $this->expectExceptionMessage('signature_id');

        $this->signer->sign(self::DOCUMENT, $this->certificate, ['signature_id' => 's', 'signature' => ['signature_id' => 'other']]);
    }

    public function testDataObjectThatIsNotAReferenceOfTheSignatureIsRefused(): void
    {
        $this->expectException(XadesException::class);
        $this->expectExceptionMessage('#missing');

        $this->signer->sign(self::DOCUMENT, $this->certificate, [
            'data_object_formats' => [['reference' => '#missing']],
            'signature' => ['references' => [['uri' => '#A', 'id' => 'ref-a']]],
        ]);
    }

    public function testCommitmentThatIsNotAReferenceOfTheSignatureIsRefused(): void
    {
        $this->expectException(XadesException::class);
        $this->expectExceptionMessage('CommitmentTypeIndication');

        $this->signer->sign(self::DOCUMENT, $this->certificate, [
            'commitment_type_indications' => [['type' => ['identifier' => 'urn:c'], 'object_references' => ['#missing']]],
        ]);
    }

    public function testReferenceThatIsNotAnArrayIsNotAnId(): void
    {
        $this->expectException(XadesException::class);

        $this->signer->sign(self::DOCUMENT, $this->certificate, [
            'data_object_formats' => [['reference' => '#r']],
            'signature' => ['references' => ['#A']],
        ]);
    }

    public function testVersionThatIsNotSupportedIsRefused(): void
    {
        $this->expectException(XadesException::class);

        $this->signer->sign(self::DOCUMENT, $this->certificate, ['version' => '9.9']);
    }

    public function testOptionsOfTheSignatureAreNotKeptForTheNextOne(): void
    {
        $this->signer->sign(self::DOCUMENT, $this->certificate, ['signature_id' => 'one', 'signing_time' => '2020-01-01 00:00:00']);
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate);

        $xpath = $this->xpath($signed);
        $this->assertSame('xades-signature-1', $xpath->text('//ds:Signature/@Id'));
        $this->assertSame('2026-01-02T03:04:05Z', $xpath->text('//xades:SigningTime'));
    }

    public function testOptionsCanBeResolvedByTheOptionsClass(): void
    {
        $options = XadesOptions::resolve(['signature_id' => 'x'], new VersionRegistry());

        $this->assertSame('x', $options->signatureId);
    }

    public function testPropertiesAreSignedWithTheCanonicalForm(): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate);

        $this->assertSame(
            'http://www.w3.org/TR/2001/REC-xml-c14n-20010315',
            $this->xpath($signed)->text('//ds:Reference[@Type="' . QualifyingPropertiesBuilder::SIGNED_PROPERTIES_TYPE . '"]/ds:Transforms/ds:Transform/@Algorithm')
        );
    }

    public function testEveryReferenceOfTheSignatureIsKeptAndTheOneOfThePropertiesIsTheLast(): void
    {
        $signed = $this->signer->sign('<Root><Doc Id="A"/><Doc Id="B"/></Root>', $this->certificate, ['signature' => ['references' => [
            ['uri' => '#A', 'id' => 'ra'],
            ['uri' => '#B', 'id' => 'rb'],
        ]]]);

        $xpath = $this->xpath($signed);
        $this->assertSame(3, $xpath->count('//ds:SignedInfo/ds:Reference'));
        $this->assertSame('#A', $xpath->text('//ds:SignedInfo/ds:Reference[1]/@URI'));
        $this->assertSame('#B', $xpath->text('//ds:SignedInfo/ds:Reference[2]/@URI'));
        $this->assertSame('#xades-signature-1-signed-properties', $xpath->text('//ds:SignedInfo/ds:Reference[3]/@URI'));
        $this->assertTrue($this->validator->validate($signed)->isValid());
    }

    public function testEveryObjectOfTheSignatureIsKeptAndTheOneOfThePropertiesIsTheLast(): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, ['signature' => ['objects' => [['xml' => '<One>1</One>'], ['xml' => '<Two>2</Two>']]]]);

        $xpath = $this->xpath($signed);
        $this->assertSame(3, $xpath->count('//ds:Signature/ds:Object'));
        $this->assertSame('1', $xpath->text('//ds:Signature/ds:Object[1]'));
        $this->assertSame('2', $xpath->text('//ds:Signature/ds:Object[2]'));
        $this->assertSame(1, $xpath->count('//ds:Signature/ds:Object[3]/xades:QualifyingProperties'));
    }

    /**
     * @return array<string, array{array<string, mixed>, string}>
     */
    public static function keyTypeProvider(): array
    {
        return [
            'ec' => [['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'], 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256'],
            'dsa' => [['private_key_type' => OPENSSL_KEYTYPE_DSA, 'private_key_bits' => 1024], 'http://www.w3.org/2009/xmldsig11#dsa-sha256'],
        ];
    }

    /**
     * @param array<string, mixed> $key
     */
    #[DataProvider('keyTypeProvider')]
    public function testSignatureAlgorithmFollowsTheTypeOfTheKey(array $key, string $algorithm): void
    {
        $pair = openssl_pkey_new($key);
        $this->assertInstanceOf(OpenSSLAsymmetricKey::class, $pair);
        $request = openssl_csr_new(['CN' => 'Key Bot'], $pair, ['digest_alg' => 'sha256']);
        $this->assertInstanceOf(OpenSSLCertificateSigningRequest::class, $request);
        // The request takes the key by reference.
        $this->assertInstanceOf(OpenSSLAsymmetricKey::class, $pair);
        $x509 = openssl_csr_sign($request, null, $pair, 1, ['digest_alg' => 'sha256']);
        $this->assertNotFalse($x509);
        openssl_x509_export($x509, $pem);
        openssl_pkey_export($pair, $private);
        $certificate = (new CertificateLoader())->loadFromArray(['cert' => $pem, 'pkey' => $private]);

        $signed = $this->signer->sign(self::DOCUMENT, $certificate);

        $this->assertSame($algorithm, $this->xpath($signed)->text('//ds:SignatureMethod/@Algorithm'));
        $this->assertTrue($this->validator->validate($signed)->isValid());
    }

    public function testCertificatesOfTheChainAreInTheSignedPropertiesWhenTheyAreAsked(): void
    {
        $issuer = (new CertificateFaker(new CertificateLoader()))->createFake('1-9', 'Issuer Bot');
        $withChain = (new CertificateLoader())->loadFromArray([
            'cert' => $this->certificate->getCertificate(),
            'pkey' => $this->certificate->getPrivateKey(),
            'chain' => [$issuer->getCertificate()],
        ]);

        $without = $this->signer->sign(self::DOCUMENT, $withChain);
        $with = $this->signer->sign(self::DOCUMENT, $withChain, ['certificate_chain' => true]);

        $this->assertSame(1, $this->xpath($without)->count('//xades:Cert'));
        $this->assertSame(2, $this->xpath($with)->count('//xades:Cert'));
        $this->assertTrue($this->validator->validate($with)->isValid());
    }

    public function testCommitmentQualifiersAreWrittenOnlyWhenTheyAreGiven(): void
    {
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, ['commitment_type_indications' => [
            ['type' => ['identifier' => 'urn:with'], 'qualifiers' => ['q1', 'q2']],
            ['type' => ['identifier' => 'urn:without']],
        ]]);

        $xpath = $this->xpath($signed);
        $this->assertSame(1, $xpath->count('//xades:CommitmentTypeQualifiers'));
        $this->assertSame(2, $xpath->count('//xades:CommitmentTypeIndication[1]/xades:CommitmentTypeQualifiers/xades:CommitmentTypeQualifier'));
        $this->assertSame('q2', $xpath->text('//xades:CommitmentTypeQualifier[2]'));
        $this->assertSame(0, $xpath->count('//xades:CommitmentTypeIndication[2]/xades:CommitmentTypeQualifiers'));
    }

    public function testTextContentIsNotXmlByDefault(): void
    {
        $this->assertFalse((new XmlContent('text'))->isXml);
    }

    public function testRootOfThePropertiesDeclaresTheNamespaces(): void
    {
        $xml = $this->signer->options($this->certificate)['objects'][0]['xml'];

        $this->assertMatchesRegularExpression('/^<xades:QualifyingProperties [^>]*xmlns:xades="' . preg_quote(self::NS, '/') . '"/', $xml);
        $this->assertMatchesRegularExpression('/^<xades:QualifyingProperties [^>]*xmlns:ds="http:\/\/www\.w3\.org\/2000\/09\/xmldsig#"/', $xml);
        $this->assertStringContainsString('<ds:DigestMethod', $xml);
    }
}
