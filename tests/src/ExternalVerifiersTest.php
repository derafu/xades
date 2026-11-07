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
use Derafu\Xades\Service\XadesSigner;
use Derafu\Xades\Service\XadesValidator;
use Derafu\Xades\Support\QualifyingPropertiesBuilder;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesNamespace;
use PHPUnit\Framework\TestCase;

/**
 * Signatures made by this package, verified with implementations that are not
 * this package, and signatures made by them, validated with the package.
 *
 * `xmlsec1` verifies the XML Signature of the document; `signxml` also checks
 * the semantics of XAdES (the certificate of the signer and the signed
 * properties). The tests are skipped if they are not installed: `signxml` is
 * found in the Python of the environment variable `XADES_PYTHON`, or in
 * `python3`.
 */
#[CoversClass(XadesSigner::class)]
#[CoversClass(XadesValidator::class)]
#[UsesNamespace('Derafu')]
final class ExternalVerifiersTest extends TestCase
{
    use UsesXades;

    private string $directory;

    protected function setUp(): void
    {
        $this->createServices();
        $this->directory = sys_get_temp_dir() . '/derafu-xades-' . bin2hex(random_bytes(6));
        mkdir($this->directory);
        file_put_contents($this->directory . '/key.pem', $this->certificate->getPrivateKey());
        file_put_contents($this->directory . '/cert.pem', $this->certificate->getCertificate());
    }

    protected function tearDown(): void
    {
        foreach (glob($this->directory . '/*') ?: [] as $file) {
            unlink($file);
        }
        rmdir($this->directory);
    }

    private function requireXmlsec(): void
    {
        exec('command -v xmlsec1', $output, $status);
        if ($status !== 0) {
            $this->markTestSkipped('The xmlsec1 command is not installed.');
        }
    }

    private function requireSignxml(): string
    {
        $python = getenv('XADES_PYTHON') ?: 'python3';
        exec(escapeshellarg($python) . ' -c "import signxml" 2>&1', $output, $status);
        if ($status !== 0) {
            $this->markTestSkipped('signxml is not installed in ' . $python . '.');
        }

        return $python;
    }

    /**
     * Runs a command that has to succeed.
     */
    private function runCommand(string $command): string
    {
        exec($command . ' 2>&1', $lines, $status);
        $this->assertSame(0, $status, implode("\n", $lines));

        return implode("\n", $lines);
    }

    private function fixture(string $name): string
    {
        return escapeshellarg(dirname(__DIR__) . '/fixtures/signxml/' . $name);
    }

    #[DataProvider('versionProvider')]
    public function testXmlsecVerifiesTheSignatureOfTheDocument(string $version): void
    {
        $this->requireXmlsec();
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, self::fullOptions($version));
        file_put_contents($this->directory . '/signed.xml', $signed);

        $output = $this->runCommand(
            'xmlsec1 --verify --insecure --id-attr:Id Doc --id-attr:Id ' . escapeshellarg(self::NS . ':SignedProperties')
            . ' ' . escapeshellarg($this->directory . '/signed.xml')
        );

        $this->assertStringContainsString('OK', $output);
    }

    #[DataProvider('versionProvider')]
    public function testXmlsecDetectsAChangeInTheSignedProperties(string $version): void
    {
        $this->requireXmlsec();
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, ['version' => $version, 'signature_policy' => 'implied']);
        file_put_contents($this->directory . '/signed.xml', str_replace('<xades:SignaturePolicyImplied', '<xades:SignaturePolicyImplied x="1"', $signed));

        exec('xmlsec1 --verify --insecure --id-attr:Id ' . escapeshellarg(self::NS . ':SignedProperties') . ' ' . escapeshellarg($this->directory . '/signed.xml') . ' 2>&1', $lines, $status);

        $this->assertNotSame(0, $status);
    }

    #[DataProvider('versionProvider')]
    public function testSignatureMadeByXmlsecIsValidated(string $version): void
    {
        $this->requireXmlsec();
        $options = $this->signer->options($this->certificate, ['version' => $version, 'signing_time' => '2026-01-02 03:04:05 UTC']);
        $ds = 'http://www.w3.org/2000/09/xmldsig#';
        $c14n = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315';
        $sha = 'http://www.w3.org/2001/04/xmlenc#sha256';
        $reference = static fn (string $uri, string $type = ''): string => '<ds:Reference URI="' . $uri . '"' . ($type !== '' ? ' Type="' . $type . '"' : '')
            . '><ds:Transforms><ds:Transform Algorithm="' . $c14n . '"/></ds:Transforms><ds:DigestMethod Algorithm="' . $sha . '"/><ds:DigestValue/></ds:Reference>';
        $template = '<Root><Doc Id="A"><V>1</V></Doc><ds:Signature xmlns:ds="' . $ds . '" Id="' . $options['signature_id'] . '"><ds:SignedInfo>'
            . '<ds:CanonicalizationMethod Algorithm="' . $c14n . '"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
            . $reference('#A') . $reference('#' . $options['signature_id'] . '-signed-properties', QualifyingPropertiesBuilder::SIGNED_PROPERTIES_TYPE)
            . '</ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:KeyName>key</ds:KeyName><ds:X509Data/></ds:KeyInfo><ds:Object>' . $options['objects'][0]['xml'] . '</ds:Object></ds:Signature></Root>';
        file_put_contents($this->directory . '/template.xml', $template);

        $this->runCommand(
            'xmlsec1 --sign --privkey-pem:key ' . escapeshellarg($this->directory . '/key.pem') . ',' . escapeshellarg($this->directory . '/cert.pem')
            . ' --id-attr:Id Doc --id-attr:Id ' . escapeshellarg(self::NS . ':SignedProperties')
            . ' --output ' . escapeshellarg($this->directory . '/signed.xml') . ' ' . escapeshellarg($this->directory . '/template.xml')
        );
        $signed = file_get_contents($this->directory . '/signed.xml');
        $this->assertIsString($signed);

        $report = $this->validator->validate($signed);

        $this->assertSame([], array_map(static fn ($e) => $e->getMessage(), $report->getIssues()));
        $this->assertTrue($report->areSignaturesValid());
    }

    #[DataProvider('versionProvider')]
    public function testSignxmlVerifiesTheSignatureAndTheProperties(string $version): void
    {
        $python = $this->requireSignxml();
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, self::fullOptions($version));
        file_put_contents($this->directory . '/signed.xml', $signed);

        $output = $this->runCommand(escapeshellarg($python) . ' ' . $this->fixture('verify.py') . ' ' . escapeshellarg($this->directory . '/signed.xml') . ' 2');

        $this->assertStringContainsString('OK', $output);
    }

    #[DataProvider('versionProvider')]
    public function testSignxmlRefusesTheDocumentIfTheCertificateOfThePropertiesChanges(string $version): void
    {
        $python = $this->requireSignxml();
        $signed = $this->signer->sign(self::DOCUMENT, $this->certificate, ['version' => $version]);
        $signed = self::mutate($signed, static fn (\DOMXPath $x) => self::node($x, '//xades:CertDigest/ds:DigestValue')->nodeValue = base64_encode(hash('sha256', 'other', true)));
        file_put_contents($this->directory . '/signed.xml', $signed);

        exec(escapeshellarg($python) . ' ' . $this->fixture('verify.py') . ' ' . escapeshellarg($this->directory . '/signed.xml') . ' 2 2>&1', $lines, $status);

        $this->assertNotSame(0, $status);
    }

    public function testSignatureMadeBySignxmlIsValidated(): void
    {
        $python = $this->requireSignxml();
        $this->runCommand(escapeshellarg($python) . ' ' . $this->fixture('sign.py') . ' ' . escapeshellarg($this->directory . '/key.pem') . ' ' . escapeshellarg($this->directory . '/cert.pem') . ' ' . escapeshellarg($this->directory . '/signed.xml'));
        $signed = file_get_contents($this->directory . '/signed.xml');
        $this->assertIsString($signed);

        $report = $this->strictValidator->validate($signed);

        $this->assertSame([], array_map(static fn ($e) => $e->getMessage(), $report->getIssues()));
        $this->assertTrue($report->areSignaturesValid());
    }
}
