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
use Derafu\Xades\Property\AttributeCertificate;
use Derafu\Xades\Property\ProductionPlace;
use Derafu\Xades\Property\SignerRole;
use Derafu\Xades\Property\XmlContent;
use Derafu\Xades\Service\VersionRegistry;
use Derafu\Xades\Support\Dom;
use Derafu\Xades\Support\XmlWriter;
use Derafu\Xades\Version\AbstractVersion;
use Derafu\Xades\Version\Version132;
use Derafu\Xades\Version\Version132Rev201601;
use DOMDocument;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesNamespace;
use PHPUnit\Framework\TestCase;

#[CoversClass(VersionRegistry::class)]
#[CoversClass(Version132::class)]
#[CoversClass(Version132Rev201601::class)]
#[CoversClass(AbstractVersion::class)]
#[CoversClass(XmlWriter::class)]
#[CoversClass(Dom::class)]
#[CoversClass(XadesException::class)]
#[UsesNamespace('Derafu')]
final class VersionsTest extends TestCase
{
    use UsesXades;

    public function testRegistryHasBothVersions(): void
    {
        $registry = new VersionRegistry();

        $this->assertSame(['1.3.2', '1.3.2-201601'], array_keys($registry->all()));
        $this->assertInstanceOf(Version132::class, $registry->get('1.3.2'));
        $this->assertInstanceOf(Version132Rev201601::class, $registry->get('1.3.2-201601'));
    }

    public function testRegistryGivesTheDefaultVersion(): void
    {
        $this->assertSame('1.3.2', (new VersionRegistry())->get()->getId());
        $this->assertSame('1.3.2-201601', (new VersionRegistry('1.3.2-201601'))->get(null)->getId());
    }

    public function testRegistryRefusesAVersionThatItDoesNotHave(): void
    {
        $this->expectException(XadesException::class);
        $this->expectExceptionMessage('The version "9.9" of XAdES is not supported. The supported ones are: 1.3.2, 1.3.2-201601.');

        (new VersionRegistry())->get('9.9');
    }

    public function testRegistryRefusesADefaultThatItDoesNotHave(): void
    {
        $this->expectException(XadesException::class);

        new VersionRegistry('0');
    }

    public function testVersionsShareTheNamespaceAndHaveTheirNames(): void
    {
        $one = new Version132();
        $two = new Version132Rev201601();

        $this->assertSame(self::NS, $one->getNamespace());
        $this->assertSame(self::NS, $two->getNamespace());
        $this->assertSame('SigningCertificate', $one->getSigningCertificateName());
        $this->assertSame('SigningCertificateV2', $two->getSigningCertificateName());
        $this->assertSame('SignatureProductionPlace', $one->getProductionPlaceName());
        $this->assertSame('SignatureProductionPlaceV2', $two->getProductionPlaceName());
        $this->assertSame('SignerRole', $one->getSignerRoleName());
        $this->assertSame('SignerRoleV2', $two->getSignerRoleName());
    }

    public function testVersion132RefusesTheStreetAddress(): void
    {
        $this->expectException(XadesException::class);
        $this->expectExceptionMessage('The street address of the place of the signature is not in the version 1.3.2 of XAdES.');

        (new Version132())->writeProductionPlace(new XmlWriter(self::NS), new ProductionPlace(streetAddress: 'Calle 1'));
    }

    public function testVersion132RefusesTheSignedAssertions(): void
    {
        $this->expectException(XadesException::class);
        $this->expectExceptionMessage('The signed assertions of the role of the signer are not in the version 1.3.2 of XAdES.');

        (new Version132())->writeSignerRole(new XmlWriter(self::NS), new SignerRole(assertions: [new XmlContent('a')]));
    }

    public function testVersion132Rev201601WritesTheStreetAddress(): void
    {
        $writer = new XmlWriter(self::NS);

        $place = (new Version132Rev201601())->writeProductionPlace($writer, new ProductionPlace('Santiago', 'Calle 1'));

        $this->assertSame('Calle 1', Dom::text($place, 'StreetAddress', self::NS));
        $this->assertSame('Santiago', Dom::text($place, 'City', self::NS));
    }

    public function testWriterWritesContentsAsTextOrXml(): void
    {
        $writer = new XmlWriter(self::NS, 'x');

        $text = $writer->element('A', ['k' => 'v', 'none' => null], $writer->content(new XmlContent('<b>')));
        $xml = $writer->element('B', [], $writer->content(new XmlContent('<q:c xmlns:q="urn:c"/>', true)));
        $root = $writer->root('Root', [], [$text, $xml, $writer->ds('D', [], 'd')]);
        $output = $writer->save($root);

        $this->assertStringContainsString('<x:A k="v">&lt;b&gt;</x:A>', $output);
        $this->assertStringContainsString('<x:B><q:c></q:c></x:B>', $output);
        $this->assertStringContainsString('xmlns:x="' . self::NS . '"', $output);
        $this->assertStringContainsString('>d</ds:D>', $output);
        $this->assertStringNotContainsString('none=', $output);
    }

    public function testDomFindsChildrenByNameAndNamespace(): void
    {
        $document = new DOMDocument();
        $document->loadXML('<r xmlns:a="urn:a" xmlns:b="urn:b"><a:x>1</a:x><b:x> 2 </b:x><a:x>3</a:x>text</r>');
        $root = $document->documentElement;
        $this->assertNotNull($root);

        $this->assertCount(3, Dom::children($root, 'x'));
        $this->assertCount(2, Dom::children($root, 'x', 'urn:a'));
        $this->assertSame(' 2 ', Dom::child($root, 'x', 'urn:b')?->textContent);
        $this->assertSame('2', Dom::text($root, 'x', 'urn:b'));
        $this->assertNull(Dom::child($root, 'y'));
        $this->assertNull(Dom::text($root, 'y'));
    }

    public function testVersion132WritesEveryFieldOfThePlaceThatIsGiven(): void
    {
        $writer = new XmlWriter(self::NS);

        $full = (new Version132())->writeProductionPlace($writer, new ProductionPlace('Santiago', null, 'RM', '8320000', 'Chile'));
        $city = (new Version132())->writeProductionPlace($writer, new ProductionPlace('Santiago'));

        $this->assertSame('Santiago', Dom::text($full, 'City', self::NS));
        $this->assertSame('RM', Dom::text($full, 'StateOrProvince', self::NS));
        $this->assertSame('8320000', Dom::text($full, 'PostalCode', self::NS));
        $this->assertSame('Chile', Dom::text($full, 'CountryName', self::NS));
        $this->assertSame('Santiago', Dom::text($city, 'City', self::NS));
        $this->assertCount(1, $city->childNodes);
    }

    public function testRevision201601WritesOnlyTheFieldsOfThePlaceThatAreGiven(): void
    {
        $place = (new Version132Rev201601())->writeProductionPlace(new XmlWriter(self::NS), new ProductionPlace(city: 'Santiago', countryName: 'Chile'));

        $this->assertCount(2, $place->childNodes);
        $this->assertSame('Chile', Dom::text($place, 'CountryName', self::NS));
    }

    /**
     * @return array<string, array{Version132|Version132Rev201601, string}>
     */
    public static function versionObjectProvider(): array
    {
        return [
            '1.3.2' => [new Version132(), 'CertifiedRoles'],
            '1.3.2-201601' => [new Version132Rev201601(), 'CertifiedRolesV2'],
        ];
    }

    #[DataProvider('versionObjectProvider')]
    public function testRoleWritesCertifiedRolesOnlyWhenItHasThem(AbstractVersion $version, string $name): void
    {
        $writer = new XmlWriter(self::NS);

        $without = $version->writeSignerRole($writer, new SignerRole([new XmlContent('c')]));
        $with = $version->writeSignerRole($writer, new SignerRole([new XmlContent('c')], [new AttributeCertificate('QQ==')]));

        $this->assertNull(Dom::child($without, $name, self::NS));
        $this->assertNotNull(Dom::child($with, $name, self::NS));
    }

    public function testRevision201601WritesTheSignedAssertionsOnlyWhenTheRoleHasThem(): void
    {
        $writer = new XmlWriter(self::NS);
        $version = new Version132Rev201601();

        $without = $version->writeSignerRole($writer, new SignerRole([new XmlContent('c')]));
        $with = $version->writeSignerRole($writer, new SignerRole([new XmlContent('c')], [], [new XmlContent('a')]));

        $this->assertNull(Dom::child($without, 'SignedAssertions', self::NS));
        $this->assertNotNull(Dom::child($with, 'SignedAssertions', self::NS));
    }

    public function testWriterWritesTheElementsOfXmlSignatureWithTheirPrefixAndTheNamespacesInTheRoot(): void
    {
        $writer = new XmlWriter(self::NS);

        $root = $writer->root('QualifyingProperties', ['Target' => '#a'], [
            $writer->element('A', [], [$writer->ds('D1', [], 'x'), $writer->ds('D2', [], 'y')]),
        ]);

        $this->assertSame(
            '<xades:QualifyingProperties xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:xades="' . self::NS . '" Target="#a">'
            . '<xades:A><ds:D1>x</ds:D1><ds:D2>y</ds:D2></xades:A></xades:QualifyingProperties>',
            $writer->save($root)
        );
    }

    public function testRootDeclaresTheNamespaceOfXmlSignatureEvenIfItDoesNotUseIt(): void
    {
        $writer = new XmlWriter(self::NS);

        $output = $writer->save($writer->root('QualifyingProperties', [], [$writer->element('A')]));

        $this->assertSame(
            '<xades:QualifyingProperties xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:xades="' . self::NS . '"><xades:A></xades:A></xades:QualifyingProperties>',
            $output
        );
    }
}
