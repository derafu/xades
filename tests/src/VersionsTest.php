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
}
