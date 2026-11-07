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

use DateTime;
use DateTimeImmutable;
use Derafu\Xades\Exception\XadesException;
use Derafu\Xades\Service\VersionRegistry;
use Derafu\Xades\Support\XadesOptions;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesNamespace;
use PHPUnit\Framework\TestCase;

#[CoversClass(XadesOptions::class)]
#[UsesNamespace('Derafu')]
final class XadesOptionsTest extends TestCase
{
    private const string DIGEST = 'sha256';

    /**
     * @param array<string, mixed> $options
     */
    private function resolve(array $options): XadesOptions
    {
        return XadesOptions::resolve($options, new VersionRegistry());
    }

    public function testDefaults(): void
    {
        $options = $this->resolve([]);

        $this->assertNull($options->version);
        $this->assertNull($options->signatureId);
        $this->assertNull($options->signedPropertiesId);
        $this->assertNull($options->qualifyingPropertiesId);
        $this->assertNull($options->signingTime);
        $this->assertSame(self::DIGEST, $options->certificateDigestAlgorithm);
        $this->assertFalse($options->certificateChain);
        $this->assertNull($options->signaturePolicy);
        $this->assertNull($options->productionPlace);
        $this->assertNull($options->signerRole);
        $this->assertSame([], $options->dataObjectFormats);
        $this->assertSame([], $options->commitments);
        $this->assertSame([], $options->signature);
    }

    public function testSigningTimeIsADate(): void
    {
        $fromText = $this->resolve(['signing_time' => '2026-01-02 03:04:05 UTC'])->signingTime;
        $fromObject = $this->resolve(['signing_time' => new DateTime('2026-01-02 03:04:05 UTC')])->signingTime;

        $this->assertInstanceOf(DateTimeImmutable::class, $fromText);
        $this->assertInstanceOf(DateTimeImmutable::class, $fromObject);
        $this->assertSame(1767323045, $fromText->getTimestamp());
        $this->assertSame(1767323045, $fromObject->getTimestamp());
    }

    public function testPolicyWithADigestInsteadOfADocument(): void
    {
        $digest = base64_encode(hash('sha512', 'x', true));

        $policy = $this->resolve(['signature_policy' => ['identifier' => 'urn:p', 'digest_algorithm' => 'sha512', 'digest' => $digest]])->signaturePolicy;

        $this->assertNotNull($policy);
        $this->assertSame($digest, $policy->digest);
        $this->assertSame('sha512', $policy->digestAlgorithm);
    }

    public function testPlaceIsRead(): void
    {
        $place = $this->resolve(['signature_production_place' => ['city' => 'Santiago', 'street_address' => 'Calle 1', 'state_or_province' => 'RM', 'postal_code' => '8320000', 'country_name' => 'Chile']])->productionPlace;

        $this->assertNotNull($place);
        $this->assertSame('Santiago', $place->city);
        $this->assertSame('Calle 1', $place->streetAddress);
        $this->assertSame('RM', $place->stateOrProvince);
        $this->assertSame('8320000', $place->postalCode);
        $this->assertSame('Chile', $place->countryName);
    }

    public function testPolicyImplied(): void
    {
        $policy = $this->resolve(['signature_policy' => 'implied'])->signaturePolicy;

        $this->assertNotNull($policy);
        $this->assertNull($policy->identifier);
    }

    public function testQualifiersOfThePolicyAreUrisOrNotices(): void
    {
        $policy = $this->resolve(['signature_policy' => [
            'identifier' => 'urn:p',
            'document' => 'x',
            'qualifiers' => ['http://a', ['uri' => 'http://b'], ['user_notice' => ['organization' => 'O', 'numbers' => [1], 'text' => 't']]],
        ]])->signaturePolicy;

        $this->assertNotNull($policy);
        $this->assertCount(3, $policy->qualifiers);
        $this->assertSame('http://a', $policy->qualifiers[0]->uri);
        $this->assertSame('http://b', $policy->qualifiers[1]->uri);
        $this->assertSame('O', $policy->qualifiers[2]->notice?->organization);
        $this->assertSame([1], $policy->qualifiers[2]->notice->numbers);
    }

    public function testContentsAreTextsOrXml(): void
    {
        $role = $this->resolve(['signer_role' => [
            'claimed_roles' => ['text', ['xml' => '<a:b xmlns:a="urn:a"/>']],
            'certified_roles' => [base64_encode('x'), ['certificate' => base64_encode('y'), 'id' => 'i1', 'encoding' => 'DER']],
            'signed_assertions' => ['assertion'],
        ]])->signerRole;

        $this->assertNotNull($role);
        $this->assertFalse($role->claimed[0]->isXml);
        $this->assertTrue($role->claimed[1]->isXml);
        $this->assertSame('i1', $role->certified[1]->id);
        $this->assertSame('DER', $role->certified[1]->encoding);
        $this->assertSame('assertion', $role->assertions[0]->value);
    }

    public function testCommitmentsAndFormatsAreRead(): void
    {
        $options = $this->resolve([
            'data_object_formats' => [['reference' => '#a', 'object_identifier' => ['identifier' => 'urn:o', 'qualifier' => 'OIDAsURI', 'description' => 'd', 'documentation_references' => ['http://d']]]],
            'commitment_type_indications' => [['type' => ['identifier' => 'urn:c'], 'object_references' => ['#a'], 'qualifiers' => ['q']]],
        ]);

        $this->assertSame('#a', $options->dataObjectFormats[0]->objectReference);
        $this->assertSame('OIDAsURI', $options->dataObjectFormats[0]->objectIdentifier?->qualifier);
        $this->assertSame(['#a'], $options->commitments[0]->objectReferences);
    }

    /**
     * @return array<string, array{array<string, mixed>, string}>
     */
    public static function invalidProvider(): array
    {
        $policy = static fn (array $changes): array => ['signature_policy' => $changes + ['identifier' => 'urn:p', 'document' => 'x']];
        $role = static fn (array $changes): array => ['signer_role' => $changes];
        $format = static fn (array $changes): array => ['data_object_formats' => [$changes + ['reference' => '#a']]];
        $commitment = static fn (array $changes): array => ['commitment_type_indications' => [$changes + ['type' => ['identifier' => 'urn:c']]]];

        return [
            'unknown option' => [['nope' => 1], 'nope'],
            'version not supported' => [['version' => '9.9'], 'version'],
            'version not a string' => [['version' => 9], 'version'],
            'id with spaces' => [['signature_id' => 'a b'], 'identifier'],
            'id starting with a number' => [['signed_properties_id' => '1a'], 'identifier'],
            'qualifying properties id invalid' => [['qualifying_properties_id' => '#a'], 'identifier'],
            'signing time not a date' => [['signing_time' => 'not a date'], 'signing_time'],
            'signing time of other type' => [['signing_time' => 12], 'signing_time'],
            'certificate digest unknown' => [['certificate_digest_algorithm' => 'md5'], 'certificate_digest_algorithm'],
            'chain not a bool' => [['certificate_chain' => 'yes'], 'certificate_chain'],
            'signature not an array' => [['signature' => 'x'], 'signature'],
            'signature objects not a list' => [['signature' => ['objects' => 'x']], 'objects'],
            'policy a text that is not implied' => [['signature_policy' => 'other'], 'signature_policy'],
            'policy with an unknown key' => [$policy(['x' => 1]), 'x'],
            'policy digest algorithm unknown' => [$policy(['digest_algorithm' => 'md5']), 'digest_algorithm'],
            'policy digest algorithm not a string' => [$policy(['digest_algorithm' => 1]), 'digest_algorithm'],
            'policy without digest nor document' => [['signature_policy' => ['identifier' => 'urn:p']], 'digest'],
            'policy with digest and document' => [$policy(['digest' => base64_encode(hash('sha256', 'x', true))]), 'digest'],
            'policy document not a string' => [['signature_policy' => ['identifier' => 'urn:p', 'document' => ['x']]], 'document'],
            'policy digest of another size' => [['signature_policy' => ['identifier' => 'urn:p', 'digest' => base64_encode('short')]], 'digest'],
            'policy digest not a string' => [['signature_policy' => ['identifier' => 'urn:p', 'digest' => 5]], 'digest'],
            'policy without identifier' => [['signature_policy' => ['document' => 'x']], 'identifier'],
            'policy blank identifier' => [$policy(['identifier' => ' ']), 'identifier'],
            'policy qualifier of identifier invalid' => [$policy(['identifier_qualifier' => 'Other']), 'OIDAsURI'],
            'policy description not a string' => [$policy(['description' => 1]), 'description'],
            'policy documentation not a list' => [$policy(['documentation_references' => 'x']), 'documentation_references'],
            'policy documentation not texts' => [$policy(['documentation_references' => [1]]), 'documentation_references'],
            'policy transforms not texts' => [$policy(['transforms' => [1]]), 'transforms'],
            'policy qualifiers not a list' => [$policy(['qualifiers' => 'x']), 'qualifiers'],
            'policy qualifier not text nor array' => [$policy(['qualifiers' => [1]]), 'qualifier'],
            'policy qualifier with an unknown key' => [$policy(['qualifiers' => [['x' => 1]]]), 'x'],
            'policy qualifier with both' => [$policy(['qualifiers' => [['uri' => 'a', 'user_notice' => []]]]), 'only one'],
            'policy qualifier with none' => [$policy(['qualifiers' => [[]]]), 'only one'],
            'policy qualifier uri not a string' => [$policy(['qualifiers' => [['uri' => 5]]]), 'uri'],
            'policy notice not an array' => [$policy(['qualifiers' => [['user_notice' => 'x']]]), 'user_notice'],
            'policy notice with an unknown key' => [$policy(['qualifiers' => [['user_notice' => ['x' => 1]]]]), 'x'],
            'policy notice numbers not a list' => [$policy(['qualifiers' => [['user_notice' => ['organization' => 'o', 'numbers' => 'x']]]]), 'numbers'],
            'policy notice numbers not integers' => [$policy(['qualifiers' => [['user_notice' => ['organization' => 'o', 'numbers' => ['1']]]]]), 'integers'],
            'policy notice numbers without organization' => [$policy(['qualifiers' => [['user_notice' => ['numbers' => [1]]]]]), 'organization'],
            'policy notice organization not a string' => [$policy(['qualifiers' => [['user_notice' => ['organization' => 1]]]]), 'organization'],
            'policy notice text not a string' => [$policy(['qualifiers' => [['user_notice' => ['text' => 1]]]]), 'text'],
            'place without fields' => [['signature_production_place' => []], 'at least one'],
            'place with an unknown key' => [['signature_production_place' => ['city' => 'a', 'x' => 1]], 'x'],
            'place field not a string' => [['signature_production_place' => ['city' => 1]], 'city'],
            'role without anything' => [$role([]), 'signer_role'],
            'role with an unknown key' => [$role(['claimed_roles' => ['a'], 'x' => 1]), 'x'],
            'role claimed not a list' => [$role(['claimed_roles' => 'a']), 'claimed_roles'],
            'role claimed of other type' => [$role(['claimed_roles' => [1]]), 'claimed role'],
            'role claimed xml empty' => [$role(['claimed_roles' => [['xml' => ' ']]]), 'claimed role'],
            'role claimed with an unknown key' => [$role(['claimed_roles' => [['x' => 1]]]), 'x'],
            'role claimed xml not well formed' => [$role(['claimed_roles' => [['xml' => '<a>']]]), 'well formed'],
            'role claimed xml with an undeclared prefix' => [$role(['claimed_roles' => [['xml' => '<a:b/>']]]), 'well formed'],
            'role certified not base64' => [$role(['certified_roles' => ['not base64!']]), 'base64'],
            'role certified empty' => [$role(['certified_roles' => ['']]), 'base64'],
            'role certified of other type' => [$role(['certified_roles' => [1]]), 'certified role'],
            'role certified without certificate' => [$role(['certified_roles' => [['id' => 'a']]]), 'certificate'],
            'role certified with an unknown key' => [$role(['certified_roles' => [['certificate' => 'AAAA', 'x' => 1]]]), 'x'],
            'role certified id invalid' => [$role(['certified_roles' => [['certificate' => 'AAAA', 'id' => 'a b']]]), 'id'],
            'role certified encoding not a string' => [$role(['certified_roles' => [['certificate' => 'AAAA', 'encoding' => 1]]]), 'encoding'],
            'role assertion of other type' => [$role(['signed_assertions' => [1]]), 'signed assertion'],
            'formats not a list' => [['data_object_formats' => ['a' => 1]], 'data_object_formats'],
            'format not an array' => [['data_object_formats' => ['x']], 'data_object_formats[0]'],
            'format with an unknown key' => [$format(['x' => 1]), 'x'],
            'format without reference' => [['data_object_formats' => [['description' => 'd']]], 'reference'],
            'format reference without hash' => [$format(['reference' => 'a']), 'reference'],
            'format reference not a string' => [$format(['reference' => 1]), 'reference'],
            'format description not a string' => [$format(['description' => 1]), 'description'],
            'format mime type not a string' => [$format(['mime_type' => 1]), 'mime_type'],
            'format encoding not a string' => [$format(['encoding' => 1]), 'encoding'],
            'format identifier not an array' => [$format(['object_identifier' => 'x']), 'object_identifier'],
            'format identifier with an unknown key' => [$format(['object_identifier' => ['identifier' => 'a', 'x' => 1]]), 'x'],
            'commitments not a list' => [['commitment_type_indications' => ['a' => 1]], 'commitment_type_indications'],
            'commitment not an array' => [['commitment_type_indications' => ['x']], 'commitment_type_indications[0]'],
            'commitment with an unknown key' => [$commitment(['x' => 1]), 'x'],
            'commitment without type' => [['commitment_type_indications' => [[]]], 'type'],
            'commitment references not texts' => [$commitment(['object_references' => [1]]), 'object_references'],
            'commitment reference without hash' => [$commitment(['object_references' => ['a']]), 'object_references'],
            'commitment qualifiers not a list' => [$commitment(['qualifiers' => 'x']), 'qualifiers'],
            'commitment qualifier of other type' => [$commitment(['qualifiers' => [1]]), 'qualifier'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[DataProvider('invalidProvider')]
    public function testOptionsThatAreNotValidAreRefused(array $options, string $mention): void
    {
        try {
            $this->resolve($options);
            $this->fail('The options are not valid.');
        } catch (XadesException $e) {
            $this->assertStringContainsString($mention, $e->getMessage());
            $this->assertStringContainsString('The options of the signature are not valid', $e->getMessage());
        }
    }
}
