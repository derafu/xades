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
use DOMDocument;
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

    public function testEveryVersionThatTheRegistryHasIsAccepted(): void
    {
        $this->assertSame('1.3.2', $this->resolve(['version' => '1.3.2'])->version);
        $this->assertSame('1.3.2-201601', $this->resolve(['version' => '1.3.2-201601'])->version);
        $this->assertNull($this->resolve(['version' => null])->version);
    }

    public function testIdsAreKept(): void
    {
        $options = $this->resolve(['signature_id' => 'sig', 'signed_properties_id' => 'props', 'qualifying_properties_id' => 'qual']);

        $this->assertSame('sig', $options->signatureId);
        $this->assertSame('props', $options->signedPropertiesId);
        $this->assertSame('qual', $options->qualifyingPropertiesId);
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function roleProvider(): array
    {
        return [
            'only claimed roles' => [['claimed_roles' => ['a']]],
            'only certified roles' => [['certified_roles' => [base64_encode('x')]]],
            'only signed assertions' => [['signed_assertions' => ['a']]],
        ];
    }

    /**
     * @param array<string, mixed> $role
     */
    #[DataProvider('roleProvider')]
    public function testRoleWithOnlyOneKindOfContentIsAccepted(array $role): void
    {
        $this->assertNotNull($this->resolve(['signer_role' => $role])->signerRole);
    }

    public function testEveryFormatAndEveryCommitmentIsKept(): void
    {
        $options = $this->resolve([
            'data_object_formats' => [['reference' => '#a'], ['reference' => '#b']],
            'commitment_type_indications' => [['type' => ['identifier' => 'urn:a']], ['type' => ['identifier' => 'urn:b']]],
        ]);

        $this->assertCount(2, $options->dataObjectFormats);
        $this->assertSame('#b', $options->dataObjectFormats[1]->objectReference);
        $this->assertCount(2, $options->commitments);
        $this->assertSame('urn:b', $options->commitments[1]->type->identifier);
    }

    public function testListsOfTextsKeepEveryText(): void
    {
        $policy = $this->resolve(['signature_policy' => [
            'identifier' => 'urn:p',
            'document' => 'x',
            'transforms' => ['t1', 't2'],
            'documentation_references' => ['d1', 'd2'],
        ]])->signaturePolicy;
        $commitment = $this->resolve(['commitment_type_indications' => [['type' => ['identifier' => 'urn:c'], 'object_references' => ['#a', '#b']]]])->commitments[0];

        $this->assertNotNull($policy);
        $this->assertSame(['t1', 't2'], $policy->transforms);
        $this->assertSame(['d1', 'd2'], $policy->identifier?->documentationReferences);
        $this->assertSame(['#a', '#b'], $commitment->objectReferences);
    }

    public function testClaimedRoleXmlThatOnlyHasWarningsIsAccepted(): void
    {
        $role = $this->resolve(['signer_role' => ['claimed_roles' => [['xml' => '<a xmlns="relative"/>']]]])->signerRole;

        $this->assertTrue($role?->claimed[0]->isXml);
    }

    public function testErrorsOfLibxmlAreNotChangedByTheOptions(): void
    {
        $internal = libxml_use_internal_errors(true);
        try {
            libxml_clear_errors();
            (new DOMDocument())->loadXML('<broken>');
            $before = count(libxml_get_errors());

            $this->resolve(['signer_role' => ['claimed_roles' => [['xml' => '<a/>']]]]);
            $this->assertTrue(libxml_use_internal_errors());
            $this->assertCount(0, libxml_get_errors());
            $this->assertGreaterThan(0, $before);

            libxml_use_internal_errors(false);
            $this->resolve(['signer_role' => ['claimed_roles' => [['xml' => '<a/>']]]]);
            $this->assertFalse(libxml_use_internal_errors());
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($internal);
        }
    }

    public function testErrorsOfLibxmlOfAnXmlThatIsNotWellFormedAreNotLeftBehind(): void
    {
        $internal = libxml_use_internal_errors(true);
        try {
            libxml_clear_errors();

            try {
                $this->resolve(['signer_role' => ['claimed_roles' => [['xml' => '<a>']]]]);
                $this->fail('The xml is not well formed.');
            } catch (XadesException) {
                $this->assertSame([], libxml_get_errors());
            }
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($internal);
        }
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
            'id with spaces' => [['signature_id' => 'a b'], 'an identifier starts with a letter or an underscore and has only letters, numbers, underscores, hyphens and dots.'],
            'id starting with a number' => [['signed_properties_id' => '1a'], 'an identifier starts with a letter or an underscore and has only letters, numbers, underscores, hyphens and dots.'],
            'qualifying properties id invalid' => [['qualifying_properties_id' => '#a'], 'an identifier starts with a letter or an underscore and has only letters, numbers, underscores, hyphens and dots.'],
            'signature objects not a list' => [['signature' => ['objects' => 'x']], 'the option "objects" of "signature" must be a list.'],
            'policy a text that is not implied' => [['signature_policy' => 'other'], '"signature_policy" must be "implied" or an array with the policy.'],
            'policy with an unknown key' => [$policy(['x' => 1]), 'the key "x" of "signature_policy" is not valid; the valid ones are: identifier, identifier_qualifier, description, documentation_references, digest_algorithm, digest, document, transforms, qualifiers.'],
            'policy digest algorithm unknown' => [$policy(['digest_algorithm' => 'md5']), 'the "digest_algorithm" of "signature_policy" is not a supported algorithm.'],
            'policy digest algorithm not a string' => [$policy(['digest_algorithm' => 1]), 'the "digest_algorithm" of "signature_policy" is not a supported algorithm.'],
            'policy without digest nor document' => [['signature_policy' => ['identifier' => 'urn:p']], '"signature_policy" needs its "digest" (in base64) or its "document", and not both.'],
            'policy with digest and document' => [$policy(['digest' => base64_encode(hash('sha256', 'x', true))]), '"signature_policy" needs its "digest" (in base64) or its "document", and not both.'],
            'policy document not a string' => [['signature_policy' => ['identifier' => 'urn:p', 'document' => ['x']]], 'the "document" of "signature_policy" must be a string.'],
            'policy digest of another size' => [['signature_policy' => ['identifier' => 'urn:p', 'digest' => base64_encode('short')]], 'the "digest" of "signature_policy" must be the hash of its algorithm, in base64.'],
            'policy digest not a string' => [['signature_policy' => ['identifier' => 'urn:p', 'digest' => 5]], 'the "digest" of "signature_policy" must be the hash of its algorithm, in base64.'],
            'policy without identifier' => [['signature_policy' => ['document' => 'x']], 'the "identifier" of "signature_policy" is the OID or the URI of the object, and it is required.'],
            'policy blank identifier' => [$policy(['identifier' => ' ']), 'the "identifier" of "signature_policy" is the OID or the URI of the object, and it is required.'],
            'policy qualifier of identifier invalid' => [$policy(['identifier_qualifier' => 'Other']), 'the qualifier of the identifier of "signature_policy" must be OIDAsURI or OIDAsURN.'],
            'policy description not a string' => [$policy(['description' => 1]), 'the "description" of "signature_policy" must be a string.'],
            'policy documentation not a list' => [$policy(['documentation_references' => 'x']), 'the "documentation_references" of "signature_policy" must be a list.'],
            'policy documentation not texts' => [$policy(['documentation_references' => [1]]), 'the "documentation_references" of "signature_policy" must be a list of texts.'],
            'policy transforms not texts' => [$policy(['transforms' => [1]]), 'the "transforms" of "signature_policy" must be a list of texts.'],
            'policy qualifiers not a list' => [$policy(['qualifiers' => 'x']), 'the "qualifiers" of "signature_policy" must be a list.'],
            'policy qualifier not text nor array' => [$policy(['qualifiers' => [1]]), 'a qualifier of "signature_policy" is a text (its "uri"), or an array with its "uri" or its "user_notice".'],
            'policy qualifier with an unknown key' => [$policy(['qualifiers' => [['x' => 1]]]), 'the key "x" of a qualifier of "signature_policy" is not valid; the valid ones are: uri, user_notice.'],
            'policy qualifier with both' => [$policy(['qualifiers' => [['uri' => 'a', 'user_notice' => []]]]), 'a qualifier of "signature_policy" is a "uri" or a "user_notice", and only one.'],
            'policy qualifier with none' => [$policy(['qualifiers' => [[]]]), 'a qualifier of "signature_policy" is a "uri" or a "user_notice", and only one.'],
            'policy qualifier uri not a string' => [$policy(['qualifiers' => [['uri' => 5]]]), 'the "uri" of a qualifier of "signature_policy" must be a string.'],
            'policy notice not an array' => [$policy(['qualifiers' => [['user_notice' => 'x']]]), 'the value of the "user_notice" of a qualifier of "signature_policy" must be an array.'],
            'policy notice with an unknown key' => [$policy(['qualifiers' => [['user_notice' => ['x' => 1]]]]), 'the key "x" of the "user_notice" of a qualifier of "signature_policy" is not valid; the valid ones are: organization, numbers, text.'],
            'policy notice numbers not a list' => [$policy(['qualifiers' => [['user_notice' => ['organization' => 'o', 'numbers' => 'x']]]]), 'the "numbers" of a "user_notice" must be a list.'],
            'policy notice numbers not integers' => [$policy(['qualifiers' => [['user_notice' => ['organization' => 'o', 'numbers' => ['1']]]]]), 'the "numbers" of a "user_notice" must be integers.'],
            'policy notice numbers without organization' => [$policy(['qualifiers' => [['user_notice' => ['numbers' => [1]]]]]), 'a "user_notice" with "numbers" needs its "organization".'],
            'policy notice organization not a string' => [$policy(['qualifiers' => [['user_notice' => ['organization' => 1]]]]), 'the "organization" of a "user_notice" must be a string.'],
            'policy notice text not a string' => [$policy(['qualifiers' => [['user_notice' => ['text' => 1]]]]), 'the "text" of a "user_notice" must be a string.'],
            'place without fields' => [['signature_production_place' => []], '"signature_production_place" needs at least one of its fields.'],
            'place with an unknown key' => [['signature_production_place' => ['city' => 'a', 'x' => 1]], 'the key "x" of "signature_production_place" is not valid; the valid ones are: city, street_address, state_or_province, postal_code, country_name.'],
            'place field not a string' => [['signature_production_place' => ['city' => 1]], 'the "city" of "signature_production_place" must be a string.'],
            'role without anything' => [$role([]), '"signer_role" needs at least a claimed role, a certified role or a signed assertion.'],
            'role with an unknown key' => [$role(['claimed_roles' => ['a'], 'x' => 1]), 'the key "x" of "signer_role" is not valid; the valid ones are: claimed_roles, certified_roles, signed_assertions.'],
            'role claimed not a list' => [$role(['claimed_roles' => 'a']), 'the "claimed_roles" of "signer_role" must be a list.'],
            'role claimed of other type' => [$role(['claimed_roles' => [1]]), 'a claimed role is a text, or an array with its "xml".'],
            'role claimed xml empty' => [$role(['claimed_roles' => [['xml' => ' ']]]), 'a claimed role is a text, or an array with its "xml".'],
            'role claimed with an unknown key' => [$role(['claimed_roles' => [['x' => 1]]]), 'the key "x" of a claimed role is not valid; the valid ones are: xml.'],
            'role claimed xml not well formed' => [$role(['claimed_roles' => [['xml' => '<a>']]]), 'the "xml" of a claimed role is not well formed XML (the prefixes that it uses must be declared in it).'],
            'role claimed xml with an undeclared prefix' => [$role(['claimed_roles' => [['xml' => '<a:b/>']]]), 'the "xml" of a claimed role is not well formed XML (the prefixes that it uses must be declared in it).'],
            'role certified not base64' => [$role(['certified_roles' => ['not base64!']]), 'a certified role is not in base64.'],
            'role certified empty' => [$role(['certified_roles' => ['']]), 'a certified role is not in base64.'],
            'role certified of other type' => [$role(['certified_roles' => [1]]), 'a certified role is a certificate in base64, or an array with its "certificate".'],
            'role certified without certificate' => [$role(['certified_roles' => [['id' => 'a']]]), 'a certified role is a certificate in base64, or an array with its "certificate".'],
            'role certified with an unknown key' => [$role(['certified_roles' => [['certificate' => 'AAAA', 'x' => 1]]]), 'the key "x" of a certified role is not valid; the valid ones are: certificate, id, encoding.'],
            'role certified id invalid' => [$role(['certified_roles' => [['certificate' => 'AAAA', 'id' => 'a b']]]), 'the "id" of a certified role starts with a letter or an underscore and has only letters, numbers, underscores, hyphens and dots.'],
            'role certified encoding not a string' => [$role(['certified_roles' => [['certificate' => 'AAAA', 'encoding' => 1]]]), 'the "encoding" of a certified role must be a string.'],
            'role assertion of other type' => [$role(['signed_assertions' => [1]]), 'a signed assertion is a text, or an array with its "xml".'],
            'formats not a list' => [['data_object_formats' => ['a' => 1]], '"data_object_formats" must be a list.'],
            'format not an array' => [['data_object_formats' => ['x']], 'the value of "data_object_formats[0]" must be an array.'],
            'format with an unknown key' => [$format(['x' => 1]), 'the key "x" of "data_object_formats[0]" is not valid; the valid ones are: reference, description, object_identifier, mime_type, encoding.'],
            'format without reference' => [['data_object_formats' => [['description' => 'd']]], 'the "reference" of "data_object_formats[0]" is `#` and the Id of a reference of the signature, and it is required.'],
            'format reference without hash' => [$format(['reference' => 'a']), 'the "reference" of "data_object_formats[0]" is `#` and the Id of a reference of the signature, and it is required.'],
            'format reference not a string' => [$format(['reference' => 1]), 'the "reference" of "data_object_formats[0]" is `#` and the Id of a reference of the signature, and it is required.'],
            'format description not a string' => [$format(['description' => 1]), 'the "description" of "data_object_formats[0]" must be a string.'],
            'format mime type not a string' => [$format(['mime_type' => 1]), 'the "mime_type" of "data_object_formats[0]" must be a string.'],
            'format encoding not a string' => [$format(['encoding' => 1]), 'the "encoding" of "data_object_formats[0]" must be a string.'],
            'format identifier not an array' => [$format(['object_identifier' => 'x']), 'the value of the "object_identifier" of "data_object_formats[0]" must be an array.'],
            'format identifier with an unknown key' => [$format(['object_identifier' => ['identifier' => 'a', 'x' => 1]]), 'the key "x" of "data_object_formats[0]" is not valid; the valid ones are: identifier, qualifier, description, documentation_references.'],
            'commitments not a list' => [['commitment_type_indications' => ['a' => 1]], '"commitment_type_indications" must be a list.'],
            'commitment not an array' => [['commitment_type_indications' => ['x']], 'the value of "commitment_type_indications[0]" must be an array.'],
            'commitment with an unknown key' => [$commitment(['x' => 1]), 'the key "x" of "commitment_type_indications[0]" is not valid; the valid ones are: type, object_references, qualifiers.'],
            'commitment without type' => [['commitment_type_indications' => [[]]], 'the value of the "type" of "commitment_type_indications[0]" must be an array.'],
            'commitment references not texts' => [$commitment(['object_references' => [1]]), 'the "object_references" of "commitment_type_indications[0]" must be a list of texts.'],
            'commitment reference without hash' => [$commitment(['object_references' => ['a']]), 'an "object_references" of "commitment_type_indications[0]" is `#` and the Id of a reference of the signature, and it is required.'],
            'commitment qualifiers not a list' => [$commitment(['qualifiers' => 'x']), 'the "qualifiers" of "commitment_type_indications[0]" must be a list.'],
            'commitment qualifier of other type' => [$commitment(['qualifiers' => [1]]), 'a qualifier of a commitment is a text, or an array with its "xml".'],
        ];
    }

    /**
     * The options that the resolver of the options refuses, with the beginning
     * of what it says.
     *
     * @return array<string, array{array<string, mixed>, string}>
     */
    public static function resolverProvider(): array
    {
        return [
            'unknown option' => [['nope' => 1], 'The option "nope" does not exist. Defined options are: '],
            'version not supported' => [['version' => '9.9'], 'The option "version" with value "9.9" is invalid. Accepted values are: "1.3.2", "1.3.2-201601", null.'],
            'version not a string' => [['version' => 9], 'The option "version" with value 9 is expected to be of type "string" or "null", but is of type "int".'],
            'signature id not a string' => [['signature_id' => 5], 'The option "signature_id" with value 5 is expected to be of type "string" or "null", but is of type "int".'],
            'signed properties id not a string' => [['signed_properties_id' => 5], 'The option "signed_properties_id" with value 5 is expected to be of type "string" or "null", but is of type "int".'],
            'qualifying properties id not a string' => [['qualifying_properties_id' => 5], 'The option "qualifying_properties_id" with value 5 is expected to be of type "string" or "null", but is of type "int".'],
            'signing time of other type' => [['signing_time' => 12], 'The option "signing_time" with value 12 is expected to be of type "string" or "DateTimeInterface" or "null", but is of type "int".'],
            'certificate digest unknown' => [['certificate_digest_algorithm' => 'md5'], 'The option "certificate_digest_algorithm" with value "md5" is invalid. Accepted values are: "sha1", "sha224", "sha256", "sha384", "sha512".'],
            'chain not a bool' => [['certificate_chain' => 'yes'], 'The option "certificate_chain" with value "yes" is expected to be of type "bool", but is of type "string".'],
            'policy of other type' => [['signature_policy' => 5], 'The option "signature_policy" with value 5 is expected to be of type "string" or "array" or "null", but is of type "int".'],
            'place of other type' => [['signature_production_place' => 'x'], 'The option "signature_production_place" with value "x" is expected to be of type "array" or "null", but is of type "string".'],
            'role of other type' => [['signer_role' => 'x'], 'The option "signer_role" with value "x" is expected to be of type "array" or "null", but is of type "string".'],
            'formats of other type' => [['data_object_formats' => 'x'], 'The option "data_object_formats" with value "x" is expected to be of type "array", but is of type "string".'],
            'commitments of other type' => [['commitment_type_indications' => 'x'], 'The option "commitment_type_indications" with value "x" is expected to be of type "array", but is of type "string".'],
            'signature not an array' => [['signature' => 'x'], 'The option "signature" with value "x" is expected to be of type "array", but is of type "string".'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[DataProvider('resolverProvider')]
    public function testOptionsThatTheResolverRefusesAreReportedAsNotValid(array $options, string $message): void
    {
        try {
            $this->resolve($options);
            $this->fail('The options are not valid.');
        } catch (XadesException $e) {
            $this->assertStringStartsWith('The options of the signature are not valid: ' . $message, $e->getMessage());
        }
    }

    /**
     * @param array<string, mixed> $options
     */
    #[DataProvider('invalidProvider')]
    public function testOptionsThatAreNotValidAreRefused(array $options, string $detail): void
    {
        try {
            $this->resolve($options);
            $this->fail('The options are not valid.');
        } catch (XadesException $e) {
            $this->assertSame('The options of the signature are not valid: ' . $detail, $e->getMessage());
        }
    }

    public function testSigningTimeThatIsNotADateIsRefusedWithWhatTheParserSays(): void
    {
        try {
            $this->resolve(['signing_time' => 'not a date']);
            $this->fail('The signing time is not a date.');
        } catch (XadesException $e) {
            $this->assertStringStartsWith('The options of the signature are not valid: "signing_time" is not a date: Invalid date string: not a date.', $e->getMessage());
        }
    }
}
