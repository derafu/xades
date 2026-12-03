<?php

declare(strict_types=1);

/**
 * Derafu: XAdES - Library for XAdES electronic signatures.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\Xades\Support;

use DateTimeImmutable;
use DateTimeInterface;
use Derafu\Config\Contract\OptionsInterface;
use Derafu\Config\Options;
use Derafu\Date\Exception\DateException;
use Derafu\Date\Service\DateParser;
use Derafu\Signature\Support\Algorithms;
use Derafu\Value\ValueType;
use Derafu\Xades\Contract\VersionRegistryInterface;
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
use DOMDocument;
use Symfony\Component\OptionsResolver\Exception\ExceptionInterface as OptionsResolverException;
use Symfony\Component\OptionsResolver\Options as ResolverOptions;

/**
 * Options of the XAdES properties of a signature, resolved with their schema.
 *
 * They are valid only for the signature that they are given to: the ones that
 * are not given have their default value, and nothing is kept for the next one.
 */
final class XadesOptions
{
    private const string ID = '[A-Za-z_][A-Za-z0-9_.\-]*';

    /**
     * @param list<DataObjectFormat> $dataObjectFormats
     * @param list<CommitmentType> $commitments
     * @param array<array-key, mixed> $signature
     */
    private function __construct(
        public readonly ?string $version,
        public readonly ?string $signatureId,
        public readonly ?string $signedPropertiesId,
        public readonly ?string $qualifyingPropertiesId,
        public readonly ?DateTimeImmutable $signingTime,
        public readonly string $certificateDigestAlgorithm,
        public readonly bool $certificateChain,
        public readonly ?SignaturePolicy $signaturePolicy,
        public readonly ?ProductionPlace $productionPlace,
        public readonly ?SignerRole $signerRole,
        public readonly array $dataObjectFormats,
        public readonly array $commitments,
        public readonly array $signature,
    ) {
    }

    /**
     * Resolves the options of the properties of a signature.
     *
     * @param array<array-key, mixed>|OptionsInterface $options
     * @throws XadesException If an option is not valid.
     */
    public static function resolve(array|OptionsInterface $options, VersionRegistryInterface $versions): self
    {
        try {
            $reader = (new Options($options, self::schema($versions)))->getReader();
        } catch (OptionsResolverException $e) {
            throw self::invalid($e->getMessage(), $e);
        }

        $time = $reader->get('signing_time', ValueType::mixed());
        $signature = $reader->requireArray('signature');
        if (array_key_exists('objects', $signature) && !is_array($signature['objects'])) {
            throw self::invalid('the option "objects" of "signature" must be a list.');
        }

        return new self(
            version: $reader->getString('version'),
            signatureId: $reader->getString('signature_id'),
            signedPropertiesId: $reader->getString('signed_properties_id'),
            qualifyingPropertiesId: $reader->getString('qualifying_properties_id'),
            signingTime: $time instanceof DateTimeImmutable ? $time : null,
            certificateDigestAlgorithm: $reader->requireString('certificate_digest_algorithm'),
            certificateChain: $reader->requireBool('certificate_chain'),
            signaturePolicy: self::only($reader->get('signature_policy', ValueType::mixed()), SignaturePolicy::class),
            productionPlace: self::only($reader->get('signature_production_place', ValueType::mixed()), ProductionPlace::class),
            signerRole: self::only($reader->get('signer_role', ValueType::mixed()), SignerRole::class),
            dataObjectFormats: self::onlyList($reader->requireArray('data_object_formats'), DataObjectFormat::class),
            commitments: self::onlyList($reader->requireArray('commitment_type_indications'), CommitmentType::class),
            signature: $signature,
        );
    }

    /**
     * Gives a value if it is an instance of a class, or `null`.
     *
     * @template T of object
     * @param class-string<T> $class
     * @return T|null
     */
    private static function only(mixed $value, string $class): ?object
    {
        return $value instanceof $class ? $value : null;
    }

    /**
     * Gives the items of a list that are instances of a class.
     *
     * @template T of object
     * @param array<array-key, mixed> $values
     * @param class-string<T> $class
     * @return list<T>
     */
    private static function onlyList(array $values, string $class): array
    {
        return array_values(array_filter($values, static fn (mixed $value): bool => $value instanceof $class));
    }

    /**
     * Creates the exception for an option that is not valid.
     */
    private static function invalid(string $detail, ?OptionsResolverException $previous = null): XadesException
    {
        return new XadesException(
            [
                'The options of the signature are not valid: {detail}',
                'detail' => $detail,
            ],
            previous: $previous
        );
    }

    /**
     * Schema of the options.
     *
     * @return array<string, array<string, mixed>>
     */
    private static function schema(VersionRegistryInterface $versions): array
    {
        return [
            'version' => ['types' => ['string', 'null'], 'default' => null, 'choices' => [...array_keys($versions->all()), null]],
            'signature_id' => ['types' => ['string', 'null'], 'default' => null, 'normalizer' => self::normalizeId(...)],
            'signed_properties_id' => ['types' => ['string', 'null'], 'default' => null, 'normalizer' => self::normalizeId(...)],
            'qualifying_properties_id' => ['types' => ['string', 'null'], 'default' => null, 'normalizer' => self::normalizeId(...)],
            'signing_time' => ['types' => ['string', DateTimeInterface::class, 'null'], 'default' => null, 'normalizer' => self::normalizeTime(...)],
            'certificate_digest_algorithm' => ['types' => 'string', 'default' => 'sha256', 'choices' => array_keys(Algorithms::DIGESTS)],
            'certificate_chain' => ['types' => 'bool', 'default' => false],
            'signature_policy' => ['types' => ['string', 'array', 'null'], 'default' => null, 'normalizer' => self::normalizePolicy(...)],
            'signature_production_place' => ['types' => ['array', 'null'], 'default' => null, 'normalizer' => self::normalizePlace(...)],
            'signer_role' => ['types' => ['array', 'null'], 'default' => null, 'normalizer' => self::normalizeRole(...)],
            'data_object_formats' => ['types' => 'array', 'default' => [], 'normalizer' => self::normalizeFormats(...)],
            'commitment_type_indications' => ['types' => 'array', 'default' => [], 'normalizer' => self::normalizeCommitments(...)],
            'signature' => ['types' => 'array', 'default' => []],
        ];
    }

    private static function normalizeId(ResolverOptions $options, mixed $value): ?string
    {
        return $value === null ? null : self::id($value, 'an identifier');
    }

    private static function normalizeTime(ResolverOptions $options, mixed $value): ?DateTimeImmutable
    {
        if ($value === null) {
            return null;
        }
        if ($value instanceof DateTimeInterface) {
            return DateTimeImmutable::createFromInterface($value);
        }

        try {
            return (new DateParser())->parse(ValueType::string()->parse($value, 'signing_time'));
        } catch (DateException $e) {
            throw self::invalid('"signing_time" is not a date: ' . $e->getMessage());
        }
    }

    private static function normalizePolicy(ResolverOptions $options, mixed $value): ?SignaturePolicy
    {
        if ($value === null) {
            return null;
        }
        if ($value === 'implied') {
            return new SignaturePolicy();
        }
        if (!is_array($value)) {
            throw self::invalid('"signature_policy" must be "implied" or an array with the policy.');
        }

        $policy = self::map($value, '"signature_policy"');
        self::assertKeys($policy, ['identifier', 'identifier_qualifier', 'description', 'documentation_references', 'digest_algorithm', 'digest', 'document', 'transforms', 'qualifiers'], '"signature_policy"');

        $algorithm = $policy['digest_algorithm'] ?? 'sha256';
        if (!is_string($algorithm) || !isset(Algorithms::DIGESTS[$algorithm])) {
            throw self::invalid('the "digest_algorithm" of "signature_policy" is not a supported algorithm.');
        }

        $hash = Algorithms::DIGESTS[$algorithm]['hash'];
        $digest = $policy['digest'] ?? null;
        $document = $policy['document'] ?? null;
        if (($digest === null) === ($document === null)) {
            throw self::invalid('"signature_policy" needs its "digest" (in base64) or its "document", and not both.');
        }
        if ($document !== null) {
            if (!is_string($document)) {
                throw self::invalid('the "document" of "signature_policy" must be a string.');
            }
            $digest = base64_encode(hash($hash, $document, true));
        } elseif (!is_string($digest) || strlen((string) base64_decode($digest, true)) !== strlen(hash($hash, '', true))) {
            throw self::invalid('the "digest" of "signature_policy" must be the hash of its algorithm, in base64.');
        }

        return new SignaturePolicy(
            identifier: self::objectIdentifier([
                'identifier' => $policy['identifier'] ?? null,
                'qualifier' => $policy['identifier_qualifier'] ?? null,
                'description' => $policy['description'] ?? null,
                'documentation_references' => $policy['documentation_references'] ?? [],
            ], '"signature_policy"'),
            transforms: self::strings($policy['transforms'] ?? [], 'the "transforms" of "signature_policy"'),
            digestAlgorithm: $algorithm,
            digest: $digest,
            qualifiers: array_map(self::qualifier(...), self::list($policy['qualifiers'] ?? [], 'the "qualifiers" of "signature_policy"')),
        );
    }

    private static function normalizePlace(ResolverOptions $options, mixed $value): ?ProductionPlace
    {
        if ($value === null) {
            return null;
        }

        $place = self::map($value, '"signature_production_place"');
        self::assertKeys($place, ['city', 'street_address', 'state_or_province', 'postal_code', 'country_name'], '"signature_production_place"');
        $fields = [];
        foreach (['city', 'street_address', 'state_or_province', 'postal_code', 'country_name'] as $key) {
            $fields[$key] = self::optionalString($place[$key] ?? null, 'the "' . $key . '" of "signature_production_place"');
        }
        if (array_filter($fields, static fn (?string $field): bool => $field !== null) === []) {
            throw self::invalid('"signature_production_place" needs at least one of its fields.');
        }

        return new ProductionPlace($fields['city'], $fields['street_address'], $fields['state_or_province'], $fields['postal_code'], $fields['country_name']);
    }

    private static function normalizeRole(ResolverOptions $options, mixed $value): ?SignerRole
    {
        if ($value === null) {
            return null;
        }

        $role = self::map($value, '"signer_role"');
        self::assertKeys($role, ['claimed_roles', 'certified_roles', 'signed_assertions'], '"signer_role"');
        $claimed = array_map(static fn (mixed $item): XmlContent => self::content($item, 'a claimed role'), self::list($role['claimed_roles'] ?? [], 'the "claimed_roles" of "signer_role"'));
        $certified = array_map(self::attributeCertificate(...), self::list($role['certified_roles'] ?? [], 'the "certified_roles" of "signer_role"'));
        $assertions = array_map(static fn (mixed $item): XmlContent => self::content($item, 'a signed assertion'), self::list($role['signed_assertions'] ?? [], 'the "signed_assertions" of "signer_role"'));
        if ($claimed === [] && $certified === [] && $assertions === []) {
            throw self::invalid('"signer_role" needs at least a claimed role, a certified role or a signed assertion.');
        }

        return new SignerRole($claimed, $certified, $assertions);
    }

    /**
     * @return list<DataObjectFormat>
     */
    private static function normalizeFormats(ResolverOptions $options, mixed $value): array
    {
        $formats = [];
        foreach (self::list($value, '"data_object_formats"') as $index => $item) {
            $name = '"data_object_formats[' . $index . ']"';
            $format = self::map($item, $name);
            self::assertKeys($format, ['reference', 'description', 'object_identifier', 'mime_type', 'encoding'], $name);
            $reference = self::objectReference($format['reference'] ?? null, 'the "reference" of ' . $name);

            $identifier = $format['object_identifier'] ?? null;
            $formats[] = new DataObjectFormat(
                $reference,
                self::optionalString($format['description'] ?? null, 'the "description" of ' . $name),
                $identifier !== null ? self::objectIdentifier(self::map($identifier, 'the "object_identifier" of ' . $name), $name) : null,
                self::optionalString($format['mime_type'] ?? null, 'the "mime_type" of ' . $name),
                self::optionalString($format['encoding'] ?? null, 'the "encoding" of ' . $name),
            );
        }

        return $formats;
    }

    /**
     * @return list<CommitmentType>
     */
    private static function normalizeCommitments(ResolverOptions $options, mixed $value): array
    {
        $commitments = [];
        foreach (self::list($value, '"commitment_type_indications"') as $index => $item) {
            $name = '"commitment_type_indications[' . $index . ']"';
            $commitment = self::map($item, $name);
            self::assertKeys($commitment, ['type', 'object_references', 'qualifiers'], $name);
            $commitments[] = new CommitmentType(
                self::objectIdentifier(self::map($commitment['type'] ?? null, 'the "type" of ' . $name), $name),
                array_map(
                    static fn (string $reference): string => self::objectReference($reference, 'an "object_references" of ' . $name),
                    self::strings($commitment['object_references'] ?? [], 'the "object_references" of ' . $name)
                ),
                array_map(static fn (mixed $qualifier): XmlContent => self::content($qualifier, 'a qualifier of a commitment'), self::list($commitment['qualifiers'] ?? [], 'the "qualifiers" of ' . $name)),
            );
        }

        return $commitments;
    }

    /**
     * Reads an identifier of an object.
     *
     * @param array<array-key, mixed> $data
     */
    private static function objectIdentifier(array $data, string $name): ObjectIdentifier
    {
        self::assertKeys($data, ['identifier', 'qualifier', 'description', 'documentation_references'], $name);
        $identifier = $data['identifier'] ?? null;
        if (!is_string($identifier) || trim($identifier) === '') {
            throw self::invalid('the "identifier" of ' . $name . ' is the OID or the URI of the object, and it is required.');
        }

        $qualifier = $data['qualifier'] ?? null;
        if ($qualifier !== null && $qualifier !== 'OIDAsURI' && $qualifier !== 'OIDAsURN') {
            throw self::invalid('the qualifier of the identifier of ' . $name . ' must be OIDAsURI or OIDAsURN.');
        }

        return new ObjectIdentifier(
            $identifier,
            $qualifier,
            self::optionalString($data['description'] ?? null, 'the "description" of ' . $name),
            self::strings($data['documentation_references'] ?? [], 'the "documentation_references" of ' . $name)
        );
    }

    /**
     * Reads a qualifier of a signature policy: a URI or a notice.
     */
    private static function qualifier(mixed $item): PolicyQualifier
    {
        if (is_string($item)) {
            return new PolicyQualifier(uri: $item);
        }

        if (!is_array($item)) {
            throw self::invalid('a qualifier of "signature_policy" is a text (its "uri"), or an array with its "uri" or its "user_notice".');
        }
        $qualifier = self::map($item, 'a qualifier of "signature_policy"');
        self::assertKeys($qualifier, ['uri', 'user_notice'], 'a qualifier of "signature_policy"');
        if (isset($qualifier['uri']) === isset($qualifier['user_notice'])) {
            throw self::invalid('a qualifier of "signature_policy" is a "uri" or a "user_notice", and only one.');
        }
        if (isset($qualifier['uri'])) {
            return new PolicyQualifier(uri: self::optionalString($qualifier['uri'], 'the "uri" of a qualifier of "signature_policy"'));
        }

        $notice = self::map($qualifier['user_notice'], 'the "user_notice" of a qualifier of "signature_policy"');
        self::assertKeys($notice, ['organization', 'numbers', 'text'], 'the "user_notice" of a qualifier of "signature_policy"');
        $numbers = [];
        foreach (self::list($notice['numbers'] ?? [], 'the "numbers" of a "user_notice"') as $number) {
            if (!is_int($number)) {
                throw self::invalid('the "numbers" of a "user_notice" must be integers.');
            }
            $numbers[] = $number;
        }
        $organization = self::optionalString($notice['organization'] ?? null, 'the "organization" of a "user_notice"');
        if ($numbers !== [] && $organization === null) {
            throw self::invalid('a "user_notice" with "numbers" needs its "organization".');
        }

        return new PolicyQualifier(notice: new UserNotice($organization, $numbers, self::optionalString($notice['text'] ?? null, 'the "text" of a "user_notice"')));
    }

    /**
     * Reads a content that XAdES leaves open: a text, or an array with its XML.
     */
    private static function content(mixed $item, string $name): XmlContent
    {
        if (is_string($item)) {
            return new XmlContent($item);
        }

        if (!is_array($item)) {
            throw self::invalid($name . ' is a text, or an array with its "xml".');
        }
        $content = self::map($item, $name);
        self::assertKeys($content, ['xml'], $name);
        $xml = $content['xml'] ?? null;
        if (!is_string($xml) || trim($xml) === '') {
            throw self::invalid($name . ' is a text, or an array with its "xml".');
        }

        // A prefix that is not declared is an error that libxml recovers from.
        $dom = new DOMDocument();
        $internalErrors = libxml_use_internal_errors(true);
        libxml_clear_errors();
        $dom->loadXML('<content>' . $xml . '</content>');
        $wellFormed = array_filter(libxml_get_errors(), static fn ($error): bool => $error->level >= LIBXML_ERR_ERROR) === [];
        libxml_clear_errors();
        libxml_use_internal_errors($internalErrors);
        if (!$wellFormed) {
            throw self::invalid('the "xml" of ' . $name . ' is not well formed XML (the prefixes that it uses must be declared in it).');
        }

        return new XmlContent($xml, true);
    }

    /**
     * Reads an attribute certificate: its base64, or an array with it.
     */
    private static function attributeCertificate(mixed $item): AttributeCertificate
    {
        if (is_string($item)) {
            return new AttributeCertificate(self::base64($item, 'a certified role'));
        }

        if (!is_array($item)) {
            throw self::invalid('a certified role is a certificate in base64, or an array with its "certificate".');
        }
        $certificate = self::map($item, 'a certified role');
        self::assertKeys($certificate, ['certificate', 'id', 'encoding'], 'a certified role');
        $value = $certificate['certificate'] ?? null;
        if (!is_string($value)) {
            throw self::invalid('a certified role is a certificate in base64, or an array with its "certificate".');
        }
        $id = $certificate['id'] ?? null;

        return new AttributeCertificate(
            self::base64($value, 'a certified role'),
            $id !== null ? self::id($id, 'the "id" of a certified role') : null,
            self::optionalString($certificate['encoding'] ?? null, 'the "encoding" of a certified role')
        );
    }

    /**
     * Reads the reference to a data object: `#` and the `Id` of a reference of
     * the signature.
     */
    private static function objectReference(mixed $value, string $name): string
    {
        if (!is_string($value) || preg_match('/^#' . self::ID . '$/', $value) !== 1) {
            throw self::invalid($name . ' is `#` and the Id of a reference of the signature, and it is required.');
        }

        return $value;
    }

    private static function base64(string $value, string $name): string
    {
        $clean = (string) preg_replace('/\s+/', '', $value);
        if ($clean === '' || base64_decode($clean, true) === false) {
            throw self::invalid($name . ' is not in base64.');
        }

        return $clean;
    }

    private static function id(mixed $value, string $name): string
    {
        if (!is_string($value) || preg_match('/^' . self::ID . '$/', $value) !== 1) {
            throw self::invalid($name . ' starts with a letter or an underscore and has only letters, numbers, underscores, hyphens and dots.');
        }

        return $value;
    }

    /**
     * @return array<array-key, mixed>
     */
    private static function map(mixed $value, string $name): array
    {
        if (!is_array($value)) {
            throw self::invalid('the value of ' . $name . ' must be an array.');
        }

        return $value;
    }

    /**
     * @return list<mixed>
     */
    private static function list(mixed $value, string $name): array
    {
        if (!is_array($value) || !array_is_list($value)) {
            throw self::invalid($name . ' must be a list.');
        }

        return $value;
    }

    /**
     * @return list<string>
     */
    private static function strings(mixed $value, string $name): array
    {
        $strings = [];
        foreach (self::list($value, $name) as $item) {
            if (!is_string($item)) {
                throw self::invalid($name . ' must be a list of texts.');
            }
            $strings[] = $item;
        }

        return $strings;
    }

    /**
     * @param array<array-key, mixed> $value
     * @param list<string> $allowed
     */
    private static function assertKeys(array $value, array $allowed, string $name): void
    {
        $unknown = array_diff(array_map(strval(...), array_keys($value)), $allowed);
        if ($unknown !== []) {
            throw self::invalid('the key "' . implode('", "', $unknown) . '" of ' . $name . ' is not valid; the valid ones are: ' . implode(', ', $allowed) . '.');
        }
    }

    private static function optionalString(mixed $value, string $name): ?string
    {
        if ($value !== null && !is_string($value)) {
            throw self::invalid($name . ' must be a string.');
        }

        return $value;
    }
}
