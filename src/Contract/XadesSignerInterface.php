<?php

declare(strict_types=1);

/**
 * Derafu: XAdES - Library for XAdES electronic signatures.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\Xades\Contract;

use Derafu\Certificate\Contract\CertificateInterface;
use Derafu\Config\Contract\OptionsInterface;
use Derafu\Signature\Exception\SignatureException;
use Derafu\Xades\Exception\XadesException;
use Derafu\Xml\Contract\XmlDocumentInterface;

/**
 * Interface for the class that signs with XAdES: it adds to a signature the
 * properties that XAdES defines (the signing time, the certificate of the
 * signer, the policy...), that the signature signs.
 */
interface XadesSignerInterface
{
    /**
     * Gives the options of the signature of `derafu/signature` that make a
     * signature a XAdES one, to be merged with the ones of the signature that is
     * made: whoever signs with its own options uses it, like the signer of a UBL
     * document.
     *
     * @param CertificateInterface $certificate Certificate that signs.
     * @param array<array-key, mixed>|OptionsInterface $options Options of the
     * properties. They are valid only for this signature, and the ones that are
     * not given have the default value:
     * - `version` (`string|null`, default `1.3.2`): `1.3.2` or `1.3.2-201601`.
     * - `signature_id` (`string|null`): The `Id` of the signature, that the
     *   properties have as their target. Without it, `xades-signature-1`.
     * - `signed_properties_id` (`string|null`): The `Id` of the signed
     *   properties. Without it, the one of the signature and
     *   `-signed-properties`.
     * - `qualifying_properties_id` (`string|null`): The `Id` of the
     *   `QualifyingProperties`.
     * - `signing_time` (`DateTimeInterface|string|null`): When it is signed.
     *   Without it, the time of the clock.
     * - `certificate_digest_algorithm` (`string`, default `sha256`): The digest
     *   of the certificate of the signer.
     * - `certificate_chain` (`bool`, default `false`): Whether the certificates of
     *   its chain are in the properties too.
     * - `signature_policy` (`string|array|null`): `implied`, or the policy:
     *   `identifier`, `identifier_qualifier` (`OIDAsURI` or `OIDAsURN`),
     *   `description`, `documentation_references`, `digest_algorithm`, `digest`
     *   (in base64) or `document` (that is hashed), `transforms` (URIs of
     *   algorithms) and `qualifiers` (URIs, or `['user_notice' => [...]]`).
     * - `signature_production_place` (`array|null`): `city`, `street_address`
     *   (only in `1.3.2-201601`), `state_or_province`, `postal_code` and
     *   `country_name`.
     * - `signer_role` (`array|null`): `claimed_roles`, `certified_roles` (the
     *   attribute certificates in base64) and `signed_assertions` (only in
     *   `1.3.2-201601`).
     * - `data_object_formats` (`list<array>`): for the references of the
     *   signature, with their `reference` (`#` and the `Id` of the reference),
     *   `description`, `object_identifier`, `mime_type` and `encoding`.
     * - `commitment_type_indications` (`list<array>`): `type` (an identifier),
     *   `object_references` (`#` and the `Id` of the references; without them,
     *   all the signed data objects) and `qualifiers`.
     * @return array{signature_id: string, objects: list<array{xml: string}>, references: list<array<string, mixed>>}
     * The `Id` of the signature, the `Object` with the properties and the
     * reference to them.
     * @throws XadesException If an option is not valid.
     */
    public function options(CertificateInterface $certificate, array|OptionsInterface $options = []): array;

    /**
     * Signs an XML document with XAdES.
     *
     * @param XmlDocumentInterface|string $xml XML document to be signed.
     * @param CertificateInterface $certificate Certificate that signs.
     * @param array<array-key, mixed>|OptionsInterface $options Options of the
     * properties, see `options()`, and the option `signature`: the options of
     * the signature of `derafu/signature` (`reference`, `references`, the
     * algorithms...): the references that the data objects of the properties
     * are about have to be in `references` with their `id`. They have the defaults of SHA-256 for the digest, the
     * algorithm of the type of the key with SHA-256 for the signature, and the
     * prefix `ds` for the elements of the signature. If the option
     * `certificate_chain` is `true`, the certificates of the chain are in the
     * `KeyInfo` of the signature too, as the properties name them.
     * @return string The XML signed.
     * @throws XadesException If an option is not valid.
     * @throws SignatureException If the signature can not be made.
     */
    public function sign(
        XmlDocumentInterface|string $xml,
        CertificateInterface $certificate,
        array|OptionsInterface $options = []
    ): string;
}
