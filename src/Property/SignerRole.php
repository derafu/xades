<?php

declare(strict_types=1);

/**
 * Derafu: XAdES - Library for XAdES electronic signatures.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\Xades\Property;

/**
 * The role of the signer (`SignerRole`): the roles that the signer claims, the ones that
 * an attribute certificate certifies and the assertions that say it.
 */
final class SignerRole
{
    /**
     * @param list<XmlContent> $claimed The roles that the signer claims.
     * @param list<AttributeCertificate> $certified The attribute certificates
     * that certify roles.
     * @param list<XmlContent> $assertions The signed assertions that say the
     * role (only for the version of 2016).
     */
    public function __construct(
        public readonly array $claimed = [],
        public readonly array $certified = [],
        public readonly array $assertions = [],
    ) {
    }
}
