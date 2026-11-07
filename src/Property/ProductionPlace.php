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
 * The place where the signature is made (`SignatureProductionPlace`).
 */
final class ProductionPlace
{
    public function __construct(
        public readonly ?string $city = null,
        public readonly ?string $streetAddress = null,
        public readonly ?string $stateOrProvince = null,
        public readonly ?string $postalCode = null,
        public readonly ?string $countryName = null,
    ) {
    }
}
