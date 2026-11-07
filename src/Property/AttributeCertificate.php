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
 * An attribute certificate that certifies a role of the signer
 * (`EncapsulatedPKIDataType`).
 */
final class AttributeCertificate
{
    /**
     * @param string $value The certificate, in base64.
     * @param string|null $id The `Id` of the element.
     * @param string|null $encoding The `Encoding` of the element.
     */
    public function __construct(
        public readonly string $value,
        public readonly ?string $id = null,
        public readonly ?string $encoding = null,
    ) {
    }
}
