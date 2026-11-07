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
 * The format of a signed data object (`DataObjectFormat`): the one that a
 * reference of the signature points to.
 */
final class DataObjectFormat
{
    /**
     * @param string $objectReference `#` and the `Id` of the reference of the
     * signature.
     */
    public function __construct(
        public readonly string $objectReference,
        public readonly ?string $description = null,
        public readonly ?ObjectIdentifier $objectIdentifier = null,
        public readonly ?string $mimeType = null,
        public readonly ?string $encoding = null,
    ) {
    }
}
