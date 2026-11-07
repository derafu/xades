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
 * An identifier of an object (an `ObjectIdentifierType` of XAdES): of a
 * signature policy, of a commitment, of a data object.
 */
final class ObjectIdentifier
{
    /**
     * @param string $identifier The OID or the URI of the object.
     * @param string|null $qualifier How the OID is written: `OIDAsURI` or
     * `OIDAsURN`.
     * @param string|null $description What the object is.
     * @param list<string> $documentationReferences URIs of its documentation.
     */
    public function __construct(
        public readonly string $identifier,
        public readonly ?string $qualifier = null,
        public readonly ?string $description = null,
        public readonly array $documentationReferences = [],
    ) {
    }
}
