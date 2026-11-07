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
 * The commitment that the signer takes with the signature
 * (`CommitmentTypeIndication`).
 */
final class CommitmentType
{
    /**
     * @param ObjectIdentifier $type The commitment.
     * @param list<string> $objectReferences `#` and the `Id` of the references
     * that the commitment is about. Without them it is about all the signed data
     * objects.
     * @param list<XmlContent> $qualifiers The qualifiers of the commitment.
     */
    public function __construct(
        public readonly ObjectIdentifier $type,
        public readonly array $objectReferences = [],
        public readonly array $qualifiers = [],
    ) {
    }
}
