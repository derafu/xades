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
 * The signature policy with which the signature is made
 * (`SignaturePolicyIdentifier`): one that is identified, with the hash of its
 * document, or the one that the context implies.
 */
final class SignaturePolicy
{
    /**
     * @param ObjectIdentifier|null $identifier The identifier of the policy, or
     * `null` if the policy is the one that the context implies.
     * @param list<string> $transforms The algorithms of the transforms that are
     * applied to the document of the policy before its hash.
     * @param string $digestAlgorithm Name of the algorithm of the hash.
     * @param string $digest The hash of the document of the policy, in base64.
     * @param list<PolicyQualifier> $qualifiers The qualifiers of the policy.
     */
    public function __construct(
        public readonly ?ObjectIdentifier $identifier = null,
        public readonly array $transforms = [],
        public readonly string $digestAlgorithm = 'sha256',
        public readonly string $digest = '',
        public readonly array $qualifiers = [],
    ) {
    }
}
