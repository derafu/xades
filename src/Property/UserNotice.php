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
 * A notice for the user of a signature policy (`SPUserNotice`).
 */
final class UserNotice
{
    /**
     * @param string|null $organization The organization that has the notice,
     * with its `numbers`.
     * @param list<int> $numbers The numbers of the notice.
     * @param string|null $text The text of the notice.
     */
    public function __construct(
        public readonly ?string $organization = null,
        public readonly array $numbers = [],
        public readonly ?string $text = null,
    ) {
    }
}
