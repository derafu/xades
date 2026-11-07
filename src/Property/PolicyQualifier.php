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
 * A qualifier of a signature policy: the URI where it is, or a notice for the
 * user.
 */
final class PolicyQualifier
{
    public function __construct(
        public readonly ?string $uri = null,
        public readonly ?UserNotice $notice = null,
    ) {
    }
}
