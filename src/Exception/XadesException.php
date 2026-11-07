<?php

declare(strict_types=1);

/**
 * Derafu: XAdES - Library for XAdES electronic signatures.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\Xades\Exception;

use Derafu\Translation\Exception\Core\TranslatableException;

/**
 * This package's error: what is not valid in the options of a signature, in
 * the properties that it has, or in how they are written.
 *
 * It is a translatable exception: what it says is its message, and the data that
 * explain it are the parameters of the message.
 */
class XadesException extends TranslatableException
{
}
