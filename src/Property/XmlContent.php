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
 * A content that XAdES leaves open (`AnyType`): a text, or XML.
 */
final class XmlContent
{
    /**
     * @param string $value The text, or the XML (well formed, that declares the
     * prefixes that it uses).
     * @param bool $isXml Whether it is XML.
     */
    public function __construct(
        public readonly string $value,
        public readonly bool $isXml = false,
    ) {
    }
}
