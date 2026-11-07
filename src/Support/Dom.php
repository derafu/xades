<?php

declare(strict_types=1);

/**
 * Derafu: XAdES - Library for XAdES electronic signatures.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\Xades\Support;

use DOMElement;

/**
 * Reads the elements of a signature.
 */
final class Dom
{
    /**
     * Gives the child elements of an element that have a name and a namespace.
     *
     * @return list<DOMElement>
     */
    public static function children(DOMElement $parent, string $name, ?string $namespace = null): array
    {
        $children = [];
        foreach ($parent->childNodes as $child) {
            if ($child instanceof DOMElement
                && $child->localName === $name
                && ($namespace === null || $child->namespaceURI === $namespace)
            ) {
                $children[] = $child;
            }
        }

        return $children;
    }

    /**
     * Gives the first child element that has a name and a namespace.
     */
    public static function child(DOMElement $parent, string $name, ?string $namespace = null): ?DOMElement
    {
        return self::children($parent, $name, $namespace)[0] ?? null;
    }

    /**
     * Gives the text of the first child element that has a name and a
     * namespace, without the spaces around it.
     */
    public static function text(DOMElement $parent, string $name, ?string $namespace = null): ?string
    {
        $child = self::child($parent, $name, $namespace);

        return $child !== null ? trim($child->textContent) : null;
    }
}
