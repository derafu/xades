<?php

declare(strict_types=1);

/**
 * Derafu: XAdES - Library for XAdES electronic signatures.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsXades\Support;

use DOMDocument;
use DOMXPath;
use PHPUnit\Framework\Assert;

/**
 * XPath over a signed document, with the namespaces of XAdES and XML Signature.
 */
final class Xpath
{
    private readonly DOMXPath $xpath;

    public function __construct(string $xml)
    {
        $document = new DOMDocument();
        $document->loadXML($xml);
        $this->xpath = new DOMXPath($document);
        $this->xpath->registerNamespace('xades', 'http://uri.etsi.org/01903/v1.3.2#');
        $this->xpath->registerNamespace('ds', 'http://www.w3.org/2000/09/xmldsig#');
    }

    /**
     * Gives how many nodes an expression selects.
     */
    public function count(string $query): int
    {
        $nodes = $this->xpath->query($query);
        Assert::assertNotFalse($nodes, $query);

        return $nodes->length;
    }

    /**
     * Gives the text that an expression selects.
     */
    public function text(string $query): string
    {
        $text = $this->xpath->evaluate('string(' . $query . ')');
        Assert::assertIsString($text, $query);

        return $text;
    }
}
