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

use Derafu\Xades\Property\XmlContent;
use DOMDocument;
use DOMElement;
use DOMNode;

/**
 * Writes the elements of XAdES (and the ones of XML Signature that they have),
 * with the namespace and the prefix of the version.
 */
final class XmlWriter
{
    /**
     * The namespace of XML Signature, that the elements `ds:` have.
     */
    public const string DS = 'http://www.w3.org/2000/09/xmldsig#';

    private const string XMLNS = 'http://www.w3.org/2000/xmlns/';

    private readonly DOMDocument $document;

    /**
     * @param string $namespace The namespace of the elements of XAdES.
     * @param string $prefix The prefix of that namespace.
     */
    public function __construct(
        private readonly string $namespace,
        private readonly string $prefix = 'xades',
    ) {
        $this->document = new DOMDocument('1.0', 'UTF-8');
    }

    /**
     * Writes an element of XAdES.
     *
     * @param array<string, string|null> $attributes The attributes that have a
     * value.
     * @param list<DOMNode|string>|string $content Its content: a text, or nodes
     * and texts.
     */
    public function element(string $name, array $attributes = [], array|string $content = []): DOMElement
    {
        return $this->create($this->namespace, $this->prefix . ':' . $name, $attributes, $content);
    }

    /**
     * Writes an element of XML Signature.
     *
     * @param array<string, string|null> $attributes The attributes that have a
     * value.
     * @param list<DOMNode|string>|string $content Its content: a text, or nodes
     * and texts.
     */
    public function ds(string $name, array $attributes = [], array|string $content = []): DOMElement
    {
        return $this->create(self::DS, 'ds:' . $name, $attributes, $content);
    }

    /**
     * Writes the digest of some data: its algorithm and its value.
     *
     * @param string $algorithm URI of the algorithm.
     * @param string $value The digest, in base64.
     * @return list<DOMElement>
     */
    public function digest(string $algorithm, string $value): array
    {
        return [
            $this->ds('DigestMethod', ['Algorithm' => $algorithm]),
            $this->ds('DigestValue', [], $value),
        ];
    }

    /**
     * Gives the nodes of a content that XAdES leaves open: a text, or the XML.
     *
     * @return list<DOMNode|string>
     */
    public function content(XmlContent $content): array
    {
        if (!$content->isXml) {
            return [$content->value];
        }

        // It is well formed: the options check it.
        $fragment = $this->document->createDocumentFragment();
        $fragment->appendXML($content->value);

        return [$fragment];
    }

    /**
     * Writes the root of the properties, that declares the namespaces.
     *
     * @param array<string, string|null> $attributes
     * @param list<DOMNode|string> $content
     */
    public function root(string $name, array $attributes, array $content): DOMElement
    {
        $root = $this->element($name, $attributes, $content);
        $root->setAttributeNS(self::XMLNS, 'xmlns:' . $this->prefix, $this->namespace);
        $root->setAttributeNS(self::XMLNS, 'xmlns:ds', self::DS);

        return $root;
    }

    /**
     * Gives the XML of an element, in its canonical form: the DOM declares the
     * namespace of an element in each one that is created with it, and the
     * canonical form has only the declarations that are needed.
     */
    public function save(DOMElement $element): string
    {
        $this->document->appendChild($element);

        return $element->C14N();
    }

    /**
     * @param array<string, string|null> $attributes
     * @param list<DOMNode|string>|string $content
     */
    private function create(string $namespace, string $name, array $attributes, array|string $content): DOMElement
    {
        $element = $this->document->createElementNS($namespace, $name);
        foreach ($attributes as $attribute => $value) {
            if ($value !== null) {
                $element->setAttribute($attribute, $value);
            }
        }
        foreach (is_string($content) ? [$content] : $content as $child) {
            $element->appendChild(is_string($child) ? $this->document->createTextNode($child) : $child);
        }

        return $element;
    }
}
