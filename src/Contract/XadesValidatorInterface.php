<?php

declare(strict_types=1);

/**
 * Derafu: XAdES - Library for XAdES electronic signatures.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\Xades\Contract;

use Derafu\Config\Contract\OptionsInterface;
use Derafu\Signature\Exception\SignatureException;
use Derafu\Xades\Support\XadesReport;
use Derafu\Xml\Contract\XmlDocumentInterface;

/**
 * Interface for the class that validates XAdES signatures: the signatures, and
 * the properties that XAdES adds to them.
 */
interface XadesValidatorInterface
{
    /**
     * Validates the signatures of a document, and that each one has the XAdES
     * properties that make it a XAdES signature of the level B-B:
     * - Its properties have the signature as their target, and the signature
     *   signs the signed properties (a reference of their type).
     * - The signing time is a date and time.
     * - The certificate of the signer that the properties name is the one of the
     *   signature: its digest, and its issuer and its serial number.
     * - The data objects that the properties are about are references of the
     *   signature.
     *
     * The document is validated as it is given.
     *
     * @param XmlDocumentInterface|string $xml XML document to be validated.
     * @param array<array-key, mixed>|OptionsInterface $options Options of the
     * validation: `resource_resolver`, as in the validation of `derafu/signature`.
     * @throws SignatureException If the XML is malformed or has no signatures, or
     * an option is not valid.
     */
    public function validate(XmlDocumentInterface|string $xml, array|OptionsInterface $options = []): XadesReport;
}
