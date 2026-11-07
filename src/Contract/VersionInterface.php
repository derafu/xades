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

use Derafu\Certificate\Contract\CertificateInterface;
use Derafu\Xades\Exception\XadesException;
use Derafu\Xades\Property\ProductionPlace;
use Derafu\Xades\Property\SignerRole;
use Derafu\Xades\Support\XmlWriter;
use DOMElement;

/**
 * Interface for a version of XAdES: the elements that are not the same in every
 * version, how they are written and how they are validated.
 *
 * What the versions have in common (the signing time, the policy, the format of
 * the data objects, the commitments) is written and validated once, by the
 * classes that use the version.
 */
interface VersionInterface
{
    /**
     * Gives the identifier of the version: the one that the option `version`
     * has.
     */
    public function getId(): string;

    /**
     * Gives the namespace of the elements of the version.
     */
    public function getNamespace(): string;

    /**
     * Path of the XSD that the `QualifyingProperties` of the version follow.
     */
    public function getSchema(): string;

    /**
     * Gives the name of the element with the certificate of the signer.
     */
    public function getSigningCertificateName(): string;

    /**
     * Gives the name of the element with the place where it is signed.
     */
    public function getProductionPlaceName(): string;

    /**
     * Gives the name of the element with the role of the signer.
     */
    public function getSignerRoleName(): string;

    /**
     * Writes the element with the certificate of the signer, and the ones of
     * its chain if it is asked for.
     *
     * @param string $digestAlgorithm Name of the algorithm of the digest of the
     * certificates.
     * @param bool $chain Whether the certificates of the chain are in it too.
     */
    public function writeSigningCertificate(
        XmlWriter $writer,
        CertificateInterface $certificate,
        string $digestAlgorithm,
        bool $chain
    ): DOMElement;

    /**
     * Writes the element with the place where it is signed.
     *
     * @throws XadesException If the place has something that the version does
     * not have.
     */
    public function writeProductionPlace(XmlWriter $writer, ProductionPlace $place): DOMElement;

    /**
     * Writes the element with the role of the signer.
     *
     * @throws XadesException If the role has something that the version does not
     * have.
     */
    public function writeSignerRole(XmlWriter $writer, SignerRole $role): DOMElement;

    /**
     * Checks that the certificate of the signer is the one that the element of
     * its certificate says: the digest of its first certificate, and its issuer
     * and its serial number.
     *
     * @param DOMElement $element The element with the certificate of the signer.
     * @param CertificateInterface $certificate The certificate that the signature
     * has.
     * @return list<XadesException> What is not the same.
     */
    public function checkSigningCertificate(DOMElement $element, CertificateInterface $certificate): array;
}
