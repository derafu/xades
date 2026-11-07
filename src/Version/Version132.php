<?php

declare(strict_types=1);

/**
 * Derafu: XAdES - Library for XAdES electronic signatures.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\Xades\Version;

use Derafu\Certificate\Contract\CertificateInterface;
use Derafu\Certificate\DistinguishedName;
use Derafu\Xades\Exception\XadesException;
use Derafu\Xades\Property\ProductionPlace;
use Derafu\Xades\Property\SignerRole;
use Derafu\Xades\Support\Dom;
use Derafu\Xades\Support\XmlWriter;
use DOMElement;

/**
 * XAdES 1.3.2 (ETSI TS 101 903, schema `XAdES.xsd`): the certificate of the
 * signer is written with its issuer and its serial number (`IssuerSerial`), the
 * place with its address without the street, and the role with the roles that
 * are claimed or certified.
 */
final class Version132 extends AbstractVersion
{
    public const string ID = '1.3.2';

    /**
     * {@inheritDoc}
     */
    public function getId(): string
    {
        return self::ID;
    }

    /**
     * {@inheritDoc}
     */
    public function getSchema(): string
    {
        return dirname(__DIR__, 2) . '/resources/schemas/XAdES.xsd';
    }

    /**
     * {@inheritDoc}
     */
    public function getSigningCertificateName(): string
    {
        return 'SigningCertificate';
    }

    /**
     * {@inheritDoc}
     */
    public function getProductionPlaceName(): string
    {
        return 'SignatureProductionPlace';
    }

    /**
     * {@inheritDoc}
     */
    public function getSignerRoleName(): string
    {
        return 'SignerRole';
    }

    /**
     * {@inheritDoc}
     */
    public function writeProductionPlace(XmlWriter $writer, ProductionPlace $place): DOMElement
    {
        if ($place->streetAddress !== null) {
            throw new XadesException([
                'The street address of the place of the signature is not in the version {version} of XAdES.',
                'version' => self::ID,
            ]);
        }

        $items = [];
        foreach (['City' => $place->city, 'StateOrProvince' => $place->stateOrProvince, 'PostalCode' => $place->postalCode, 'CountryName' => $place->countryName] as $name => $value) {
            if ($value !== null) {
                $items[] = $writer->element($name, [], $value);
            }
        }

        return $writer->element($this->getProductionPlaceName(), [], $items);
    }

    /**
     * {@inheritDoc}
     */
    public function writeSignerRole(XmlWriter $writer, SignerRole $role): DOMElement
    {
        if ($role->assertions !== []) {
            throw new XadesException([
                'The signed assertions of the role of the signer are not in the version {version} of XAdES.',
                'version' => self::ID,
            ]);
        }

        $items = $this->writeClaimedRoles($writer, $role);
        if ($role->certified !== []) {
            $items[] = $writer->element('CertifiedRoles', [], array_map(
                fn ($certified): DOMElement => $this->writeAttributeCertificate($writer, 'CertifiedRole', $certified),
                $role->certified
            ));
        }

        return $writer->element($this->getSignerRoleName(), [], $items);
    }

    /**
     * {@inheritDoc}
     */
    protected function writeIssuerSerial(XmlWriter $writer, CertificateInterface $certificate): array
    {
        return [$writer->element('IssuerSerial', [], [
            $writer->ds('X509IssuerName', [], $certificate->getIssuerDn()),
            $writer->ds('X509SerialNumber', [], $certificate->getSerialNumber()),
        ])];
    }

    /**
     * {@inheritDoc}
     */
    protected function checkIssuerSerial(DOMElement $cert, CertificateInterface $certificate): array
    {
        $issuerSerial = Dom::child($cert, 'IssuerSerial', self::NAMESPACE);
        $issuer = $issuerSerial !== null ? Dom::text($issuerSerial, 'X509IssuerName', XmlWriter::DS) : null;
        $serial = $issuerSerial !== null ? Dom::text($issuerSerial, 'X509SerialNumber', XmlWriter::DS) : null;
        if ($issuer === null || $serial === null) {
            return [new XadesException([
                'The Cert of the signature properties does not have its {element}.',
                'element' => 'IssuerSerial',
            ])];
        }

        $issues = [];
        if ($serial !== $certificate->getSerialNumber()) {
            $issues[] = new XadesException([
                'The serial number "{found}" that the signature properties have for the certificate of the signer is not the one of the certificate ("{expected}").',
                'found' => $serial,
                'expected' => $certificate->getSerialNumber(),
            ]);
        }
        if (!DistinguishedName::equals($issuer, $certificate->getIssuerDn())) {
            $issues[] = new XadesException([
                'The issuer "{found}" that the signature properties have for the certificate of the signer is not the one of the certificate ("{expected}").',
                'found' => $issuer,
                'expected' => $certificate->getIssuerDn(),
            ]);
        }

        return $issues;
    }
}
