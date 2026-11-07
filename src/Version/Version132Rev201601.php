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
use Derafu\Xades\Exception\XadesException;
use Derafu\Xades\Property\ProductionPlace;
use Derafu\Xades\Property\SignerRole;
use Derafu\Xades\Support\Dom;
use Derafu\Xades\Support\XmlWriter;
use DOMElement;

/**
 * XAdES 1.3.2 with the schema of 2016 (ETSI EN 319 132-1, `XAdES01903v132-201601.xsd`):
 * the certificate of the signer is written with the DER of its issuer and its
 * serial number (`IssuerSerialV2`), the place with the street, and the role with
 * the attribute certificates and the signed assertions.
 *
 * It has the same namespace as the version `1.3.2`: it is a revision of its
 * schema.
 */
final class Version132Rev201601 extends AbstractVersion
{
    public const string ID = '1.3.2-201601';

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
        return dirname(__DIR__, 2) . '/resources/schemas/XAdES01903v132-201601.xsd';
    }

    /**
     * {@inheritDoc}
     */
    public function getSigningCertificateName(): string
    {
        return 'SigningCertificateV2';
    }

    /**
     * {@inheritDoc}
     */
    public function getProductionPlaceName(): string
    {
        return 'SignatureProductionPlaceV2';
    }

    /**
     * {@inheritDoc}
     */
    public function getSignerRoleName(): string
    {
        return 'SignerRoleV2';
    }

    /**
     * {@inheritDoc}
     */
    public function writeProductionPlace(XmlWriter $writer, ProductionPlace $place): DOMElement
    {
        $items = [];
        foreach (['City' => $place->city, 'StreetAddress' => $place->streetAddress, 'StateOrProvince' => $place->stateOrProvince, 'PostalCode' => $place->postalCode, 'CountryName' => $place->countryName] as $name => $value) {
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
        $items = $this->writeClaimedRoles($writer, $role);
        if ($role->certified !== []) {
            $items[] = $writer->element('CertifiedRolesV2', [], array_map(
                fn ($certified): DOMElement => $writer->element('CertifiedRole', [], [
                    $this->writeAttributeCertificate($writer, 'X509AttributeCertificate', $certified),
                ]),
                $role->certified
            ));
        }
        if ($role->assertions !== []) {
            $items[] = $writer->element('SignedAssertions', [], array_map(
                fn ($assertion): DOMElement => $writer->element('SignedAssertion', [], $writer->content($assertion)),
                $role->assertions
            ));
        }

        return $writer->element($this->getSignerRoleName(), [], $items);
    }

    /**
     * {@inheritDoc}
     */
    protected function writeIssuerSerial(XmlWriter $writer, CertificateInterface $certificate): array
    {
        return [$writer->element('IssuerSerialV2', [], base64_encode($certificate->getIssuerSerialDer()))];
    }

    /**
     * {@inheritDoc}
     *
     * The issuer and the serial number are optional in this version: only if
     * they are there they are checked.
     */
    protected function checkIssuerSerial(DOMElement $cert, CertificateInterface $certificate): array
    {
        $issuerSerial = Dom::text($cert, 'IssuerSerialV2', self::NAMESPACE);
        if ($issuerSerial === null) {
            return [];
        }

        $expected = base64_encode($certificate->getIssuerSerialDer());
        if (!hash_equals($expected, (string) preg_replace('/\s+/', '', $issuerSerial))) {
            return [new XadesException(
                'The issuer and the serial number (IssuerSerialV2) that the signature properties have for the certificate of the signer are not the ones of the certificate.'
            )];
        }

        return [];
    }
}
