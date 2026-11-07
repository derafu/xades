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

use Derafu\Certificate\Certificate;
use Derafu\Certificate\Contract\CertificateInterface;
use Derafu\Signature\Support\Algorithms;
use Derafu\Xades\Contract\VersionInterface;
use Derafu\Xades\Exception\XadesException;
use Derafu\Xades\Property\AttributeCertificate;
use Derafu\Xades\Property\SignerRole;
use Derafu\Xades\Support\Dom;
use Derafu\Xades\Support\XmlWriter;
use DOMElement;

/**
 * What the versions of XAdES that have the namespace `v1.3.2#` have in common.
 *
 * Both versions write the same elements except the three that have a version
 * of 2016 (the certificate of the signer, the place and the role) and what the
 * certificate has inside.
 */
abstract class AbstractVersion implements VersionInterface
{
    /**
     * The namespace of XAdES 1.3.2, that the versions of 2006 to 2016 have.
     */
    public const string NAMESPACE = 'http://uri.etsi.org/01903/v1.3.2#';

    /**
     * {@inheritDoc}
     */
    public function getNamespace(): string
    {
        return self::NAMESPACE;
    }

    /**
     * {@inheritDoc}
     */
    public function writeSigningCertificate(
        XmlWriter $writer,
        CertificateInterface $certificate,
        string $digestAlgorithm,
        bool $chain
    ): DOMElement {
        $certificates = [$certificate];
        if ($chain) {
            foreach ($certificate->getCertificateChain() as $pem) {
                $certificates[] = new Certificate($pem);
            }
        }

        $items = [];
        foreach ($certificates as $item) {
            $items[] = $writer->element('Cert', [], [
                $writer->element('CertDigest', [], $writer->digest(
                    Algorithms::DIGESTS[$digestAlgorithm]['uri'],
                    base64_encode($item->getFingerprint($digestAlgorithm, true))
                )),
                ...$this->writeIssuerSerial($writer, $item),
            ]);
        }

        return $writer->element($this->getSigningCertificateName(), [], $items);
    }

    /**
     * {@inheritDoc}
     */
    public function checkSigningCertificate(DOMElement $element, CertificateInterface $certificate): array
    {
        $cert = Dom::child($element, 'Cert', self::NAMESPACE);
        if ($cert === null) {
            return [new XadesException([
                'The {element} of the signature properties does not have a Cert.',
                'element' => $this->getSigningCertificateName(),
            ])];
        }

        $issues = $this->checkDigest($cert, $certificate);
        if ($issues !== []) {
            return $issues;
        }

        return $this->checkIssuerSerial($cert, $certificate);
    }

    /**
     * Writes what identifies the issuer and the serial number of a certificate
     * in a `Cert`: it is not the same in every version.
     *
     * @return list<DOMElement>
     */
    abstract protected function writeIssuerSerial(XmlWriter $writer, CertificateInterface $certificate): array;

    /**
     * Checks what identifies the issuer and the serial number of the
     * certificate in a `Cert`.
     *
     * @return list<XadesException>
     */
    abstract protected function checkIssuerSerial(DOMElement $cert, CertificateInterface $certificate): array;

    /**
     * Writes the roles that the signer claims.
     *
     * @return list<DOMElement>
     */
    protected function writeClaimedRoles(XmlWriter $writer, SignerRole $role): array
    {
        if ($role->claimed === []) {
            return [];
        }

        return [$writer->element('ClaimedRoles', [], array_map(
            fn ($claimed): DOMElement => $writer->element('ClaimedRole', [], $writer->content($claimed)),
            $role->claimed
        ))];
    }

    /**
     * Writes an attribute certificate: a base64 text with its attributes.
     */
    protected function writeAttributeCertificate(XmlWriter $writer, string $name, AttributeCertificate $certificate): DOMElement
    {
        return $writer->element(
            $name,
            ['Id' => $certificate->id, 'Encoding' => $certificate->encoding],
            $certificate->value
        );
    }

    /**
     * Checks the digest of the first certificate of the signer.
     *
     * @return list<XadesException>
     */
    private function checkDigest(DOMElement $cert, CertificateInterface $certificate): array
    {
        $digest = Dom::child($cert, 'CertDigest', self::NAMESPACE);
        $method = $digest !== null ? Dom::child($digest, 'DigestMethod', XmlWriter::DS) : null;
        $value = $digest !== null ? Dom::text($digest, 'DigestValue', XmlWriter::DS) : null;
        if ($method === null || $value === null) {
            return [new XadesException([
                'The Cert of the signature properties does not have its {element}.',
                'element' => 'CertDigest',
            ])];
        }

        $algorithm = $method->getAttribute('Algorithm');
        $hash = Algorithms::hashByUri($algorithm);
        if ($hash === null) {
            return [new XadesException([
                'The digest algorithm "{algorithm}" of the certificate of the signer is not supported.',
                'algorithm' => $algorithm,
            ])];
        }

        if (!hash_equals(base64_encode($certificate->getFingerprint($hash, true)), (string) preg_replace('/\s+/', '', $value))) {
            return [new XadesException(
                'The digest of the certificate of the signer that the signature properties have is not the one of the certificate of the signature.'
            )];
        }

        return [];
    }
}
