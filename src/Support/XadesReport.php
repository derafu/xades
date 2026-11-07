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

use Derafu\Signature\Contract\SignatureValidationResultInterface;
use Derafu\Xades\Exception\XadesException;

/**
 * What the validation of the XAdES signatures of a document found: the result of
 * each signature, and what its XAdES properties do not follow.
 */
final class XadesReport
{
    /**
     * @param array<SignatureValidationResultInterface> $signatures One result for
     * each signature of the document.
     * @param array<int, list<XadesException>> $issues What the properties of each
     * signature do not follow, by the position of the signature.
     */
    public function __construct(
        private readonly array $signatures,
        private readonly array $issues,
    ) {
    }

    /**
     * The result of each signature of the document.
     *
     * @return list<SignatureValidationResultInterface>
     */
    public function getSignatures(): array
    {
        return array_values($this->signatures);
    }

    /**
     * What the properties of every signature do not follow.
     *
     * @return list<XadesException>
     */
    public function getIssues(): array
    {
        return array_merge(...array_values($this->issues));
    }

    /**
     * What the properties of a signature do not follow.
     *
     * @param int $signature The position of the signature, from `0`.
     * @return list<XadesException>
     */
    public function getIssuesOf(int $signature): array
    {
        return $this->issues[$signature] ?? [];
    }

    /**
     * Indicates if every signature of the document is valid.
     */
    public function areSignaturesValid(): bool
    {
        foreach ($this->signatures as $signature) {
            if (!$signature->isValid()) {
                return false;
            }
        }

        return true;
    }

    /**
     * Indicates if the properties of every signature follow XAdES.
     */
    public function areConformant(): bool
    {
        return $this->getIssues() === [];
    }

    /**
     * Indicates if every signature is valid and its properties follow XAdES.
     */
    public function isValid(): bool
    {
        return $this->areSignaturesValid() && $this->areConformant();
    }
}
