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

use Derafu\Xades\Exception\XadesException;

/**
 * Interface for the registry of the versions of XAdES that the package knows.
 */
interface VersionRegistryInterface
{
    /**
     * Gives a version.
     *
     * @param string|null $id The identifier of the version. If it is `null`, the
     * default one.
     * @throws XadesException If the version is not supported.
     */
    public function get(?string $id = null): VersionInterface;

    /**
     * Gives every version, by its identifier.
     *
     * @return array<string, VersionInterface>
     */
    public function all(): array;
}
