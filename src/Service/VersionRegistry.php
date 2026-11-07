<?php

declare(strict_types=1);

/**
 * Derafu: XAdES - Library for XAdES electronic signatures.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\Xades\Service;

use Derafu\Xades\Contract\VersionInterface;
use Derafu\Xades\Contract\VersionRegistryInterface;
use Derafu\Xades\Exception\XadesException;
use Derafu\Xades\Version\Version132;
use Derafu\Xades\Version\Version132Rev201601;

/**
 * Registry of the versions of XAdES that the package knows.
 */
final class VersionRegistry implements VersionRegistryInterface
{
    /**
     * The versions, by their identifier.
     *
     * @var array<string, VersionInterface>
     */
    private readonly array $versions;

    /**
     * @param string $default The identifier of the version that is used when
     * none is asked for.
     */
    public function __construct(private readonly string $default = Version132::ID)
    {
        $versions = [new Version132(), new Version132Rev201601()];
        $this->versions = array_combine(
            array_map(static fn (VersionInterface $version): string => $version->getId(), $versions),
            $versions
        );

        $this->get($default);
    }

    /**
     * {@inheritDoc}
     */
    public function get(?string $id = null): VersionInterface
    {
        return $this->versions[$id ?? $this->default] ?? throw new XadesException([
            'The version "{version}" of XAdES is not supported. The supported ones are: {versions}.',
            'version' => (string) $id,
            'versions' => implode(', ', array_keys($this->versions)),
        ]);
    }

    /**
     * {@inheritDoc}
     */
    public function all(): array
    {
        return $this->versions;
    }
}
