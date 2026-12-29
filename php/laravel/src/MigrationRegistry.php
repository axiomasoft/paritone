<?php
declare(strict_types=1);

namespace Paritone\Laravel;

use InvalidArgumentException;

final class MigrationRegistry
{
    /** @var array<string, MigrationEntry> */
    private array $entries = [];

    public function register(string $package, string $manifestPath, string $sqlDirectory): void
    {
        if ($package === '' || !is_file($manifestPath) || !is_dir($sqlDirectory)) {
            throw new InvalidArgumentException("Invalid Paritone migration registration for [{$package}].");
        }
        $this->entries[$package] = new MigrationEntry($package, $manifestPath, $sqlDirectory);
    }

    /** @return list<MigrationEntry> */
    public function all(?string $package = null): array
    {
        if ($package !== null && $package !== '') {
            if (!isset($this->entries[$package])) {
                throw new InvalidArgumentException("Paritone migration package [{$package}] is not registered.");
            }
            return [$this->entries[$package]];
        }
        return array_values($this->entries);
    }
}
