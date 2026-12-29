<?php
declare(strict_types=1);

namespace Paritone\Laravel;

final readonly class MigrationEntry
{
    public function __construct(
        public string $package,
        public string $manifestPath,
        public string $sqlDirectory,
    ) {}
}
