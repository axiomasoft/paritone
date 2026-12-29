<?php
declare(strict_types=1);

namespace Paritone\Laravel\Testing;

use Paritone\Laravel\ManifestRunner;

/**
 * Helper trait for Laravel PHPUnit/Pest tests to apply registered Paritone
 * manifests instead of duplicating database/migrations/*.php files.
 */
trait UsesParitoneMigrations
{
    /**
     * @return list<array{package:string,action:string,owner_runtime:string,applied:int,pending:int,total:int}>
     */
    protected function runParitoneMigrations(string $dsn, ?string $package = null, bool $forceOwner = false): array
    {
        /** @var ManifestRunner $runner */
        $runner = app(ManifestRunner::class);
        return $runner->migrate($dsn, $package, false, $forceOwner);
    }
}
