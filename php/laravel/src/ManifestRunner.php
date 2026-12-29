<?php
declare(strict_types=1);

namespace Paritone\Laravel;

use Paritone\Migration\Plan;
use RuntimeException;

final readonly class ManifestRunner
{
    public function __construct(
        private MigrationRegistry $registry,
        private string $sharedSqlDirectory,
    ) {}

    public function loadPlan(MigrationEntry $entry): Plan
    {
        $raw = file_get_contents($entry->manifestPath);
        if ($raw === false) {
            throw new RuntimeException("Unable to read manifest [{$entry->manifestPath}].");
        }
        return Plan::load($raw, $entry->sqlDirectory);
    }

    /**
     * @return list<array{package:string,action:string,owner_runtime:string,applied:int,pending:int,total:int}>
     */
    public function migrate(string $dsn, ?string $package = null, bool $dryRun = false, bool $forceOwner = false): array
    {
        $results = [];
        foreach ($this->registry->all($package) as $entry) {
            $plan = $this->loadPlan($entry);
            $owner = $plan->ownerRuntime();
            if ($owner === 'rust' && !$forceOwner) {
                $status = $plan->verify($dsn);
                $results[] = [
                    'package' => $entry->package,
                    'action' => 'verified_rust_owner',
                    'owner_runtime' => $owner,
                    'applied' => $status['applied'],
                    'pending' => $status['pending'],
                    'total' => $status['total'],
                ];
                continue;
            }
            if ($dryRun) {
                $status = $plan->status($dsn);
                $results[] = [
                    'package' => $entry->package,
                    'action' => 'dry_run',
                    'owner_runtime' => $owner,
                    'applied' => $status['applied'],
                    'pending' => $status['pending'],
                    'total' => $status['total'],
                ];
                continue;
            }
            $applied = $plan->apply($dsn, $this->sharedSqlDirectory);
            $results[] = [
                'package' => $entry->package,
                'action' => 'applied',
                'owner_runtime' => $owner,
                'applied' => $applied,
                'pending' => 0,
                'total' => count($plan->steps),
            ];
        }
        return $results;
    }

    /**
     * @return list<array{package:string,namespace:string,owner_runtime:string,min_reader_version:string,applied:int,pending:int,total:int,clean:bool}>
     */
    public function status(string $dsn, ?string $package = null): array
    {
        $results = [];
        foreach ($this->registry->all($package) as $entry) {
            $results[] = $this->loadPlan($entry)->status($dsn);
        }
        return $results;
    }

    /**
     * @return list<array{package:string,namespace:string,owner_runtime:string,min_reader_version:string,applied:int,pending:int,total:int,clean:bool}>
     */
    public function verify(string $dsn, ?string $package = null): array
    {
        $results = [];
        foreach ($this->registry->all($package) as $entry) {
            $results[] = $this->loadPlan($entry)->verify($dsn);
        }
        return $results;
    }
}
