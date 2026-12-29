<?php
declare(strict_types=1);

namespace Paritone\Laravel\Console;

use Illuminate\Console\Command;
use Paritone\Laravel\ManifestRunner;

final class MigrateCommand extends Command
{
    protected $signature = 'paritone:migrate
        {--package= : Run only a specific registered package}
        {--dsn= : Direct PostgreSQL PDO DSN (defaults to DATABASE_URL / config)}
        {--dry-run : Inspect pending migrations without applying DDL}
        {--force-owner : Allow PHP to apply manifests owned by rust}';

    protected $description = 'Apply or verify registered Paritone universal migrations (paritone-migrations.v1)';

    public function handle(ManifestRunner $runner): int
    {
        $dsnOpt = $this->option('dsn');
        $dsnCfg = config('paritone.dsn', '');
        $dsn = is_string($dsnOpt) && $dsnOpt !== '' ? $dsnOpt : (is_string($dsnCfg) ? $dsnCfg : '');
        if ($dsn === '') {
            $this->error('Missing --dsn or config(paritone.dsn).');
            return self::FAILURE;
        }
        $package = $this->option('package');
        $results = $runner->migrate(
            $dsn,
            is_string($package) && $package !== '' ? $package : null,
            (bool) $this->option('dry-run'),
            (bool) $this->option('force-owner'),
        );
        $this->table(
            ['Package', 'Action', 'Owner', 'Applied', 'Pending', 'Total'],
            array_map(static fn (array $r): array => [
                $r['package'], $r['action'], $r['owner_runtime'], $r['applied'], $r['pending'], $r['total'],
            ], $results),
        );
        return self::SUCCESS;
    }
}
