<?php
declare(strict_types=1);

namespace Paritone\Laravel\Console;

use Illuminate\Console\Command;
use Paritone\Laravel\ManifestRunner;

final class StatusCommand extends Command
{
    protected $signature = 'paritone:status
        {--package= : Inspect only a specific registered package}
        {--dsn= : Direct PostgreSQL PDO DSN (defaults to config)}';

    protected $description = 'Show applied/pending status for registered Paritone manifests';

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
        $rows = $runner->status($dsn, is_string($package) && $package !== '' ? $package : null);
        $this->table(
            ['Package', 'Namespace', 'Owner', 'Min Reader', 'Applied', 'Pending', 'Total'],
            array_map(static fn (array $r): array => [
                $r['package'], $r['namespace'], $r['owner_runtime'], $r['min_reader_version'],
                $r['applied'], $r['pending'], $r['total'],
            ], $rows),
        );
        return self::SUCCESS;
    }
}
