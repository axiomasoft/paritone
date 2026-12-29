<?php
declare(strict_types=1);

namespace Paritone\Laravel\Console;

use Illuminate\Console\Command;
use Paritone\Laravel\ManifestRunner;

final class VerifyCommand extends Command
{
    protected $signature = 'paritone:verify
        {--package= : Verify only a specific registered package}
        {--dsn= : Direct PostgreSQL PDO DSN (defaults to config)}';

    protected $description = 'Fail if any registered Paritone manifest has drift or pending migrations';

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
        $rows = $runner->verify($dsn, is_string($package) && $package !== '' ? $package : null);
        $this->info('OK: verified '.count($rows).' Paritone migration package(s).');
        return self::SUCCESS;
    }
}
