<?php
declare(strict_types=1);

namespace Paritone\Laravel;

use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\ServiceProvider;
use Paritone\Laravel\Console\MigrateCommand;
use Paritone\Laravel\Console\StatusCommand;
use Paritone\Laravel\Console\VerifyCommand;

final class ParitoneServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->singleton(MigrationRegistry::class);
        $this->app->singleton(ManifestRunner::class, static function (Application $app): ManifestRunner {
            $sqlDirCfg = config('paritone.sql_directory', dirname(__DIR__, 3).'/sql');
            $sqlDir = is_string($sqlDirCfg) ? $sqlDirCfg : dirname(__DIR__, 3).'/sql';
            /** @var MigrationRegistry $registry */
            $registry = $app->make(MigrationRegistry::class);
            return new ManifestRunner($registry, $sqlDir);
        });
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->commands([
                MigrateCommand::class,
                StatusCommand::class,
                VerifyCommand::class,
            ]);
        }
    }
}
