<?php
declare(strict_types=1);

namespace Paritone\Laravel\Tests;

use InvalidArgumentException;
use Orchestra\Testbench\TestCase;
use Paritone\Laravel\ManifestRunner;
use Paritone\Laravel\MigrationRegistry;
use Paritone\Laravel\ParitoneServiceProvider;
use Paritone\Laravel\Testing\UsesParitoneMigrations;

final class ParitoneLaravelTest extends TestCase
{
    use UsesParitoneMigrations;
    protected function getPackageProviders($app): array
    {
        return [ParitoneServiceProvider::class];
    }

    public function testRegistersAndValidatesManifestEntry(): void
    {
        /** @var MigrationRegistry $registry */
        $registry = $this->app->make(MigrationRegistry::class);
        $sqlDir = dirname(__DIR__, 2).'/migrate/tests/sql';
        $manifest = sys_get_temp_dir().'/paritone-test-manifest-'.uniqid('', true).'.json';
        file_put_contents($manifest, json_encode([
            'format' => 'paritone-migrations.v1',
            'schema_namespace' => 'demo',
            'package_name' => 'catalog',
            'owned_prefixes' => ['demo_'],
            'dialect' => 'pg19',
            'owner_runtime' => 'rust',
            'min_reader_version' => '0.1.0',
            'min_writer_version' => '0.1.0',
            'migrations' => [[
                'version' => 1,
                'file' => 'create.sql',
                'sha256' => hash_file('sha256', $sqlDir.'/create.sql'),
            ]],
        ], JSON_THROW_ON_ERROR));

        try {
            $registry->register('catalog', $manifest, $sqlDir);
            $all = $registry->all('catalog');
            self::assertCount(1, $all);

            /** @var ManifestRunner $runner */
            $runner = $this->app->make(ManifestRunner::class);
            $plan = $runner->loadPlan($all[0]);
            self::assertSame('rust', $plan->ownerRuntime());
            self::assertSame('0.1.0', $plan->minReaderVersion());

            $this->expectException(InvalidArgumentException::class);
            $registry->all('unknown');
        } finally {
            @unlink($manifest);
        }
    }
}
