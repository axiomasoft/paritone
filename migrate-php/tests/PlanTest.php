<?php
declare(strict_types=1);

use Paritone\Migration\Plan;
use PHPUnit\Framework\TestCase;

final class PlanTest extends TestCase
{
    private const MANIFEST = <<<'JSON'
    {
      "format":"paritone-migrations.v1","schema_namespace":"inventory","package_name":"catalog",
      "owned_prefixes":["demo_"],"dialect":"pg19","owner_runtime":"php",
      "min_reader_version":"1","min_writer_version":"2","migrations":[
        {"version":1,"file":"create.sql","sha256":"a31f4e8eb587530774e4a5a38e589e1379266f3839372d0eda3c3abc653ef5eb"}
      ]
    }
    JSON;

    public function testVerifiedTemplateAndDirectDsn(): void
    {
        $plan = Plan::load(self::MANIFEST, __DIR__.'/sql');
        self::assertSame('CREATE TABLE inventory.demo_items(id integer PRIMARY KEY);', $plan->steps[0]['sql']);
        self::assertSame('bba4e901d1c27f5f8b9cb4853285809fc854c84d3697e4ccc3e7b74a45e210c3', $plan->steps[0]['rendered']);
        $this->expectException(DomainException::class);
        $this->expectExceptionMessage('DIRECT_DSN_REQUIRED');
        $plan->apply('mysql:host=localhost', __DIR__);
    }

    public function testReservedAndOverlappingPrefixes(): void
    {
        self::assertSame(['app_','app2_'], Plan::prefixes(['app_','app2_'], ['billing_']));
        foreach (['pg_','ax_log_','sql_','1_','a','A_','a-b_',''] as $prefix) {
            try {
                Plan::prefixes([$prefix]);
                self::fail('accepted '.$prefix);
            } catch (DomainException $e) {
                self::assertSame('INVALID_PREFIX', $e->getMessage());
            }
        }
        foreach (['app_','app_b_','app_b_c_'] as $prefix) {
            try {
                Plan::prefixes([$prefix], ['app_b_']);
                self::fail('overlap '.$prefix);
            } catch (DomainException $e) {
                self::assertSame('PREFIX_COLLISION', $e->getMessage());
            }
        }
    }
}
