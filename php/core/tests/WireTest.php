<?php
declare(strict_types=1);

use Paritone\Core\{Wire, Jcs};
use PHPUnit\Framework\TestCase;

final class WireTest extends TestCase
{
    public function testRegistryHasUniqueDomainsAndExactMoney(): void
    {
        $wire = new Wire(__DIR__.'/../../../spec/v1');
        $registry = $wire->registry('identifier-registry.v1');
        self::assertCount(count($registry), array_unique($registry));
        self::assertSame('{"currency":"USD","minor":"9007199254740993"}',
            $wire->money(['minor'=>'9007199254740993','currency'=>'USD']));
        self::assertSame(-2, Wire::divide('HALF_EVEN', -5, 2));
    }

    public function testDuplicateEscapedKeyIsRejected(): void
    {
        $this->expectException(DomainException::class);
        $this->expectExceptionMessage('INVALID_JSON');
        Jcs::canonical('{"k":1,"\\u006b":2}');
    }
}
