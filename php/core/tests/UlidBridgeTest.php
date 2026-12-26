<?php

declare(strict_types=1);

use Paritone\Core\UlidBridge;
use PHPUnit\Framework\TestCase;

final class UlidBridgeTest extends TestCase
{
    public function testDeterministicUuidToPrefixedUlidBijection(): void
    {
        $vectors = [
            ['ten_', '00000000-0000-0000-0000-000000000000', 'ten_00000000000000000000000000'],
            ['ail_', 'ffffffff-ffff-ffff-ffff-ffffffffffff', 'ail_7ZZZZZZZZZZZZZZZZZZZZZZZZZ'],
            ['pyr_', '018f0000-0000-7000-8000-00000000001f', 'pyr_01HW000000E00800000000000Z'],
            ['op_', '01944b50-1234-7abc-8def-0123456789ab', 'op_01JH5N04HMFAY8VVR14D2PF2DB'],
        ];

        foreach ($vectors as [$prefix, $uuid, $expectedUlid]) {
            $ulid = UlidBridge::uuidToPrefixedUlid($prefix, $uuid);
            self::assertSame($expectedUlid, $ulid);
            self::assertSame($uuid, UlidBridge::prefixedUlidToUuid($prefix, $ulid));
        }
    }

    public function testRejectsInvalidUuidAndPrefix(): void
    {
        $this->expectException(DomainException::class);
        $this->expectExceptionMessage('INVALID_UUID');
        UlidBridge::uuidToPrefixedUlid('pyr_', '018f000000007000800000000000001f');
    }

    public function testRejectsOverflowUlidBody(): void
    {
        $this->expectException(DomainException::class);
        $this->expectExceptionMessage('INVALID_ULID');
        UlidBridge::prefixedUlidToUuid('ten_', 'ten_80000000000000000000000000');
    }
}
