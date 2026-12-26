<?php

declare(strict_types=1);

use Paritone\Core\Jcs;
use PHPUnit\Framework\TestCase;

final class JcsTest extends TestCase
{
    public function testMatchesAllV2JcsVectors(): void
    {
        $raw = file_get_contents(__DIR__ . '/../../../fixtures/v2/wire/Rfc8785Jcs.json');
        self::assertIsString($raw);
        /** @var list<array{0: string, 1: string, 2: string|array<string, mixed>}> $cases */
        $cases = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        self::assertCount(240, $cases);

        foreach ($cases as [$id, $input, $expected]) {
            if (is_array($expected)) {
                try {
                    Jcs::canonical($input);
                    self::fail("Expected INVALID_JSON for case {$id}");
                } catch (DomainException $e) {
                    self::assertSame($expected['error_code'], $e->getMessage(), $id);
                }
            } else {
                self::assertSame($expected, Jcs::canonical($input), $id);
            }
        }
    }
}
