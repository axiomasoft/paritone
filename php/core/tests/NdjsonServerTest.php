<?php

declare(strict_types=1);

use Paritone\Core\Adapter\NdjsonServer;
use PHPUnit\Framework\TestCase;

final class NdjsonServerTest extends TestCase
{
    public function testDispatchesOperationsAndFormatsCanonicalProblems(): void
    {
        $server = (new NdjsonServer(['BAD_INPUT' => 422]))
            ->register('echo', static fn(mixed $v): mixed => $v)
            ->register('fail', static fn(mixed $v): never => throw new DomainException('BAD_INPUT'));

        self::assertSame('{"a":2,"z":1}', $server->handleLine('["echo",{"z":1,"a":2}]'));
        self::assertSame(
            '{"error_code":"BAD_INPUT","status":422,"title":"BAD INPUT","type":"urn:paritone:problem:BAD_INPUT"}',
            $server->handleLine('["fail",null]'),
        );
        self::assertSame(
            '{"error_code":"UNKNOWN_OPERATION","status":422,"title":"UNKNOWN OPERATION","type":"urn:paritone:problem:UNKNOWN_OPERATION"}',
            $server->handleLine('["missing",{}]'),
        );
    }
}
