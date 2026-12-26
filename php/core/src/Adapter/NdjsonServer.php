<?php

declare(strict_types=1);

namespace Paritone\Core\Adapter;

use Closure;
use DomainException;
use Paritone\Core\Jcs;
use Paritone\Core\Problem;
use RuntimeException;

/**
 * Reusable NDJSON stdio conformance adapter server for PHP dual-language packages.
 */
final class NdjsonServer
{
    /** @var array<string, Closure(mixed): mixed> */
    private array $handlers = [];

    /** @param array<string, int> $errorStatuses */
    public function __construct(private readonly array $errorStatuses = []) {}

    /** @param callable(mixed): mixed $handler */
    public function register(string $operation, callable $handler): self
    {
        $this->handlers[$operation] = $handler(...);

        return $this;
    }

    public function handleRequest(string $operation, mixed $payload): mixed
    {
        $handler = $this->handlers[$operation] ?? null;
        if ($handler === null) {
            throw new DomainException('UNKNOWN_OPERATION');
        }

        return $handler($payload);
    }

    public function handleLine(string $line): string
    {
        $decoded = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
        if (! is_array($decoded) || ! array_is_list($decoded) || count($decoded) !== 2 || ! is_string($decoded[0])) {
            throw new RuntimeException('NDJSON request must be a 2-element array [operation, payload].');
        }

        try {
            $result = $this->handleRequest($decoded[0], $decoded[1]);
        } catch (DomainException $e) {
            $code = $e->getMessage();
            $status = $this->errorStatuses[$code] ?? 422;
            $result = Problem::fromCode($code, $status)->toArray();
        }

        return Jcs::canonical(json_encode($result, JSON_THROW_ON_ERROR));
    }

    /**
     * @param  resource  $stdin
     * @param  resource  $stdout
     */
    public function run(mixed $stdin = STDIN, mixed $stdout = STDOUT): void
    {
        while (($line = fgets($stdin)) !== false) {
            if (trim($line) === '') {
                continue;
            }
            fwrite($stdout, $this->handleLine($line) . "\n");
        }
        fflush($stdout);
    }
}
