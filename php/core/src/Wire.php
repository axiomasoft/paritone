<?php

declare(strict_types=1);

namespace Paritone\Core;

use DomainException;
use RuntimeException;

final class Wire
{
    /** @var array<string, array<string, mixed>> */
    private array $cache = [];

    public function __construct(private readonly string $spec) {}

    /** @return array<string, mixed> */
    public function registry(string $name): array
    {
        if (isset($this->cache[$name])) {
            return $this->cache[$name];
        }

        $raw = file_get_contents($this->spec . '/' . $name . '.json');
        $data = $raw === false ? null : json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        if (! is_array($data) || array_filter(array_keys($data), 'is_int') !== []) {
            throw new RuntimeException('Invalid registry ' . $name);
        }

        /** @var array<string, mixed> $data */
        $this->cache[$name] = $data;

        return $data;
    }

    public function scale(string $currency): int
    {
        $scale = $this->registry('iso4217-active')[$currency] ?? null;

        return is_int($scale) ? $scale : throw new DomainException('INVALID_CURRENCY');
    }

    /** @param array<mixed> $input */
    public function money(array $input): string
    {
        $minor = $input['minor'] ?? null;
        $currency = $input['currency'] ?? null;
        if (
            count($input) !== 2
            || ! is_string($minor)
            || preg_match('/^(?:0|-?[1-9][0-9]{0,18})$/D', $minor) !== 1
            || (string) (int) $minor !== $minor
            || ! is_string($currency)
            || ! isset($this->registry('iso4217-active')[$currency])
        ) {
            throw new DomainException('INVALID_MONEY');
        }

        return Jcs::canonical(json_encode($input, JSON_THROW_ON_ERROR));
    }

    public function identifier(string $id): string
    {
        if (preg_match('/^([a-z]{2,4}_)[0-7][0-9A-HJKMNP-TV-Z]{25}$/D', $id, $parts) === 1) {
            $kind = $this->registry('identifier-registry.v1')[$parts[1]] ?? null;
            if (is_string($kind)) {
                return $kind;
            }
        }

        throw new DomainException('INVALID_ULID');
    }

    public static function divide(string $mode, int $n, int $d): int
    {
        if ($d < 1) {
            throw new DomainException('INVALID_ROUNDING');
        }

        $unit = match ($mode) {
            'WHOLE_UNIT_HALF_UP' => 100,
            'HALF_UP', 'HALF_EVEN', 'FLOOR', 'CEIL' => 1,
            default => throw new DomainException('INVALID_ROUNDING'),
        };

        if ($unit === 100 && $d > intdiv(PHP_INT_MAX, 100)) {
            throw new DomainException('INVALID_ROUNDING');
        }
        $scaledD = $d * $unit;

        if ($n === PHP_INT_MIN && $scaledD === 1) {
            return PHP_INT_MIN;
        }

        $q = intdiv($n, $scaledD);
        $r = $n % $scaledD;
        $absR = $r < 0 ? -$r : $r;
        $halfCmp = $absR <=> ($scaledD - $absR);

        $adjust = match ($mode) {
            'HALF_UP', 'WHOLE_UNIT_HALF_UP' => $halfCmp >= 0,
            'HALF_EVEN' => $halfCmp > 0 || ($halfCmp === 0 && ($q % 2) !== 0),
            'FLOOR' => $r < 0,
            'CEIL' => $r > 0,
        };

        $rounded = $q + ($adjust ? ($r <=> 0) : 0);
        if ($unit === 100) {
            $maxQ = intdiv(PHP_INT_MAX, 100);
            $minQ = intdiv(PHP_INT_MIN, 100);
            if ($rounded > $maxQ || $rounded < $minQ) {
                throw new DomainException('INVALID_ROUNDING');
            }
        }

        return $rounded * $unit;
    }

    /** @param array<string, mixed> $event */
    public static function event(array $event): bool
    {
        $at = $event['occurred_at'] ?? null;

        $formatted = null;
        if (is_string($at)) {
            $parsed = \DateTimeImmutable::createFromFormat('Y-m-d\TH:i:s\Z', $at, new \DateTimeZone('UTC'));
            $formatted = $parsed instanceof \DateTimeImmutable ? $parsed->format('Y-m-d\TH:i:s\Z') : null;
        }

        return count($event) === 7
            && ($event['schema_version'] ?? null) === 1
            && $formatted === $at
            && is_string($event['idempotency_key'] ?? null)
            && $event['idempotency_key'] !== ''
            && self::matches($event['event_id'] ?? null, 'evt_[0-7][0-9A-HJKMNP-TV-Z]{25}')
            && self::matches($event['tenant_id'] ?? null, 'ten_[0-7][0-9A-HJKMNP-TV-Z]{25}')
            && self::matches($event['trace_id'] ?? null, '[a-f0-9]{32}')
            && self::matches($event['payload_jcs_sha256'] ?? null, '[a-f0-9]{64}');
    }

    private static function matches(mixed $s, string $pattern): bool
    {
        return is_string($s) && preg_match('/^' . $pattern . '$/D', $s) === 1;
    }
}
