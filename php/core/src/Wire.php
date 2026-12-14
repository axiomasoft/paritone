<?php
declare(strict_types=1);

namespace Paritone\Core;

use DomainException;

final readonly class Wire
{
    public function __construct(private string $spec) {}

    /** @return array<mixed> */
    public function registry(string $name): array
    {
        $raw = file_get_contents($this->spec.'/'.$name.'.json');
        $data = $raw === false ? null : json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($data) || array_filter(array_keys($data), 'is_int')) {
            throw new \RuntimeException('Invalid registry '.$name);
        }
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
        if (count($input) !== 2 || !is_string($minor) || (string)(int)$minor !== $minor
            || !is_string($currency) || !isset($this->registry('iso4217-active')[$currency])) {
            throw new DomainException('INVALID_MONEY');
        }
        return Jcs::canonical(json_encode($input, JSON_THROW_ON_ERROR));
    }

    public function identifier(string $id): string
    {
        if (preg_match('/^([a-z]{2,4}_)[0-7][0-9A-HJKMNP-TV-Z]{25}$/D', $id, $parts)) {
            $kind = $this->registry('identifier-registry.v1')[$parts[1]] ?? null;
            if (is_string($kind)) {
                return $kind;
            }
        }
        throw new DomainException('INVALID_ULID');
    }

    public static function divide(string $mode, int $n, int $d): int
    {
        if ($d < 1 || $d > 9007199254740991 || $n > 9007199254740991 || $n < -9007199254740991) {
            throw new DomainException('INVALID_ROUNDING');
        }
        $unit = $mode === 'WHOLE_UNIT_HALF_UP' ? 100 : 1;
        $d *= $unit;
        $q = intdiv($n, $d);
        $r = $n % $d;
        $twice = abs($r) * 2;
        $adjust = match ($mode) {
            'HALF_UP', 'WHOLE_UNIT_HALF_UP' => $twice >= $d,
            'HALF_EVEN' => $twice > $d || ($twice === $d && $q % 2 !== 0),
            'FLOOR' => $r < 0,
            'CEIL' => $r > 0,
            default => throw new DomainException('INVALID_ROUNDING')
        };
        return ($q + ($adjust ? ($r <=> 0) : 0)) * $unit;
    }

    /** @param array<string,mixed> $event */
    public static function event(array $event): bool
    {
        $at = $event['occurred_at'] ?? null;
        return count($event) === 7 && ($event['schema_version'] ?? null) === 1
            && is_string($at) && (\DateTimeImmutable::createFromFormat('Y-m-d\TH:i:s\Z', $at, new \DateTimeZone('UTC')) ?: null)
                ?->format('Y-m-d\TH:i:s\Z') === $at
            && is_string($event['idempotency_key'] ?? null) && $event['idempotency_key'] !== ''
            && self::matches($event['event_id'] ?? null, 'evt_[0-7][0-9A-HJKMNP-TV-Z]{25}')
            && self::matches($event['tenant_id'] ?? null, 'ten_[0-7][0-9A-HJKMNP-TV-Z]{25}')
            && self::matches($event['trace_id'] ?? null, '[a-f0-9]{32}')
            && self::matches($event['payload_jcs_sha256'] ?? null, '[a-f0-9]{64}');
    }

    private static function matches(mixed $s, string $pattern): bool
    {
        return is_string($s) && preg_match('/^'.$pattern.'$/D', $s) === 1;
    }
}
