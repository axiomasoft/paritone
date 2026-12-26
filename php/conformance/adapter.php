<?php

declare(strict_types=1);

use Paritone\Core\Adapter\NdjsonServer;
use Paritone\Core\Axlic;
use Paritone\Core\Ed25519;
use Paritone\Core\Jcs;
use Paritone\Core\UlidBridge;
use Paritone\Core\Wire;

$rootAutoload = __DIR__ . '/../../vendor/autoload.php';
$coreAutoload = __DIR__ . '/../core/vendor/autoload.php';
require is_file($rootAutoload) ? $rootAutoload : $coreAutoload;

$wire = new Wire(__DIR__ . '/../../spec/v1');
/** @var array<string, int> $errors */
$errors = $wire->registry('errors');

$server = (new NdjsonServer($errors))
    ->register('PrefixedUlid', static fn(mixed $v): string => is_string($v)
        ? $wire->identifier($v)
        : throw new DomainException('INVALID_ULID'))
    ->register('WireMoney', static fn(mixed $v): string => is_array($v)
        ? $wire->money($v)
        : throw new DomainException('INVALID_MONEY'))
    ->register('Iso4217', static fn(mixed $v): int => is_string($v)
        ? $wire->scale($v)
        : throw new DomainException('INVALID_CURRENCY'))
    ->register('RoundingMode', static function (mixed $v): int {
        if (! is_array($v) || count($v) !== 3 || ! is_string($v[0] ?? null) || ! is_int($v[1] ?? null) || ! is_int($v[2] ?? null)) {
            throw new DomainException('INVALID_ROUNDING');
        }

        return Wire::divide($v[0], $v[1], $v[2]);
    })
    ->register('Rfc8785Jcs', static fn(mixed $v): string => is_string($v)
        ? Jcs::canonical($v)
        : throw new DomainException('INVALID_JSON'))
    ->register('TenantGuc', static function (mixed $v) use ($wire): mixed {
        if (! is_string($v)) {
            throw new DomainException('INVALID_PROFILE');
        }

        return $wire->registry('tenant-guc.v1')[$v] ?? throw new DomainException('INVALID_PROFILE');
    })
    ->register('EventEnvelope', static function (mixed $v): bool {
        if (! is_array($v)) {
            throw new DomainException('INVALID_EVENT');
        }
        /** @var array<string, mixed> $v */
        return Wire::event($v) ? true : throw new DomainException('INVALID_EVENT');
    })
    ->register('Ed25519', static function (mixed $v): bool {
        if (! is_array($v) || count($v) !== 3 || ! is_string($v[0] ?? null) || ! is_string($v[1] ?? null) || ! is_string($v[2] ?? null)) {
            throw new DomainException('INVALID_SIGNATURE');
        }
        try {
            $key = sodium_hex2bin($v[0]);
            $msg = sodium_hex2bin($v[1]);
            $sig = sodium_hex2bin($v[2]);
        } catch (\SodiumException) {
            throw new DomainException('INVALID_SIGNATURE');
        }

        return Ed25519::verify($key, $msg, $sig) ? true : throw new DomainException('INVALID_SIGNATURE');
    })
    ->register('AxlicV11', static function (mixed $v): array {
        if (
            ! is_array($v)
            || ! is_string($v['envelopeJson'] ?? null)
            || ! is_array($v['trustedKeys'] ?? null)
            || ! is_string($v['expectedProductCode'] ?? null)
        ) {
            throw new DomainException('INVALID_AXLIC');
        }
        /** @var array<string, string> $trustedKeys */
        $trustedKeys = $v['trustedKeys'];
        $res = Axlic::verify($v['envelopeJson'], $trustedKeys, $v['expectedProductCode']);

        return [
            'envelopeSeq' => $res['envelopeSeq'],
            'keyId' => $res['keyId'],
            'payloadSha256' => $res['payloadSha256'],
            'productCode' => $res['productCode'],
        ];
    })
    ->register('EnvelopeSequence', static function (mixed $v): array {
        if (! is_array($v) || ! is_array($v['initialState'] ?? null) || ! is_array($v['commands'] ?? null) || ! is_string($v['id_seed'] ?? null)) {
            throw new DomainException('INVALID_EVENT');
        }
        /** @var array<string, mixed> $state */
        $state = $v['initialState'];
        $events = [];
        $errList = [];
        $results = [];
        foreach ($v['commands'] as $command) {
            if (! is_array($command) || ! is_int($command['seq'] ?? null) || ! is_int($state['seq'] ?? null)) {
                throw new DomainException('INVALID_EVENT');
            }
            $seq = $command['seq'];
            if ($seq > $state['seq']) {
                /** @var array<string, mixed> $command */
                $state = $command;
                $results[] = 'advance';
                $events[] = ['id' => $v['id_seed'] . '-' . $seq, 'at' => $v['clock'] ?? null, 'seq' => $seq];
            } elseif ($seq === $state['seq'] && ($command['sha256'] ?? null) === ($state['sha256'] ?? null)) {
                $results[] = 'noop';
            } else {
                $results[] = 'reject';
                $errList[] = $seq < $state['seq'] ? 'STALE_ENVELOPE_SEQ' : 'ENVELOPE_CONFLICT';
            }
        }

        return ['state' => $state, 'results' => $results, 'events' => $events, 'errors' => $errList];
    })
    ->register('UlidBridge', static function (mixed $v): array {
        if (! is_array($v) || ! is_string($v['prefix'] ?? null) || ! is_string($v['uuid'] ?? null)) {
            throw new DomainException('INVALID_UUID');
        }
        $ulid = UlidBridge::uuidToPrefixedUlid($v['prefix'], $v['uuid']);
        $decoded = UlidBridge::prefixedUlidToUuid($v['prefix'], $ulid);

        return ['ulid' => $ulid, 'uuid' => $decoded];
    });

$server->run();
