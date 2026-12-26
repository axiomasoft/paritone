<?php

declare(strict_types=1);

namespace Paritone\Core;

use DateTimeImmutable;
use DateTimeZone;
use DomainException;
use stdClass;

/**
 * Pure-PHP verifier for Axioma 3-Plane .axlic v1.1 entitlement envelopes.
 */
final class Axlic
{
    private const MAX_SAFE_INT = 9007199254740991;
    private const CONTOURS = [
        'standalone_solo',
        'smb_team',
        'corp_holding',
        'partner_b2b2c',
        'onprem_enterprise',
        'venue_fleet',
        'kiosk_pos',
    ];
    private const LEASE_MODES = [
        'perpetual',
        'annual_subscription',
        'monthly_cloud_slice',
        'partner_wholesale_pool',
    ];
    private const FUNDING_MODES = [
        'direct',
        'self_pay',
        'hybrid_partner_sponsored',
    ];
    private const HW_REQUIRED_CONTOURS = [
        'standalone_solo',
        'onprem_enterprise',
    ];

    /**
     * Verifies a raw JSON .axlic v1.1 envelope string against trusted Ed25519 public keys
     * and enforces exact payload.productCode match.
     *
     * @param array<string, string> $trustedKeys Map of keyId => Base64 (or raw 32-byte) Ed25519 public key
     * @return array{
     *     keyId: string,
     *     productCode: string,
     *     envelopeSeq: int,
     *     payloadSha256: string,
     *     payload: array<string, mixed>
     * }
     */
    public static function verify(string $rawJson, array $trustedKeys, string $expectedProductCode): array
    {
        Jcs::canonical($rawJson);
        $decodedObj = json_decode($rawJson, false, 512, JSON_THROW_ON_ERROR);
        $decodedArr = json_decode($rawJson, true, 512, JSON_THROW_ON_ERROR);
        if (!$decodedObj instanceof stdClass || !is_array($decodedArr)) {
            throw new DomainException('INVALID_AXLIC');
        }
        return self::verifyParsed($decodedObj, $decodedArr, $trustedKeys, $expectedProductCode);
    }

    /**
     * Verifies an already-decoded JSON object/array .axlic v1.1 envelope.
     *
     * @param array<mixed> $envelopeArr
     * @param array<string, string> $trustedKeys
     * @return array{
     *     keyId: string,
     *     productCode: string,
     *     envelopeSeq: int,
     *     payloadSha256: string,
     *     payload: array<string, mixed>
     * }
     */
    public static function verifyParsed(
        stdClass $envelopeObj,
        array $envelopeArr,
        array $trustedKeys,
        string $expectedProductCode,
    ): array {
        if (!self::matches($expectedProductCode, '^[a-z][a-z0-9_-]{1,31}$')) {
            throw new DomainException('INVALID_AXLIC');
        }
        self::validateEnvelopeShape($envelopeObj, $envelopeArr);

        /** @var string $keyId */
        $keyId = $envelopeArr['keyId'];
        /** @var string $sigB64 */
        $sigB64 = $envelopeArr['signatureEd25519'];
        /** @var array<string, mixed> $payload */
        $payload = $envelopeArr['payload'];
        /** @var stdClass $payloadObj */
        $payloadObj = $envelopeObj->payload;

        $payloadJcs = Jcs::canonical(json_encode($payloadObj, JSON_THROW_ON_ERROR));

        $rawPub = $trustedKeys[$keyId] ?? null;
        if (!is_string($rawPub)) {
            throw new DomainException('INVALID_SIGNATURE');
        }
        $pubKey = strlen($rawPub) === 32 ? $rawPub : base64_decode($rawPub, true);
        $sig = base64_decode($sigB64, true);
        if (!is_string($pubKey) || strlen($pubKey) !== 32 || !is_string($sig) || strlen($sig) !== 64) {
            throw new DomainException('INVALID_SIGNATURE');
        }
        if (!Ed25519::verify($pubKey, $payloadJcs, $sig)) {
            throw new DomainException('INVALID_SIGNATURE');
        }

        /** @var string $productCode */
        $productCode = $payload['productCode'];
        if ($productCode !== $expectedProductCode) {
            throw new DomainException('PRODUCT_MISMATCH');
        }

        /** @var int $envelopeSeq */
        $envelopeSeq = $payload['envelopeSeq'];

        return [
            'keyId' => $keyId,
            'productCode' => $productCode,
            'envelopeSeq' => $envelopeSeq,
            'payloadSha256' => hash('sha256', $payloadJcs),
            'payload' => $payload,
        ];
    }

    /** @param array<mixed> $env */
    private static function validateEnvelopeShape(stdClass $envObj, array $env): void
    {
        self::requireExactKeys($env, ['envelopeVersion', 'keyId', 'payload', 'signatureEd25519']);
        if (($env['envelopeVersion'] ?? null) !== 1
            || !self::matches($env['keyId'] ?? null, '^[a-z0-9][a-z0-9_-]{2,63}$')
            || !self::matches($env['signatureEd25519'] ?? null, '^[A-Za-z0-9+\/]{86}==$')
            || !($envObj->payload ?? null) instanceof stdClass
            || !is_array($env['payload'] ?? null)
        ) {
            throw new DomainException('INVALID_AXLIC');
        }

        $pObj = $envObj->payload;
        $p = $env['payload'];
        self::requireAllowedKeys($p, [
            'schema',
            'productCode',
            'envelopeId',
            'envelopeSeq',
            'accountId',
            'issuedAt',
            'planeAInstance',
            'planeBRegcontent',
            'planeCTariffler',
        ], ['edition']);

        if (($p['schema'] ?? null) !== 'axioma.entitlement.envelope.v1.1'
            || !self::matches($p['productCode'] ?? null, '^[a-z][a-z0-9_-]{1,31}$')
            || (isset($p['edition']) && !self::matches($p['edition'], '^[a-z0-9][a-z0-9_-]{0,63}$'))
            || !self::matches($p['envelopeId'] ?? null, '^[a-z]{2,4}_[0-7][0-9A-HJKMNP-TV-Z]{25}$')
            || !self::isIntInRange($p['envelopeSeq'] ?? null, 1, self::MAX_SAFE_INT)
            || !self::matches($p['accountId'] ?? null, '^ten_[0-7][0-9A-HJKMNP-TV-Z]{25}$')
            || !self::isUtcTimestamp($p['issuedAt'] ?? null)
            || !($pObj->planeAInstance ?? null) instanceof stdClass
            || !is_array($p['planeAInstance'] ?? null)
            || !($pObj->planeBRegcontent ?? null) instanceof stdClass
            || !is_array($p['planeBRegcontent'] ?? null)
            || !($pObj->planeCTariffler ?? null) instanceof stdClass
            || !is_array($p['planeCTariffler'] ?? null)
        ) {
            throw new DomainException('INVALID_AXLIC');
        }

        self::validatePlaneA($pObj->planeAInstance, $p['planeAInstance']);
        self::validatePlaneB($pObj->planeBRegcontent, $p['planeBRegcontent']);
        self::validatePlaneC($pObj->planeCTariffler, $p['planeCTariffler']);
    }

    /** @param array<mixed> $a */
    private static function validatePlaneA(stdClass $aObj, array $a): void
    {
        self::requireAllowedKeys(
            $a,
            [
                'contour',
                'instanceId',
                'leaseMode',
                'expiresAt',
                'graceDays',
                'warnBeforeDays',
                'monotonicClockAnchorEpochSec',
                'hwBinding',
            ],
            ['paidThroughPeriod', 'onlineLeaseUntil', 'activationHoldUntil', 'rebindLineageParent', 'hubIdentityPubKey'],
        );

        $contour = $a['contour'] ?? null;
        $instancePattern = '^inst_[0-7][0-9A-HJKMNP-TV-Z]{25}$';
        $hwBinding = $a['hwBinding'] ?? null;
        $hwBindingObj = $aObj->hwBinding ?? null;

        if (!is_string($contour) || !in_array($contour, self::CONTOURS, true)
            || !self::matches($a['instanceId'], $instancePattern)
            || (isset($a['rebindLineageParent']) && !self::matches($a['rebindLineageParent'], $instancePattern))
            || (isset($a['hubIdentityPubKey']) && !self::matches($a['hubIdentityPubKey'], '^[A-Za-z0-9+\/]{42}[AEIMQUYcgkosw048]=$'))
            || !is_string($a['leaseMode'] ?? null) || !in_array($a['leaseMode'], self::LEASE_MODES, true)
            || (array_key_exists('paidThroughPeriod', $a) && $a['paidThroughPeriod'] !== null
                && !self::matches($a['paidThroughPeriod'], '^[0-9]{4}-(0[1-9]|1[0-2])$'))
            || !self::isIntInRange($a['graceDays'] ?? null, 14, 30)
            || !self::isIntInRange($a['warnBeforeDays'] ?? null, 7, 30)
            || !self::isIntInRange($a['monotonicClockAnchorEpochSec'] ?? null, 0, self::MAX_SAFE_INT)
        ) {
            throw new DomainException('INVALID_AXLIC');
        }

        foreach (['expiresAt', 'onlineLeaseUntil', 'activationHoldUntil'] as $date) {
            if (isset($a[$date]) && !self::isUtcTimestamp($a[$date])) {
                throw new DomainException('INVALID_AXLIC');
            }
        }

        if ($hwBinding !== null || in_array($contour, self::HW_REQUIRED_CONTOURS, true)) {
            if (!$hwBindingObj instanceof stdClass || !is_array($hwBinding) || !is_array($hwBindingObj->traitDigests ?? null)) {
                throw new DomainException('INVALID_AXLIC');
            }
            self::validateHwBinding($hwBinding);
        }
    }

    /** @param array<mixed> $hw */
    private static function validateHwBinding(array $hw): void
    {
        self::requireExactKeys($hw, ['installSaltHex', 'thresholdK', 'totalN', 'traitDigests']);
        $digests = $hw['traitDigests'] ?? null;
        if (!self::matches($hw['installSaltHex'] ?? null, '^[0-9a-f]{32}$')
            || ($hw['thresholdK'] ?? null) !== 3
            || ($hw['totalN'] ?? null) !== 5
            || !is_array($digests) || !array_is_list($digests) || count($digests) !== 5
        ) {
            throw new DomainException('INVALID_AXLIC');
        }
        $seen = [];
        foreach ($digests as $item) {
            if (!self::matches($item, '^(os_machine_id|smbios_uuid|cpu_topology|boot_volume_uuid|primary_nic_pcie):sha256:[0-9a-f]{64}$')) {
                throw new DomainException('INVALID_AXLIC');
            }
            /** @var string $item */
            $trait = explode(':', $item, 2)[0];
            if (isset($seen[$trait])) {
                throw new DomainException('INVALID_AXLIC');
            }
            $seen[$trait] = true;
        }
    }

    /** @param array<mixed> $b */
    private static function validatePlaneB(stdClass $bObj, array $b): void
    {
        $channel = array_key_exists('deliveryChannel', $b) ? 'deliveryChannel' : 'tksSubmissionProvider';
        self::requireExactKeys($b, [
            'channels',
            'updatesUntil',
            'lawWatchDeltasEnabled',
            $channel,
            'tksSubmissionOrgsQuota',
            'stalePackReadWriteAllowed',
        ]);
        $channels = $b['channels'] ?? null;
        if (!is_array($bObj->channels ?? null) || !is_array($channels) || !array_is_list($channels)
            || !self::isUtcTimestamp($b['updatesUntil'] ?? null)
            || !is_bool($b['lawWatchDeltasEnabled'] ?? null)
            || !self::matches($b[$channel] ?? null, '^[a-z0-9][a-z0-9_-]{1,63}$')
            || !self::isIntInRange($b['tksSubmissionOrgsQuota'] ?? null, 0, 100000)
            || !is_bool($b['stalePackReadWriteAllowed'] ?? null)
        ) {
            throw new DomainException('INVALID_AXLIC');
        }
        $seen = [];
        foreach ($channels as $ch) {
            if (!self::matches($ch, '^[a-z0-9][a-z0-9_+-]{1,63}$')) {
                throw new DomainException('INVALID_AXLIC');
            }
            /** @var string $ch */
            if (isset($seen[$ch])) {
                throw new DomainException('INVALID_AXLIC');
            }
            $seen[$ch] = true;
        }
    }

    /** @param array<mixed> $c */
    private static function validatePlaneC(stdClass $cObj, array $c): void
    {
        self::requireAllowedKeys(
            $c,
            [
                'assignmentRevisionId',
                'tarifflerPolicyEpoch',
                'fundingMode',
                'activeSlots',
                'airgapLocalAiEd25519Pub',
                'quotas',
            ],
            ['slotPaidThrough', 'scopeKey', 'scopeAttrs'],
        );

        $slots = $c['activeSlots'] ?? null;
        $aiPub = $c['airgapLocalAiEd25519Pub'] ?? null;
        if (!self::matches($c['assignmentRevisionId'] ?? null, '^(trf_rev_|[a-z]{2,4}_)[0-7][0-9A-HJKMNP-TV-Z]{25}$')
            || (isset($c['scopeKey']) && !self::matches($c['scopeKey'], '^[a-z0-9][A-Za-z0-9_.:-]{0,127}$'))
            || !self::isIntInRange($c['tarifflerPolicyEpoch'] ?? null, 0, self::MAX_SAFE_INT)
            || !is_string($c['fundingMode'] ?? null) || !in_array($c['fundingMode'], self::FUNDING_MODES, true)
            || !is_array($cObj->activeSlots ?? null) || !is_array($slots) || !array_is_list($slots) || $slots === []
            || ($aiPub !== null && !self::matches($aiPub, '^[A-Za-z0-9+\/]{43}=$'))
            || !($cObj->quotas ?? null) instanceof stdClass
            || !is_array($c['quotas'] ?? null)
        ) {
            throw new DomainException('INVALID_AXLIC');
        }

        $seenSlots = [];
        foreach ($slots as $slot) {
            if (!self::matches($slot, '^[a-z][a-z0-9_]*:[a-z0-9_:-]+$')) {
                throw new DomainException('INVALID_AXLIC');
            }
            /** @var string $slot */
            if (isset($seenSlots[$slot])) {
                throw new DomainException('INVALID_AXLIC');
            }
            $seenSlots[$slot] = true;
        }

        if (array_key_exists('slotPaidThrough', $c) && $c['slotPaidThrough'] !== null) {
            if (!($cObj->slotPaidThrough ?? null) instanceof stdClass || !is_array($c['slotPaidThrough'])) {
                throw new DomainException('INVALID_AXLIC');
            }
            foreach ($c['slotPaidThrough'] as $slotKey => $ym) {
                if (!self::matches((string) $slotKey, '^[a-z][a-z0-9_]*:[a-z0-9_:-]+$')
                    || !self::matches($ym, '^[0-9]{4}-(0[1-9]|1[0-2])$')
                ) {
                    throw new DomainException('INVALID_AXLIC');
                }
            }
        }

        if (isset($c['scopeAttrs'])) {
            $attrs = $c['scopeAttrs'];
            if (!($cObj->scopeAttrs ?? null) instanceof stdClass || !is_array($attrs) || count($attrs) > 32) {
                throw new DomainException('INVALID_AXLIC');
            }
            foreach ($attrs as $value) {
                if (!is_string($value) || mb_strlen($value, 'UTF-8') > 256) {
                    throw new DomainException('INVALID_AXLIC');
                }
            }
        }
        self::validateQuotas($cObj->quotas, $c['quotas']);
    }

    /** @param array<mixed> $q */
    private static function validateQuotas(stdClass $qObj, array $q): void
    {
        $counts = ['maxActiveOrgs', 'maxConcurrentSeats', 'maxActiveVenues'];
        $extensions = ['extraQuotas', 'productLimits'];
        self::requireAllowedKeys($q, ['maxStorageBytes', 'monthlyAiCreditsMinor'], [...$counts, ...$extensions]);

        if (!self::isDecimalLimit($q['maxStorageBytes']) || !self::isDecimalLimit($q['monthlyAiCreditsMinor'])) {
            throw new DomainException('INVALID_AXLIC');
        }
        foreach ($counts as $field) {
            if (isset($q[$field]) && !self::isIntInRange($q[$field], 0, 100000)) {
                throw new DomainException('INVALID_AXLIC');
            }
        }

        $maps = array_intersect_key($q, array_flip($extensions));
        if (count($maps) > 1) {
            throw new DomainException('INVALID_AXLIC');
        }
        foreach ($maps as $field => $limits) {
            if (!($qObj->$field ?? null) instanceof stdClass || !is_array($limits)) {
                throw new DomainException('INVALID_AXLIC');
            }
            foreach ($limits as $name => $val) {
                if (!self::matches($name, '^[a-z][A-Za-z0-9_]{1,63}$')
                    || ($val !== null && !self::isIntInRange($val, 0, self::MAX_SAFE_INT) && !self::isDecimalLimit($val))
                ) {
                    throw new DomainException('INVALID_AXLIC');
                }
            }
        }
    }

    private static function isDecimalLimit(mixed $value): bool
    {
        return is_string($value) && self::matches($value, '^(0|[1-9][0-9]{0,18})$')
            && (strlen($value) < 19 || strcmp($value, '9223372036854775807') <= 0);
    }

    /**
     * @param array<mixed> $data
     * @param list<string> $required
     */
    private static function requireExactKeys(array $data, array $required): void
    {
        $keys = array_map(strval(...), array_keys($data));
        if (count($keys) !== count($required) || array_diff($required, $keys) !== [] || array_diff($keys, $required) !== []) {
            throw new DomainException('INVALID_AXLIC');
        }
    }

    /**
     * @param array<mixed> $data
     * @param list<string> $required
     * @param list<string> $optional
     */
    private static function requireAllowedKeys(array $data, array $required, array $optional): void
    {
        $keys = array_map(strval(...), array_keys($data));
        $allowed = [...$required, ...$optional];
        if (array_diff($required, $keys) !== [] || array_diff($keys, $allowed) !== []) {
            throw new DomainException('INVALID_AXLIC');
        }
    }

    private static function isIntInRange(mixed $v, int $min, int $max): bool
    {
        return is_int($v) && $v >= $min && $v <= $max;
    }

    private static function isUtcTimestamp(mixed $v): bool
    {
        if (!self::matches($v, '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$')) {
            return false;
        }
        /** @var string $v */
        $dt = DateTimeImmutable::createFromFormat('Y-m-d\TH:i:s\Z', $v, new DateTimeZone('UTC'));
        return $dt !== false && $dt->format('Y-m-d\TH:i:s\Z') === $v;
    }

    private static function matches(mixed $v, string $pattern): bool
    {
        return is_string($v) && preg_match('/' . $pattern . '/D', $v) === 1;
    }
}
