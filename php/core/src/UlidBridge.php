<?php

declare(strict_types=1);

namespace Paritone\Core;

use DomainException;

/**
 * Deterministic 128-bit bijection between hyphenated UUIDs and Paritone prefixed Crockford Base32 ULIDs.
 */
final class UlidBridge
{
    private const string CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

    public static function isValidPrefix(string $prefixWithUnderscore): bool
    {
        return preg_match('/^(?:op|[a-z]{3,4})_$/D', $prefixWithUnderscore) === 1;
    }

    public static function uuidToPrefixedUlid(string $prefixWithUnderscore, string $uuid): string
    {
        if (! self::isValidPrefix($prefixWithUnderscore)) {
            throw new DomainException('INVALID_PREFIX');
        }
        if (preg_match('/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/D', $uuid) !== 1) {
            throw new DomainException('INVALID_UUID');
        }

        $bytes = hex2bin(str_replace('-', '', $uuid));
        if ($bytes === false || strlen($bytes) !== 16) {
            throw new DomainException('INVALID_UUID');
        }

        // Convert 128-bit big-endian integer (16 bytes) into 26 Crockford Base32 chars (top 2 bits zero-padded).
        $bits = '';
        for ($i = 0; $i < 16; $i++) {
            $bits .= str_pad(decbin(ord($bytes[$i])), 8, '0', STR_PAD_LEFT);
        }
        $bits = '00' . $bits;

        $out = '';
        for ($i = 0; $i < 26; $i++) {
            $chunk = substr($bits, $i * 5, 5);
            $out .= self::CROCKFORD[(int) bindec($chunk)];
        }

        return $prefixWithUnderscore . $out;
    }

    public static function prefixedUlidToUuid(string $prefixWithUnderscore, string $ulid): string
    {
        if (! self::isValidPrefix($prefixWithUnderscore)) {
            throw new DomainException('INVALID_PREFIX');
        }
        if (! str_starts_with($ulid, $prefixWithUnderscore)) {
            throw new DomainException('INVALID_ULID');
        }

        $body = substr($ulid, strlen($prefixWithUnderscore));
        if (preg_match('/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/D', $body) !== 1) {
            throw new DomainException('INVALID_ULID');
        }

        $bits = '';
        for ($i = 0; $i < 26; $i++) {
            $idx = strpos(self::CROCKFORD, $body[$i]);
            if ($idx === false) {
                throw new DomainException('INVALID_ULID');
            }
            $bits .= str_pad(decbin($idx), 5, '0', STR_PAD_LEFT);
        }

        $rawBits = substr($bits, 2);
        $hex = '';
        for ($i = 0; $i < 32; $i++) {
            $chunk = substr($rawBits, $i * 4, 4);
            $hex .= dechex((int) bindec($chunk));
        }

        return sprintf(
            '%s-%s-%s-%s-%s',
            substr($hex, 0, 8),
            substr($hex, 8, 4),
            substr($hex, 12, 4),
            substr($hex, 16, 4),
            substr($hex, 20, 12),
        );
    }
}
