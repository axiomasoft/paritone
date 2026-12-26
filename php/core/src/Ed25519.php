<?php

declare(strict_types=1);

namespace Paritone\Core;

final class Ed25519
{
    // Canonical y coordinates of the small-order points, independent of x sign.
    private const SMALL = [
        '0000000000000000000000000000000000000000000000000000000000000000',
        '0100000000000000000000000000000000000000000000000000000000000000',
        'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
        'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
        '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
    ];

    private static function admitted(string $point): bool
    {
        $point[31] = $point[31] & "\x7f";
        return !in_array(bin2hex($point), self::SMALL, true)
            && sodium_compare($point, sodium_hex2bin('ed' . str_repeat('ff', 30) . '7f')) < 0;
    }

    public static function verify(string $key, string $message, string $signature): bool
    {
        return strlen($key) === 32 && strlen($signature) === 64
            && self::admitted($key) && self::admitted(substr($signature, 0, 32))
            && sodium_compare(substr($signature, 32), sodium_hex2bin(
                'edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010',
            )) < 0
            && sodium_crypto_sign_verify_detached($signature, $message, $key);
    }
}
