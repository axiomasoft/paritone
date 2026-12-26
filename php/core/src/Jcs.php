<?php

declare(strict_types=1);

namespace Paritone\Core;

use DomainException;
use stdClass;

final class Jcs
{
    /** Strict integer-only I-JSON admission, before object keys can collapse. */
    public static function canonical(string $raw): string
    {
        if (!json_validate($raw)) {
            throw new DomainException('INVALID_JSON');
        }
        $stack = [];
        $pattern = '~"(?:[^"\\\\]++|\\\\.)*+"(\s*:)?|[{}]|-?[0-9]+(?:[.eE][+0-9.eE-]*)?~s';
        if (preg_match_all($pattern, $raw, $tokens, PREG_SET_ORDER) === false) {
            throw new DomainException('INVALID_JSON');
        }
        foreach ($tokens as $token) {
            $s = $token[0];
            if ($s === '{') {
                $stack[] = [];
            } elseif ($s === '}') {
                array_pop($stack);
            } elseif (isset($token[1])) {
                $key = json_decode(substr($s, 0, -strlen($token[1])), false, 512, JSON_THROW_ON_ERROR);
                $i = count($stack) - 1;
                if (!is_string($key) || isset($stack[$i][$key])) {
                    throw new DomainException('INVALID_JSON');
                }
                $stack[$i][$key] = true;
            } elseif ($s[0] !== '"' && ((string) (int) $s !== $s || (int) $s > 9007199254740991 || (int) $s < -9007199254740991)) {
                throw new DomainException('INVALID_JSON');
            }
        }
        return self::encode(json_decode($raw, false, 512, JSON_THROW_ON_ERROR));
    }

    private static function encode(mixed $v): string
    {
        if ($v instanceof stdClass) {
            $keys = array_map(strval(...), array_keys((array) $v));
            usort($keys, static fn(string $a, string $b): int => strcmp(
                mb_convert_encoding($a, 'UTF-16BE', 'UTF-8'),
                mb_convert_encoding($b, 'UTF-16BE', 'UTF-8'),
            ));
            $fields = [];
            foreach ($keys as $key) {
                $fields[] = self::encode($key) . ':' . self::encode($v->$key);
            }
            return '{' . implode(',', $fields) . '}';
        }
        if (is_array($v)) {
            return '[' . implode(',', array_map(self::encode(...), $v)) . ']';
        }
        return json_encode($v, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_LINE_TERMINATORS);
    }
}
