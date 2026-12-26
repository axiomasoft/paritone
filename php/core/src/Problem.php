<?php

declare(strict_types=1);

namespace Paritone\Core;

/**
 * Canonical RFC 9457 Problem Details envelope matching Paritone golden wire format.
 */
final readonly class Problem
{
    public function __construct(
        public string $errorCode,
        public int $status,
        public string $type,
        public string $title,
    ) {}

    public static function fromCode(string $code, int $status): self
    {
        return new self(
            errorCode: $code,
            status: $status,
            type: 'urn:paritone:problem:' . $code,
            title: str_replace('_', ' ', $code),
        );
    }

    /** @return array{error_code: string, status: int, type: string, title: string} */
    public function toArray(): array
    {
        return [
            'error_code' => $this->errorCode,
            'status' => $this->status,
            'type' => $this->type,
            'title' => $this->title,
        ];
    }
}
