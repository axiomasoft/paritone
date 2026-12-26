<?php

declare(strict_types=1);

namespace Paritone\Migration;

final readonly class MigrationStep
{
    public function __construct(
        public string $version,
        public string $templateSha256,
        public string $renderedSha256,
        public string $sql,
        public ?string $baseline,
        public bool $concurrent,
    ) {}

    /** @return array{version: string, template: string, rendered: string, sql: string, baseline: ?string, concurrently: bool} */
    public function toArray(): array
    {
        return [
            'version' => $this->version,
            'template' => $this->templateSha256,
            'rendered' => $this->renderedSha256,
            'sql' => $this->sql,
            'baseline' => $this->baseline,
            'concurrently' => $this->concurrent,
        ];
    }
}
