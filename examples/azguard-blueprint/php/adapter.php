<?php

declare(strict_types=1);

use Paritone\Core\Adapter\NdjsonServer;
use Paritone\Examples\AzGuardBlueprint\DecisionEngine;

require __DIR__ . '/../../../vendor/autoload.php';

$server = (new NdjsonServer([
    'UNKNOWN_PANEL' => 422,
    'UNKNOWN_PERMISSION' => 422,
    'STALE_PANEL_EPOCH' => 409,
    'GRANT_NOT_FOUND' => 404,
]))
    ->register('decision_pipeline', static function (mixed $v): array {
        if (! is_array($v)) {
            throw new DomainException('INVALID_INPUT');
        }
        /** @var array<string, mixed> $v */
        return DecisionEngine::runDecisionPipeline($v);
    })
    ->register('grant_lifecycle', static function (mixed $v): array {
        if (! is_array($v)) {
            throw new DomainException('INVALID_INPUT');
        }
        /** @var array<string, mixed> $v */
        return DecisionEngine::runGrantLifecycle($v);
    });

$server->run();
