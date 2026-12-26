<?php

declare(strict_types=1);

use Paritone\Examples\AzGuardBlueprint\DecisionEngine;
use PHPUnit\Framework\TestCase;

final class DecisionEngineTest extends TestCase
{
    public function testWildcardAndScopeMatching(): void
    {
        self::assertTrue(DecisionEngine::permissionMatches('posts.*', 'posts.edit'));
        self::assertFalse(DecisionEngine::permissionMatches('posts.*', 'posts.comments.delete'));
        self::assertTrue(DecisionEngine::permissionMatches('posts.**', 'posts.comments.delete'));
        self::assertFalse(DecisionEngine::permissionMatches('*', 'posts.edit'));
        self::assertTrue(DecisionEngine::scopeMatches('org:1', 'org:1/team:10'));
        self::assertFalse(DecisionEngine::scopeMatches('org:1', 'org:10'));
    }

    public function testMatchesAllBlueprintBehaviorScenarios(): void
    {
        foreach (['decision_pipeline', 'grant_lifecycle'] as $suite) {
            $raw = file_get_contents(__DIR__ . "/../../spec/v1/behavior/{$suite}.json");
            self::assertIsString($raw);
            /** @var list<array<string, mixed>> $scenarios */
            $scenarios = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
            foreach ($scenarios as $sc) {
                $actual = $suite === 'decision_pipeline'
                    ? DecisionEngine::runDecisionPipeline($sc)
                    : DecisionEngine::runGrantLifecycle($sc);
                self::assertSame(
                    \Paritone\Core\Jcs::canonical(json_encode($sc['expectedNormalizedState'], JSON_THROW_ON_ERROR)),
                    \Paritone\Core\Jcs::canonical(json_encode($actual['state'], JSON_THROW_ON_ERROR)),
                );
                self::assertSame($sc['expectedResults'], $actual['results']);
                self::assertSame(
                    \Paritone\Core\Jcs::canonical(json_encode($sc['expectedEvents'], JSON_THROW_ON_ERROR)),
                    \Paritone\Core\Jcs::canonical(json_encode($actual['events'], JSON_THROW_ON_ERROR)),
                );
                self::assertSame($sc['expectedErrorCodes'], $actual['errors']);
            }
        }
    }
}
