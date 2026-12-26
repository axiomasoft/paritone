<?php

declare(strict_types=1);

namespace Paritone\Examples\AzGuardBlueprint;

/**
 * Pure-PHP reference implementation of the AzGuard dual-language decision pipeline & grant lifecycle.
 */
final class DecisionEngine
{
    /**
     * @param  array<string, mixed>  $input
     * @return array{state: array<string, mixed>, results: list<string>, events: list<array<string, mixed>>, errors: list<string>}
     */
    public static function runDecisionPipeline(array $input): array
    {
        $clock = is_string($input['clock'] ?? null) ? $input['clock'] : '';
        /** @var array<string, mixed> $state */
        $state = is_array($input['initialState'] ?? null) ? $input['initialState'] : [];
        $panelEpoch = is_int($state['panel_epoch'] ?? null) ? $state['panel_epoch'] : 1;
        /** @var array<string, array{permissions: array<string, string>, roles: array<string, list<string>>}> $panels */
        $panels = is_array($state['panels'] ?? null) ? $state['panels'] : [];
        /** @var list<array{id: string, panel: string, subject: string, role: string, scope: string, expires_at: ?string, revoked: bool}> $grants */
        $grants = is_array($state['grants'] ?? null) ? $state['grants'] : [];
        $commands = is_array($input['commands'] ?? null) ? $input['commands'] : [];

        $results = [];
        $events = [];
        $errors = [];

        foreach ($commands as $cmd) {
            if (! is_array($cmd)) {
                continue;
            }
            $panelName = is_string($cmd['panel'] ?? null) ? $cmd['panel'] : '';
            $permission = is_string($cmd['permission'] ?? null) ? $cmd['permission'] : '';
            $subject = is_string($cmd['subject'] ?? null) ? $cmd['subject'] : '';
            $scope = is_string($cmd['scope'] ?? null) ? $cmd['scope'] : '';
            $policy = is_string($cmd['policy'] ?? null) ? $cmd['policy'] : 'deny';

            $panel = $panels[$panelName] ?? null;
            if ($panel === null) {
                $results[] = 'reject';
                $errors[] = 'UNKNOWN_PANEL';
                $events[] = self::decisionEvent(false, 'unknown_panel', $panelName, $permission, 'unknown', null);
                continue;
            }

            $authority = $panel['permissions'][$permission] ?? null;
            if ($authority === null) {
                $results[] = 'reject';
                $errors[] = 'UNKNOWN_PERMISSION';
                $events[] = self::decisionEvent(false, 'unknown_permission', $panelName, $permission, 'unknown', null);
                continue;
            }

            if ($authority === 'policy_only') {
                $allowed = $policy === 'allow';
                $results[] = $allowed ? 'allow' : 'deny';
                $events[] = self::decisionEvent(
                    $allowed,
                    $allowed ? 'policy_allowed' : 'policy_veto',
                    $panelName,
                    $permission,
                    $authority,
                    null,
                );
                continue;
            }

            if ($authority === 'granted_to_all') {
                $allowed = $policy === 'allow';
                $results[] = $allowed ? 'allow' : 'deny';
                $events[] = self::decisionEvent(
                    $allowed,
                    $allowed ? 'granted_to_all' : 'policy_veto',
                    $panelName,
                    $permission,
                    $authority,
                    null,
                );
                continue;
            }

            $matchedGrant = null;
            $sawBareWildcard = false;
            foreach ($grants as $grant) {
                if ($grant['revoked'] || $grant['panel'] !== $panelName || $grant['subject'] !== $subject) {
                    continue;
                }
                if ($grant['expires_at'] !== null && $grant['expires_at'] <= $clock) {
                    continue;
                }
                $rolePatterns = $panel['roles'][$grant['role']] ?? [];
                foreach ($rolePatterns as $pattern) {
                    if ($pattern === '*') {
                        $sawBareWildcard = true;
                        continue;
                    }
                    if (! self::scopeMatches($grant['scope'], $scope)) {
                        continue;
                    }
                    if (self::permissionMatches($pattern, $permission)) {
                        $matchedGrant = $grant['id'];
                        break 2;
                    }
                }
            }

            if ($matchedGrant === null) {
                $reason = $sawBareWildcard ? 'invalid_wildcard' : 'missing_grant';
                $results[] = 'deny';
                $events[] = self::decisionEvent(false, $reason, $panelName, $permission, $authority, null);
            } elseif ($policy !== 'allow') {
                $results[] = 'deny';
                $events[] = self::decisionEvent(false, 'policy_veto', $panelName, $permission, $authority, $matchedGrant);
            } else {
                $results[] = 'allow';
                $events[] = self::decisionEvent(true, 'grant_matched', $panelName, $permission, $authority, $matchedGrant);
            }
        }

        return [
            'state' => [
                'panel_epoch' => $panelEpoch,
                'grant_count' => count($grants),
            ],
            'results' => $results,
            'events' => $events,
            'errors' => $errors,
        ];
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array{state: array<string, mixed>, results: list<string>, events: list<array<string, mixed>>, errors: list<string>}
     */
    public static function runGrantLifecycle(array $input): array
    {
        $clock = is_string($input['clock'] ?? null) ? $input['clock'] : '';
        $seed = is_string($input['id_seed'] ?? null) ? $input['id_seed'] : 'azg';
        /** @var array<string, mixed> $state */
        $state = is_array($input['initialState'] ?? null) ? $input['initialState'] : [];
        $epoch = is_int($state['panel_epoch'] ?? null) ? $state['panel_epoch'] : 1;
        /** @var list<array{id: string, revoked: bool}> $grants */
        $grants = [];
        if (is_array($state['grants'] ?? null)) {
            foreach ($state['grants'] as $g) {
                if (is_array($g) && is_string($g['id'] ?? null)) {
                    $grants[] = ['id' => $g['id'], 'revoked' => (bool) ($g['revoked'] ?? false)];
                }
            }
        }
        $commands = is_array($input['commands'] ?? null) ? $input['commands'] : [];

        /** @var array<string, bool> $seenOps */
        $seenOps = [];
        $seq = 0;
        $results = [];
        $events = [];
        $errors = [];

        foreach ($commands as $cmd) {
            if (! is_array($cmd)) {
                continue;
            }
            $opKey = is_string($cmd['op_key'] ?? null) ? $cmd['op_key'] : '';
            if ($opKey !== '' && isset($seenOps[$opKey])) {
                $results[] = 'noop';
                continue;
            }
            $expectedEpoch = is_int($cmd['expected_epoch'] ?? null) ? $cmd['expected_epoch'] : -1;
            if ($expectedEpoch !== $epoch) {
                $results[] = 'reject';
                $errors[] = 'STALE_PANEL_EPOCH';
                continue;
            }

            $op = is_string($cmd['op'] ?? null) ? $cmd['op'] : '';
            if ($op === 'grant') {
                $seq++;
                $grantId = $seed . '-' . $seq;
                $epoch++;
                $grants[] = ['id' => $grantId, 'revoked' => false];
                if ($opKey !== '') {
                    $seenOps[$opKey] = true;
                }
                $results[] = 'succeeded';
                $events[] = ['type' => 'grant.created', 'grant_id' => $grantId, 'panel_epoch' => $epoch, 'at' => $clock];
            } elseif ($op === 'revoke') {
                $target = is_string($cmd['grant_id'] ?? null) ? $cmd['grant_id'] : '';
                $found = false;
                foreach ($grants as &$grant) {
                    if ($grant['id'] === $target && ! $grant['revoked']) {
                        $grant['revoked'] = true;
                        $found = true;
                        break;
                    }
                }
                unset($grant);
                if (! $found) {
                    $results[] = 'reject';
                    $errors[] = 'GRANT_NOT_FOUND';
                    continue;
                }
                $epoch++;
                if ($opKey !== '') {
                    $seenOps[$opKey] = true;
                }
                $results[] = 'succeeded';
                $events[] = ['type' => 'grant.revoked', 'grant_id' => $target, 'panel_epoch' => $epoch, 'at' => $clock];
            } else {
                $results[] = 'reject';
                $errors[] = 'UNKNOWN_OP';
            }
        }

        $activeIds = [];
        foreach ($grants as $grant) {
            if (! $grant['revoked']) {
                $activeIds[] = $grant['id'];
            }
        }

        return [
            'state' => [
                'panel_epoch' => $epoch,
                'active_grant_ids' => $activeIds,
            ],
            'results' => $results,
            'events' => $events,
            'errors' => $errors,
        ];
    }

    public static function permissionMatches(string $pattern, string $permission): bool
    {
        if ($pattern === '*') {
            return false;
        }
        if ($pattern === $permission) {
            return true;
        }
        if (str_ends_with($pattern, '.**')) {
            $prefix = substr($pattern, 0, -2);

            return str_starts_with($permission, $prefix) && strlen($permission) > strlen($prefix);
        }
        if (str_ends_with($pattern, '.*')) {
            $prefix = substr($pattern, 0, -1);
            if (! str_starts_with($permission, $prefix)) {
                return false;
            }
            $rest = substr($permission, strlen($prefix));

            return $rest !== '' && ! str_contains($rest, '.');
        }

        return false;
    }

    public static function scopeMatches(string $grantScope, string $targetScope): bool
    {
        return $grantScope === $targetScope || str_starts_with($targetScope, $grantScope . '/');
    }

    /** @return array{allowed: bool, authority: string, matchedGrant: ?string, panel: string, permission: string, reason: string} */
    private static function decisionEvent(
        bool $allowed,
        string $reason,
        string $panel,
        string $permission,
        string $authority,
        ?string $matchedGrant,
    ): array {
        return [
            'allowed' => $allowed,
            'authority' => $authority,
            'matchedGrant' => $matchedGrant,
            'panel' => $panel,
            'permission' => $permission,
            'reason' => $reason,
        ];
    }
}
