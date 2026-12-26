<?php

declare(strict_types=1);

use Paritone\Core\{Wire, Jcs};
use PHPUnit\Framework\TestCase;

final class WireTest extends TestCase
{
    public function testRegistryHasUniqueDomainsAndExactMoney(): void
    {
        $wire = new Wire(__DIR__ . '/../../../spec/v1');
        $registry = $wire->registry('identifier-registry.v1');
        self::assertCount(count($registry), array_unique($registry));
        self::assertSame(
            '{"currency":"USD","minor":"9007199254740993"}',
            $wire->money(['minor' => '9007199254740993','currency' => 'USD']),
        );
        self::assertSame(-2, Wire::divide('HALF_EVEN', -5, 2));

        $expectedPrefixes = [
            'ses_', 'brd_', 'ven_', 'slr_', 'mnu_', 'rcp_', 'req_', 'rord_', 'rln_', 'prtn_',
            'rsv_', 'bsh_', 'gac_', 'tbl_', 'vst_', 'bkg_', 'ktk_', 'lot_', 'pob_', 'pat_',
            'pop_', 'fjb_', 'shf_', 'wrk_', 'dev_', 'win_', 'hld_', 'dsp_', 'mem_', 'cpn_',
            'pts_', 'acg_',
        ];
        foreach ($expectedPrefixes as $prefix) {
            self::assertArrayHasKey($prefix, $registry);
            self::assertSame($registry[$prefix], $wire->identifier($prefix . '01ARZ3NDEKTSV4RRFFQ69G5FAV'));
        }

        $guc = $wire->registry('tenant-guc.v1');
        self::assertSame(['airesto.venue_id', 'airesto.seller_id'], $guc['airesto'] ?? null);

        $sibling = $wire->registry('sibling-auth.v1');
        self::assertIsArray($sibling['header'] ?? null);
        self::assertSame('X-Axioma-Sibling-Token', $sibling['header']['canonical'] ?? null);
        self::assertSame(['X-Sibling-Token'], $sibling['header']['transition_aliases'] ?? null);

        $bindings = $wire->registry('identifier-bindings.v1');
        self::assertSame('axioma.identifier-bindings.v1', $bindings['spec'] ?? null);
        self::assertSame('spec/v1/identifier-registry.v1.json', $bindings['registry_ref'] ?? null);
        $linkTypes = $bindings['link_types'] ?? null;
        self::assertIsArray($linkTypes);
        foreach (['external_uuid', 'pac_', 'ten_', 'inst_', 'org_', 'acc_'] as $linkKey) {
            self::assertArrayHasKey($linkKey, $linkTypes);
            self::assertIsArray($linkTypes[$linkKey]);
            self::assertNotEmpty($linkTypes[$linkKey]['source'] ?? '');
            self::assertNotEmpty($linkTypes[$linkKey]['owner'] ?? '');
            if ($linkKey !== 'external_uuid') {
                self::assertSame($registry[$linkKey], $linkTypes[$linkKey]['registry_domain'] ?? null);
                self::assertSame(
                    $registry[$linkKey],
                    $wire->identifier($linkKey . '01ARZ3NDEKTSV4RRFFQ69G5FAV'),
                );
            }
        }
        $rules = $bindings['resolution_rules'] ?? null;
        self::assertIsArray($rules);
        foreach (['zero_active', 'multiple_active', 'expired_or_inactive', 'invalid_binding'] as $failClosedRule) {
            self::assertSame('deny', $rules[$failClosedRule]['decision'] ?? null);
            self::assertFalse($rules[$failClosedRule]['auto_select'] ?? true);
            self::assertFalse($rules[$failClosedRule]['fallback_to_central'] ?? true);
        }
        self::assertNotEmpty($bindings['negative_pairs'] ?? []);

        $resource = $wire->registry('resource-binding.v1');
        self::assertSame('axioma.resource-binding.v1', $resource['spec'] ?? null);
        $fields = $resource['version_fields'] ?? null;
        self::assertIsArray($fields);
        foreach (['binding_version', 'placement_epoch', 'recovery_generation', 'policy_epoch', 'staff_epoch', 'venue_authority_epoch'] as $field) {
            self::assertArrayHasKey($field, $fields);
        }
        $compat = $resource['compatibility'] ?? null;
        self::assertIsArray($compat);
        self::assertFalse($compat['numeric_equality_across_fields_valid'] ?? true);
        $reactions = $resource['change_reactions'] ?? null;
        self::assertIsArray($reactions);
        self::assertSame('re_admit_resource', $reactions['placement_changed']['action'] ?? null);
        self::assertSame('reevaluate_authority', $reactions['policy_changed']['action'] ?? null);
        self::assertSame('reevaluate_authority', $reactions['staff_changed']['action'] ?? null);
        self::assertSame('resolve_target', $reactions['route_changed']['action'] ?? null);
        foreach ($reactions as $reaction) {
            self::assertIsArray($reaction);
            self::assertSame('deny', $reaction['decision'] ?? null);
            self::assertFalse($reaction['write_allowed'] ?? true);
        }

        $snapshotProfiles = $wire->registry('entitlement-snapshot-profiles.v1');
        self::assertSame('axioma.entitlement-snapshot-profiles.v1', $snapshotProfiles['spec'] ?? null);
        self::assertSame('entitlement.snapshot.v1', $snapshotProfiles['wire_schema'] ?? null);
        $snapCompat = $snapshotProfiles['compatibility'] ?? null;
        self::assertIsArray($snapCompat);
        self::assertTrue($snapCompat['preserves_closed_v1_bytes'] ?? false);
        self::assertFalse($snapCompat['allow_silent_key_rename'] ?? true);
        self::assertFalse($snapCompat['allow_silent_profile_fallback'] ?? true);
        self::assertFalse($snapCompat['compatibility_declared_before_s04'] ?? true);
        self::assertSame('reject_fail_closed', $snapCompat['unknown_format_policy'] ?? null);
        $closedSchemaRaw = file_get_contents(__DIR__ . '/../../../spec/v1/entitlement-snapshot.v1.json');
        self::assertIsString($closedSchemaRaw);
        self::assertSame(hash('sha256', $closedSchemaRaw), $snapCompat['closed_schema_sha256'] ?? null);
        $closedSchema = json_decode($closedSchemaRaw, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($closedSchema);
        self::assertFalse($closedSchema['additionalProperties'] ?? true);
        self::assertFalse($closedSchema['properties']['payload']['additionalProperties'] ?? true);
        $profiles = $snapshotProfiles['profiles'] ?? null;
        self::assertIsArray($profiles);
        self::assertArrayHasKey('paritone_closed_v1', $profiles);
        self::assertArrayHasKey('tariffler_php_extended_v1', $profiles);
        self::assertFalse($profiles['paritone_closed_v1']['payload_additional_properties'] ?? true);
    }

    public function testDuplicateEscapedKeyIsRejected(): void
    {
        $this->expectException(DomainException::class);
        $this->expectExceptionMessage('INVALID_JSON');
        Jcs::canonical('{"k":1,"\\u006b":2}');
    }
}
