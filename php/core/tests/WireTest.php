<?php
declare(strict_types=1);

use Paritone\Core\{Wire, Jcs};
use PHPUnit\Framework\TestCase;

final class WireTest extends TestCase
{
    public function testRegistryHasUniqueDomainsAndExactMoney(): void
    {
        $wire = new Wire(__DIR__.'/../../../spec/v1');
        $registry = $wire->registry('identifier-registry.v1');
        self::assertCount(count($registry), array_unique($registry));
        self::assertSame('{"currency":"USD","minor":"9007199254740993"}',
            $wire->money(['minor'=>'9007199254740993','currency'=>'USD']));
        self::assertSame(-2, Wire::divide('HALF_EVEN', -5, 2));

        $expectedPrefixes = [
            'ses_', 'brd_', 'ven_', 'slr_', 'mnu_', 'rcp_', 'req_', 'rord_', 'rln_', 'prtn_',
            'rsv_', 'bsh_', 'gac_', 'tbl_', 'vst_', 'bkg_', 'ktk_', 'lot_', 'pob_', 'pat_',
            'pop_', 'fjb_', 'shf_', 'wrk_', 'dev_', 'win_', 'hld_', 'dsp_', 'mem_', 'cpn_',
            'pts_', 'acg_',
        ];
        foreach ($expectedPrefixes as $prefix) {
            self::assertArrayHasKey($prefix, $registry);
            self::assertSame($registry[$prefix], $wire->identifier($prefix.'01ARZ3NDEKTSV4RRFFQ69G5FAV'));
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
                    $wire->identifier($linkKey.'01ARZ3NDEKTSV4RRFFQ69G5FAV')
                );
            }
        }
        $rules = $bindings['resolution_rules'] ?? null;
        self::assertIsArray($rules);
        foreach (['zero_active', 'multiple_active', 'expired_or_inactive'] as $failClosedRule) {
            self::assertSame('deny', $rules[$failClosedRule]['decision'] ?? null);
            self::assertFalse($rules[$failClosedRule]['auto_select'] ?? true);
            self::assertFalse($rules[$failClosedRule]['fallback_to_central'] ?? true);
        }
        self::assertNotEmpty($bindings['negative_pairs'] ?? []);
    }

    public function testDuplicateEscapedKeyIsRejected(): void
    {
        $this->expectException(DomainException::class);
        $this->expectExceptionMessage('INVALID_JSON');
        Jcs::canonical('{"k":1,"\\u006b":2}');
    }
}
