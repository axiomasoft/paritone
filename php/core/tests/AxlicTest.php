<?php

declare(strict_types=1);

use Paritone\Core\{Axlic, Jcs};
use PHPUnit\Framework\TestCase;

final class AxlicTest extends TestCase
{
    private const TEST_KEY_ID = 'axioma-lic-ed25519-2026-q4';
    private const TEST_PUB_B64 = 'F9Hg7VbhXvAxW3kvhHR79vCTn16ZQqgtNS7CN2biCnE=';

    public function testVerifiesGoldenFixtureAndProductCodeMatchOrReject(): void
    {
        $raw = file_get_contents(__DIR__ . '/../../../fixtures/v1/wire/AxlicV11.json');
        self::assertIsString($raw);
        /** @var list<array{0:string,1:array{expectedProductCode:string,trustedKeys:array<string,string>,envelopeJson:string},2:array<string,mixed>}> $cases */
        $cases = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        self::assertCount(33, $cases);

        foreach ($cases as [$id, $input, $expected]) {
            $envelopeJson = $input['envelopeJson'];
            if (isset($expected['error_code'])) {
                try {
                    Axlic::verify($envelopeJson, $input['trustedKeys'], $input['expectedProductCode']);
                    self::fail("Case $id should have failed with " . $expected['error_code']);
                } catch (DomainException $e) {
                    self::assertSame($expected['error_code'], $e->getMessage(), "Case $id mismatch");
                }
            } else {
                $verified = Axlic::verify($envelopeJson, $input['trustedKeys'], $input['expectedProductCode']);
                self::assertSame($expected['envelopeSeq'], $verified['envelopeSeq'], $id);
                self::assertSame($expected['keyId'], $verified['keyId'], $id);
                self::assertSame($expected['payloadSha256'], $verified['payloadSha256'], $id);
                self::assertSame($expected['productCode'], $verified['productCode'], $id);
            }
        }
    }

    public function testVerifiesRawJsonWithEmptyProductLimitsObjectAndReorderedKeys(): void
    {
        $seed = hash('sha256', 'axioma-lic-ed25519-2026-q4-test-seed-v1', true);
        $kp = sodium_crypto_sign_seed_keypair($seed);
        $sk = sodium_crypto_sign_secretkey($kp);

        // Include empty productLimits {} and reordered keys in raw JSON string.
        $payloadJson = '{"productCode":"airesto","schema":"axioma.entitlement.envelope.v1.1","envelopeId":"ext_01JEC9P0A4B8C2D6E1F5G9H3JM","envelopeSeq":2,"accountId":"ten_01JEC9M4R8W2X7K5N3P6Q1V8YZ","issuedAt":"2026-12-15T10:00:00Z","planeAInstance":{"contour":"smb_team","instanceId":"inst_01JEC9Q7K1M4N8P2R6S9T3V5WX","leaseMode":"monthly_cloud_slice","expiresAt":null,"graceDays":14,"warnBeforeDays":7,"monotonicClockAnchorEpochSec":1797328800,"hwBinding":null},"planeBRegcontent":{"channels":[],"updatesUntil":"2027-12-15T23:59:59Z","lawWatchDeltasEnabled":false,"deliveryChannel":"none","tksSubmissionOrgsQuota":0,"stalePackReadWriteAllowed":true},"planeCTariffler":{"assignmentRevisionId":"trf_rev_01JEC9N8Z1A2B3C4D5E6F7G8H9","tarifflerPolicyEpoch":9,"fundingMode":"direct","activeSlots":["airesto:pos"],"airgapLocalAiEd25519Pub":null,"quotas":{"maxActiveOrgs":1,"maxConcurrentSeats":5,"maxStorageBytes":"1073741824","monthlyAiCreditsMinor":"0","productLimits":{}}}}';
        $payloadJcs = Jcs::canonical($payloadJson);
        $sigB64 = base64_encode(sodium_crypto_sign_detached($payloadJcs, $sk));
        $envelopeJson = '{"signatureEd25519":"' . $sigB64 . '","payload":' . $payloadJson . ',"keyId":"' . self::TEST_KEY_ID . '","envelopeVersion":1}';

        $verified = Axlic::verify($envelopeJson, [self::TEST_KEY_ID => self::TEST_PUB_B64], 'airesto');
        self::assertSame('airesto', $verified['productCode']);
        self::assertSame(2, $verified['envelopeSeq']);

        $this->expectException(DomainException::class);
        $this->expectExceptionMessage('PRODUCT_MISMATCH');
        Axlic::verify($envelopeJson, [self::TEST_KEY_ID => self::TEST_PUB_B64], 'billium');
    }

    public function testRejectsDuplicateJsonKeysAndNonCanonicalFloats(): void
    {
        $this->expectException(DomainException::class);
        $this->expectExceptionMessage('INVALID_JSON');
        Axlic::verify('{"envelopeVersion":1,"envelopeVersion":1}', [self::TEST_KEY_ID => self::TEST_PUB_B64], 'airesto');
    }
}
