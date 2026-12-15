<?php
declare(strict_types=1);

use Paritone\Core\{Axlic, Wire, Jcs, Ed25519};

require __DIR__.'/../php/core/vendor/autoload.php';
$wire = new Wire(__DIR__.'/../spec/v1');
$errors = $wire->registry('errors');

function sequence(array $input): array
{
    $state = $input['initialState'];
    $events = $errors = $results = [];
    foreach ($input['commands'] as $command) {
        $seq = $command['seq'];
        if ($seq > $state['seq']) {
            $state = $command;
            $results[] = 'advance';
            $events[] = ['id'=>$input['id_seed'].'-'.$seq, 'at'=>$input['clock'], 'seq'=>$seq];
        } elseif ($seq === $state['seq'] && $command['sha256'] === $state['sha256']) {
            $results[] = 'noop';
        } else {
            $results[] = 'reject';
            $errors[] = $seq < $state['seq'] ? 'STALE_ENVELOPE_SEQ' : 'ENVELOPE_CONFLICT';
        }
    }
    return compact('state', 'results', 'events', 'errors');
}

while (($line = fgets(STDIN)) !== false) {
    [$type, $v] = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
    try {
        $result = match ($type) {
            'PrefixedUlid' => $wire->identifier($v),
            'WireMoney' => $wire->money($v),
            'Iso4217' => $wire->scale($v),
            'RoundingMode' => Wire::divide(...$v),
            'Rfc8785Jcs' => Jcs::canonical($v),
            'TenantGuc' => $wire->registry('tenant-guc.v1')[$v] ?? throw new DomainException('INVALID_PROFILE'),
            'EventEnvelope' => Wire::event($v) ?: throw new DomainException('INVALID_EVENT'),
            'Ed25519' => Ed25519::verify(...array_map(sodium_hex2bin(...), $v)) ?: throw new DomainException('INVALID_SIGNATURE'),
            'AxlicV11' => (static function (array $v): array {
                if (!is_array($v['envelope'] ?? null) || !is_array($v['trustedKeys'] ?? null) || !is_string($v['expectedProductCode'] ?? null)) {
                    throw new DomainException('INVALID_AXLIC');
                }
                $raw = json_encode($v['envelope'], JSON_THROW_ON_ERROR);
                $res = Axlic::verify($raw, $v['trustedKeys'], $v['expectedProductCode']);
                return [
                    'envelopeSeq' => $res['envelopeSeq'],
                    'keyId' => $res['keyId'],
                    'payloadSha256' => $res['payloadSha256'],
                    'productCode' => $res['productCode'],
                ];
            })($v),
            'EnvelopeSequence' => sequence($v),
        };
    } catch (DomainException $e) {
        $code = $e->getMessage();
        $result = ['error_code'=>$code, 'status'=>$errors[$code], 'type'=>'urn:paritone:problem:'.$code, 'title'=>str_replace('_', ' ', $code)];
    }
    echo Jcs::canonical(json_encode($result, JSON_THROW_ON_ERROR)), "\n";
}
