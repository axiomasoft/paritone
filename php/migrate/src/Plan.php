<?php
declare(strict_types=1);

namespace Paritone\Migration;

use DomainException;
use PDO;
use PDOException;
use Pdo\Pgsql;

final readonly class Plan
{
    /** @param list<string> $prefixes
     * @param list<string> $metadata
     * @param list<array{version:string,template:string,rendered:string,sql:string,baseline:?string,concurrent:bool}> $steps
     */
    private function __construct(
        public string $namespace,
        public string $package,
        public array $prefixes,
        private array $metadata,
        public array $steps
    ) {}

    public function ownerRuntime(): string
    {
        return $this->metadata[0];
    }

    public function minReaderVersion(): string
    {
        return $this->metadata[1];
    }

    public function minWriterVersion(): string
    {
        return $this->metadata[2];
    }

    /** @param array<mixed> $prefixes
     * @param array<mixed> $others
     * @return list<string>
     */
    public static function prefixes(array $prefixes, array $others = []): array
    {
        if (!$prefixes || !array_is_list($prefixes)) {
            throw new DomainException('INVALID_PREFIX');
        }
        $checked = [];
        foreach ($prefixes as $prefix) {
            if (!is_string($prefix) || !preg_match('/^(?!(pg|ax|sql)_)[a-z][a-z0-9_]*_$/D', $prefix)) {
                throw new DomainException('INVALID_PREFIX');
            }
            foreach ([...$others, ...$checked] as $prior) {
                if (!is_string($prior) || str_starts_with($prefix, $prior) || str_starts_with($prior, $prefix)) {
                    throw new DomainException('PREFIX_COLLISION');
                }
            }
            $checked[] = $prefix;
        }
        return $checked;
    }

    private static function field(mixed $v, string $pattern = '/./s'): string
    {
        return is_string($v) && preg_match($pattern, $v) ? $v : throw new DomainException('INVALID_MANIFEST');
    }

    public static function load(string $json, string $directory): self
    {
        $m = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($m) || count($m) !== 9 || ($m['format'] ?? null) !== 'paritone-migrations.v1'
            || ($m['dialect'] ?? null) !== 'pg19' || !is_array($m['owned_prefixes'] ?? null)
            || empty($m['migrations']) || !is_array($m['migrations']) || !array_is_list($m['migrations'])) {
            throw new DomainException('INVALID_MANIFEST');
        }
        $prefixes = self::prefixes($m['owned_prefixes']);
        $ns = self::field($m['schema_namespace'] ?? null, '/^[a-z][a-z0-9_]{0,62}$/D');
        $pkg = self::field($m['package_name'] ?? null, '~^[a-z][a-z0-9_/-]*$~D');
        $metadata = [
            self::field($m['owner_runtime'] ?? null, '/^(php|rust|shared_read)$/D'),
            self::field($m['min_reader_version'] ?? null), self::field($m['min_writer_version'] ?? null)
        ];
        $steps = [];
        $last = 0;
        foreach ($m['migrations'] as $s) {
            if (!is_array($s) || array_diff(array_keys($s), ['file','version','sha256','baseline','concurrently'])
                || !is_int($s['version'] ?? null) || $s['version'] <= $last || $s['version'] > 9007199254740991) {
                throw new DomainException('INVALID_MANIFEST');
            }
            $last = $s['version'];
            $file = self::field($s['file'] ?? null, '/^[a-zA-Z0-9_-]+[.]sql$/D');
            $source = file_get_contents($directory.'/'.$file);
            if ($source === false || trim($source) === '' || hash('sha256', $source) !== ($s['sha256'] ?? null)) {
                throw new DomainException('RECONCILIATION_REQUIRED');
            }
            $sql = str_replace('__SCHEMA__', $ns, $source);
            $baseline = array_key_exists('baseline', $s) ? self::field($s['baseline'], '/^[a-f0-9]{64}$/D') : null;
            $concurrent = array_key_exists('concurrently', $s) ? $s['concurrently'] : false;
            if (!is_bool($concurrent) || ($baseline !== null && array_key_exists('concurrently', $s))
                || ($concurrent && !preg_match('/^CREATE (UNIQUE )?INDEX CONCURRENTLY [^;]+;?$/isD', trim($sql)))) {
                throw new DomainException('INVALID_MANIFEST');
            }
            $steps[] = ['version'=>(string)$last, 'template'=>$s['sha256'], 'rendered'=>hash('sha256', $sql),
                'sql'=>$sql, 'baseline'=>$baseline, 'concurrent'=>$concurrent];
        }
        return new self($ns, $pkg, $prefixes, $metadata, $steps);
    }

    /**
     * Inspect applied/pending migrations on PostgreSQL without mutating schema.
     *
     * @return array{package:string,namespace:string,owner_runtime:string,min_reader_version:string,applied:int,pending:int,total:int,clean:bool}
     */
    public function status(string $dsn): array
    {
        if (!str_starts_with($dsn, 'pgsql:')) {
            throw new DomainException('DIRECT_DSN_REQUIRED');
        }
        $db = Pgsql::connect($dsn, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        $stmt = $db->query("SELECT (to_regclass('public.ax_schema_migrations') IS NOT NULL)::int");
        $exists = $stmt !== false ? $stmt->fetchColumn() : 0;
        $rows = [];
        if ($exists === 1 || $exists === '1') {
            $history = $db->prepare("SELECT version,sha256,rendered_sha256 FROM ax_schema_migrations
                WHERE schema_namespace=? AND package_name=? AND dialect='pg19' ORDER BY length(version),version");
            $history->execute([$this->namespace, $this->package]);
            $rows = $history->fetchAll(PDO::FETCH_NUM);
        }
        $seen = 0;
        foreach ($rows as $row) {
            $s = $this->steps[$seen++] ?? null;
            if (!$s || $row !== [$s['version'], $s['template'], $s['rendered']]) {
                throw new DomainException('RECONCILIATION_REQUIRED');
            }
        }
        $total = count($this->steps);
        return [
            'package' => $this->package,
            'namespace' => $this->namespace,
            'owner_runtime' => $this->ownerRuntime(),
            'min_reader_version' => $this->minReaderVersion(),
            'applied' => $seen,
            'pending' => $total - $seen,
            'total' => $total,
            'clean' => true,
        ];
    }

    /**
     * Verify live PostgreSQL schema has zero drift and zero pending migrations.
     *
     * @return array{package:string,namespace:string,owner_runtime:string,min_reader_version:string,applied:int,pending:int,total:int,clean:bool}
     */
    public function verify(string $dsn): array
    {
        $status = $this->status($dsn);
        if ($status['pending'] > 0) {
            throw new DomainException('PENDING_MIGRATIONS');
        }
        return $status;
    }

    /** The SQL directory contains the two shared PG contracts shipped with Paritone. */
    public function apply(string $dsn, string $sqlDirectory): int
    {
        if (!str_starts_with($dsn, 'pgsql:')) {
            throw new DomainException('DIRECT_DSN_REQUIRED');
        }
        $db = Pgsql::connect($dsn, null, null, [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
        try {
            $db->exec('SHOW pool_mode');
            throw new DomainException('DIRECT_DSN_REQUIRED');
        } catch (PDOException $e) {
            if ($e->getCode() !== '42704') {
                throw $e;
            }
        }
        $direct = $db->prepare("SELECT 1 WHERE current_user='ax_migrator' AND current_setting('server_version_num')::int / 10000 = 19
            AND has_schema_privilege(?::text, 'USAGE')");
        $direct->execute([$this->namespace]);
        if ($direct->fetchColumn() !== 1) {
            throw new DomainException('PG19_MIGRATOR_REQUIRED');
        }
        $scope = [$this->namespace, $this->package];
        $db->prepare("SELECT pg_advisory_lock(hashtextextended('ax_mig:' || ? || ':' || ?,0))")->execute($scope);
        $db->beginTransaction();
        $db->exec("SELECT pg_advisory_xact_lock(hashtextextended('ax_schema_prefixes',0))");
        $db->exec('SET search_path=public');
        foreach (['ax_schema_migrations.pg19.sql','ax_schema_fingerprint.sql'] as $file) {
            $db->exec(self::field(file_get_contents($sqlDirectory.'/'.$file)));
        }
        $other = $db->prepare('SELECT prefix FROM ax_schema_prefixes WHERE schema_namespace=? AND package_name<>?');
        $other->execute($scope);
        self::prefixes($this->prefixes, $other->fetchAll(PDO::FETCH_COLUMN));
        $claim = $db->prepare('INSERT INTO ax_schema_prefixes VALUES (?,?,?) ON CONFLICT DO NOTHING');
        foreach ($this->prefixes as $prefix) {
            $claim->execute([...$scope, $prefix]);
        }
        $history = $db->prepare("SELECT version,sha256,rendered_sha256 FROM ax_schema_migrations
            WHERE schema_namespace=? AND package_name=? AND dialect='pg19' ORDER BY length(version),version");
        $history->execute($scope);
        $seen = 0;
        foreach ($history->fetchAll(PDO::FETCH_NUM) as $row) {
            $s = $this->steps[$seen++] ?? null;
            if (!$s || $row !== [$s['version'],$s['template'],$s['rendered']]) {
                throw new DomainException('RECONCILIATION_REQUIRED');
            }
        }
        $db->commit();
        $record = $db->prepare("INSERT INTO ax_schema_migrations
            (schema_namespace,package_name,dialect,version,sha256,rendered_sha256,
             owner_runtime,min_reader_version,min_writer_version,adoption_source) VALUES (?,?,'pg19',?,?,?,?,?,?,?)");
        foreach (array_slice($this->steps, $seen) as $step) {
            if (!$step['concurrent']) {
                $db->beginTransaction();
            }
            if ($step['baseline'] !== null) {
                $check = $db->prepare('SELECT ax_schema_fingerprint(?,?::text[])');
                $check->execute([$this->namespace, '{'.implode(',', $this->prefixes).'}']);
                if ($check->fetchColumn() !== $step['baseline']) {
                    throw new DomainException('RECONCILIATION_REQUIRED');
                }
            } else {
                $db->prepare("SELECT set_config('search_path',quote_ident(?)||',public',false)")->execute([$this->namespace]);
                $db->exec($step['sql']);
                $db->exec('SET search_path=public');
            }
            $record->execute([...$scope,$step['version'],$step['template'],$step['rendered'],
                ...$this->metadata,$step['baseline'] !== null ? 'baseline' : 'executed']);
            if (!$step['concurrent']) {
                $db->commit();
            }
        }
        return count($this->steps) - $seen;
    }
}
