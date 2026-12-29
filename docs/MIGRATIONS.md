# Универсальные миграции Paritone (`paritone-migrations.v1`)

Один источник истины для схем PostgreSQL 19 (и опционально SQLite3MC) между PHP/Laravel и Rust — без дублирования `database/migrations/*.php`.

## Раскладка пакета

```text
migrations/
├── schema.sql          # Декларативная схема (источник истины для Atlas diff)
├── manifest.json       # Формат paritone-migrations.v1 (checksums, owner_runtime, prefixes)
├── pg19/
│   └── 001_init.sql    # Версионированные SQL-файлы с __SCHEMA__ плейсхолдером
└── sqlite/             # (Опционально для Dual-DB пакетов вроде tenant/aifina)
    └── 001_init.sql
```

## Поток работы с Atlas

```bash
# 1. Правка декларативной схемы migrations/schema.sql
# 2. Генерация SQL-миграции и автоматический пересчёт SHA-256 в manifest.json
paritone-migrate diff \
  --dir migrations/pg19 \
  --to migrations/schema.sql \
  --dev-url "docker://postgres/19/dev" \
  --name add_column_x \
  --manifest migrations/manifest.json

# 3. Проверка манифеста в CI (без БД)
paritone-migrate verify \
  --manifest migrations/manifest.json \
  --sql-dir migrations/pg19 \
  --schema ../paritone/schemas/migrations.manifest.v1.schema.json
```

Если локальный `atlas` не установлен, `paritone-migrate diff` автоматически использует `docker run --rm --network host arigaio/atlas`. Команды `apply`, `status`, `verify`, `sync-manifest` работают полностью автономно в Rust без Atlas.

## Правило единственного писателя (`owner_runtime`)

- `owner_runtime: "php"` → DDL применяет Laravel (`php artisan paritone:migrate`), Rust только проверяет совместимость схемы (`paritone-migrate verify`).
- `owner_runtime: "rust"` → DDL применяет Rust (`paritone-migrate apply`), Laravel **не запускает** DDL (по умолчанию `paritone:migrate` делает `verify()` против `min_reader_version`).
- Переопределение допускается только явным флагом `--force-owner`.

## Интеграция в Laravel (`axiomasoft/paritone-laravel`)

В сервис-провайдере пакета:

```php
$this->app->make(\Paritone\Laravel\MigrationRegistry::class)->register(
    'axiomasoft/tariffler',
    __DIR__.'/../../migrations/manifest.json',
    __DIR__.'/../../migrations/pg19',
);
```

Команды:
- `php artisan paritone:migrate [--package=] [--dsn=] [--dry-run] [--force-owner]`
- `php artisan paritone:status [--package=] [--dsn=]`
- `php artisan paritone:verify [--package=] [--dsn=]`

В тестах Pest/PHPUnit используйте trait `Paritone\Laravel\Testing\UsesParitoneMigrations`.
