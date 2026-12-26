#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d "$root/.install.XXXXXXXX")"
trap 'rm -rf "$tmp"' EXIT

cat > "$tmp/composer.json" <<JSON
{
  "repositories": [
    {"type": "path", "url": "../php/core", "options": {"symlink": true}},
    {"type": "path", "url": "../php/migrate", "options": {"symlink": true}},
    {"packagist.org": false}
  ],
  "minimum-stability": "dev",
  "require": {
    "axiomasoft/paritone-php": "*",
    "axiomasoft/paritone-migrate-php": "*"
  },
  "conflict": {
    "laravel/framework": "*"
  }
}
JSON

composer --working-dir="$tmp" install --no-interaction --no-plugins --no-scripts --no-progress

if grep -Ei '"name": "(illuminate|laravel|symfony)/' "$tmp/composer.lock"; then
  echo "FAIL: forbidden framework dependency found in composer.lock" >&2
  exit 1
fi

if composer --working-dir="$tmp" why 'illuminate/*' >/dev/null 2>&1; then
  echo "FAIL: illuminate/* resolved in zero-Laravel install" >&2
  exit 1
fi

if grep -riEn 'pdo_sqlite|sqlite:' "$root/php/core/src" "$root/php/migrate/src" "$root/php/core/composer.json" "$root/php/migrate/composer.json"; then
  echo "FAIL: SQLite reference found in PHP Layer-0 packages" >&2
  exit 1
fi

echo "negative-install-gate: PASS (0 laravel/illuminate/symfony, 0 sqlite)"
