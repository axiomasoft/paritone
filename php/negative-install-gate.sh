#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d "$root/.install.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/composer.json" <<JSON
{
  "repositories": [
    {"type":"path","url":"../php/core","options":{"symlink":true}},
    {"type":"path","url":"../php/migrate","options":{"symlink":true}},
    {"packagist.org":false}
  ],
  "minimum-stability":"dev",
  "require":{"axiomasoft/paritone-php":"*","axioma/paritone-migrate-php":"*"},
  "conflict":{"laravel/framework":"*"}
}
JSON
composer --working-dir="$tmp" install --no-interaction --no-plugins --no-scripts --no-progress
if grep -Ei '"name": "(illuminate|laravel|symfony)/' "$tmp/composer.lock"; then exit 1; fi
if composer --working-dir="$tmp" why 'illuminate/*' 2>/dev/null; then exit 1; fi
if grep -riEn 'pdo_sqlite|sqlite:' "$root/php/migrate/src" "$root/php/migrate/composer.json"; then exit 1; fi
