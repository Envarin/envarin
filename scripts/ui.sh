#!/usr/bin/env bash
# Build from an explicit client-only environment file. Never source it as shell code.
set -euo pipefail
cd "$(dirname "$0")/.."
file=${ENVARIN_UI_ENV:-"$PWD/apps/flutter/.env"}
[[ "$file" = /* ]] || file="$PWD/$file"
if [[ ! -f "$file" ]]; then echo "Create apps/flutter/.env from .env.example first." >&2; exit 1; fi
python3 - "$file" <<'PY'
from pathlib import Path
import sys
keys = {"ENVARIN_API_URL", "ENVARIN_ISSUER", "ENVARIN_WEB_ORIGIN"}
for row in Path(sys.argv[1]).read_text().splitlines():
    if not row.strip() or row.lstrip().startswith("#"):
        continue
    key, _, value = row.partition("=")
    if key not in keys or not value.startswith(("https://", "http://127.0.0.1:")) or any(c in value for c in " @?#"):
        sys.exit("Use each public URL from .env.example exactly once. No other settings are allowed.")
    keys.remove(key)
if keys:
    sys.exit("Missing settings: " + ", ".join(sorted(keys)))
PY
case "${1:-}" in
  macos) exec ./scripts/macos.sh --connected "$file" ;;
  web)
    ./scripts/web.sh
    cd apps/flutter
    flutter pub get --enforce-lockfile
    flutter build web --no-pub --release --output=build/connected-web --no-web-resources-cdn --dart-define-from-file="$file" ;;
  *) echo "Usage: ./scripts/ui.sh macos|web" >&2; exit 64 ;;
esac
