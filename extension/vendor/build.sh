#!/bin/sh
# Rebuilds autofill.js from the pinned npm release of Proton's detection
# engine. Needs node and network; the extension itself has no build step.
set -eu
VERSION=0.0.42001045
ESBUILD=0.25.12
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp "$here/autofill-entry.js" "$tmp/entry.js"
cd "$tmp"
npm init -y >/dev/null
npm install --silent --no-audit --no-fund "@protontech/autofill@$VERSION" "esbuild@$ESBUILD"
{
  printf '/* 99passwords: bundle of @protontech/autofill, @protontech/fathom and\n'
  printf ' * @protontech/ml-inference %s (https://www.npmjs.com/package/@protontech/autofill),\n' "$VERSION"
  printf ' * Proton AG and Mozilla, MPL-2.0 (LICENSE-MPL-2.0.txt), plus autofill-entry.js.\n'
  printf ' * Built by build.sh; do not edit. */\n'
  npx esbuild entry.js --bundle --format=iife --minify-whitespace --minify-syntax --legal-comments=none --log-level=warning
} > "$here/autofill.js"
echo "wrote $here/autofill.js ($(wc -c < "$here/autofill.js") bytes)"
