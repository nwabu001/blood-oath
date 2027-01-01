#!/bin/sh
# Checks, tests, builds and puts both halves online.
set -e
export CLOUDFLARE_ACCOUNT_ID=1160a55f0527d48d50eed4396401aa2b WRANGLER_HIDE_BANNER=true
W="${WRANGLER:-npx wrangler}"
npx tsc --noEmit & check=$!
node --test test/*.test.ts > /dev/null & tests=$!
wait $check; wait $tests
node scripts/build.mjs
$W deploy -c watcher.toml 2>&1 | grep -iE "error|version id" & one=$!
$W pages deploy dist --project-name bloodoath --branch main --commit-dirty=true 2>&1 | grep -iE "error|complete" & two=$!
wait $one; wait $two
