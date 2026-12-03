#!/usr/bin/env bash
# fetch-openapi-jar.sh DEST_DIR -- fetch the OpenAPI generator jar the web build
# needs, on the RUNNER (outside the compile container), pinned by sha256.
#
# WHY. warpgate-web's npm wrapper (@openapitools/openapi-generator-cli) downloads
# this jar from Maven Central the first time `npm run openapi:client:*` runs.
# Maven Central answers GitHub-hosted runners with HTTP 429 (GitHub run
# 46957471324), so the build failed on a download it does not control. The jar is
# now fetched here, with retries and backoff, checked against the sha256 written in
# cove-release.yml, and copied into the compile container, whose build script
# checks the sha256 again and puts it where the wrapper looks (build-in-container.sh).
# This file is this repository's own, not one of the byte-identical copies of runcove's.
#
# Env (all required): OPENAPI_GENERATOR_VERSION OPENAPI_GENERATOR_SHA256
# Out: DEST_DIR/openapi-generator-cli.jar, only once its sha256 matches.
# Optional: OPENAPI_GENERATOR_BASE_URL (default Maven Central's repository; the
# workflow never sets it, test-fetch-openapi-jar.sh points it at a local stub).
# Any failure exits non-zero; there is no other source to fall back to.
set -euo pipefail
fail() { echo "fetch-openapi-jar: FAILED -- $*" >&2; exit 1; }
DEST="${1:-}"
[ -n "$DEST" ] || fail "no destination directory given"
for v in OPENAPI_GENERATOR_VERSION OPENAPI_GENERATOR_SHA256; do
  [ -n "${!v:-}" ] || fail "$v is not set"
done
[[ "$OPENAPI_GENERATOR_SHA256" =~ ^[0-9a-f]{64}$ ]] || fail "OPENAPI_GENERATOR_SHA256 is not a 64-hex sha256"
[[ "$OPENAPI_GENERATOR_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "OPENAPI_GENERATOR_VERSION '$OPENAPI_GENERATOR_VERSION' is not x.y.z"
BASE="${OPENAPI_GENERATOR_BASE_URL:-https://repo1.maven.org/maven2}"
URL="$BASE/org/openapitools/openapi-generator-cli/${OPENAPI_GENERATOR_VERSION}/openapi-generator-cli-${OPENAPI_GENERATOR_VERSION}.jar"
# Worst case with the defaults: 6 attempts of at most 120 s each, and waits of
# 5+10+20+40+80 s, so about 14.5 minutes. A wait is Retry-After when the server
# sends a whole number of seconds (capped at 120), else a doubling backoff.
# Only 429, 5xx and network errors are retried; a 404 or any other 4xx, or a
# wrong hash, fails at once. FETCH_TRIES and FETCH_WAIT exist for the test.
TRIES="${FETCH_TRIES:-6}"; WAIT="${FETCH_WAIT:-5}"
mkdir -p "$DEST"
JAR="$DEST/openapi-generator-cli.jar"
HDR="$DEST/headers.part"
rm -f "$JAR" "$JAR.part" "$HDR"
n=1
while :; do
  rc=0
  code=$(curl -sS -L --connect-timeout 30 --max-time 120 -D "$HDR" -o "$JAR.part" -w '%{http_code}' "$URL") || rc=$?
  if [ "$rc" -eq 0 ] && [ "$code" = 200 ]; then
    got=$(sha256sum < "$JAR.part" | cut -d' ' -f1)
    if [ "$got" = "$OPENAPI_GENERATOR_SHA256" ]; then
      mv "$JAR.part" "$JAR"; rm -f "$HDR"
      echo "fetch-openapi-jar: $URL, sha256 $got, matches the pin"
      exit 0
    fi
    rm -f "$JAR.part" "$HDR"
    fail "sha256 of $URL is $got, the pin is $OPENAPI_GENERATOR_SHA256"
  fi
  if [ "$rc" -eq 0 ]; then
    case "$code" in
      429 | 5??) ;;
      *) rm -f "$JAR.part" "$HDR"; fail "HTTP $code from $URL (not retried)" ;;
    esac
  fi
  echo "fetch-openapi-jar: attempt $n of $TRIES: curl exit $rc, HTTP $code" >&2
  # The last Retry-After of the response (after any redirects), if a plain integer.
  ra=$(tr -d '\r' < "$HDR" 2>/dev/null | awk 'tolower($1)=="retry-after:" {v=$2} END {print v}')
  rm -f "$JAR.part" "$HDR"
  [ "$n" -lt "$TRIES" ] || fail "no jar after $TRIES attempts ($URL)"
  if [[ "$ra" =~ ^[0-9]+$ ]]; then
    w=$ra; [ "$w" -le 120 ] || w=120
  else
    w=$WAIT; WAIT=$((WAIT * 2)); [ "$WAIT" -le 120 ] || WAIT=120
  fi
  sleep "$w"; n=$((n + 1))
done
