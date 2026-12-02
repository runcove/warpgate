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
URL="https://repo1.maven.org/maven2/org/openapitools/openapi-generator-cli/${OPENAPI_GENERATOR_VERSION}/openapi-generator-cli-${OPENAPI_GENERATOR_VERSION}.jar"
# Tries and the first wait are overridable for the test; the wait doubles up to 120 s.
TRIES="${FETCH_TRIES:-8}"; WAIT="${FETCH_WAIT:-5}"
mkdir -p "$DEST"
JAR="$DEST/openapi-generator-cli.jar"
rm -f "$JAR" "$JAR.part"
n=1
while :; do
  rc=0
  code=$(curl -sSL --connect-timeout 20 --max-time 300 -o "$JAR.part" -w '%{http_code}' "$URL") || rc=$?
  if [ "$rc" -eq 0 ] && [ "$code" = 200 ]; then
    got=$(sha256sum < "$JAR.part" | cut -d' ' -f1)
    if [ "$got" = "$OPENAPI_GENERATOR_SHA256" ]; then
      mv "$JAR.part" "$JAR"
      echo "fetch-openapi-jar: $URL, sha256 $got, matches the pin"
      exit 0
    fi
    # A wrong body is not a transient error: never retry it into the build.
    rm -f "$JAR.part"
    fail "sha256 of $URL is $got, the pin is $OPENAPI_GENERATOR_SHA256"
  fi
  echo "fetch-openapi-jar: attempt $n of $TRIES: curl exit $rc, HTTP $code" >&2
  rm -f "$JAR.part"
  [ "$n" -lt "$TRIES" ] || fail "no jar after $TRIES attempts ($URL)"
  sleep "$WAIT"; n=$((n + 1)); WAIT=$((WAIT * 2)); [ "$WAIT" -le 120 ] || WAIT=120
done
