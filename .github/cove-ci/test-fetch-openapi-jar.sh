#!/usr/bin/env bash
# test-fetch-openapi-jar.sh -- fetch-openapi-jar.sh against a local http stub:
# right pin, wrong pin, 404 (one request, no retry), 429 then ok (Retry-After
# honoured), 500 forever (stops after FETCH_TRIES). Needs python3 and curl.
set -uo pipefail
HERE="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"
SCRIPT="$HERE/fetch-openapi-jar.sh"
T=$(mktemp -d) || exit 1
trap 'kill "${SPID:-0}" 2>/dev/null; rm -rf "$T"' EXIT
mkdir -p "$T/srv"
printf 'not really a jar\n' > "$T/body"
GOOD=$(sha256sum < "$T/body" | cut -d' ' -f1)
cat > "$T/stub.py" <<'PY'
import http.server, sys
body = open(sys.argv[1], "rb").read()
hits = {}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/_hits/"):
            out = str(hits.get(self.path[7:], 0)).encode(); self.send_response(200); self.end_headers(); self.wfile.write(out); return
        v = self.path.split("/")[-2]          # the version directory
        hits[v] = hits.get(v, 0) + 1
        if v == "2.0.0":
            self.send_response(404); self.end_headers(); return
        if v == "3.0.0" and hits[v] == 1:
            self.send_response(429); self.send_header("Retry-After", "1"); self.end_headers(); return
        if v == "5.0.0":
            self.send_response(500); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", 0), H)
print(s.server_port, flush=True)
s.serve_forever()
PY
python3 -I "$T/stub.py" "$T/body" > "$T/port" &
SPID=$!
for _ in $(seq 50); do [ -s "$T/port" ] && break; sleep 0.1; done
PORT=$(cat "$T/port"); [ -n "$PORT" ] || { echo "no stub port"; exit 1; }
export OPENAPI_GENERATOR_BASE_URL="http://127.0.0.1:$PORT" FETCH_WAIT=1
PASS=0; FAILN=0
ok() { echo "ok   $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAILN=$((FAILN + 1)); }
run() { # version sha dest [tries]
  OPENAPI_GENERATOR_VERSION="$1" OPENAPI_GENERATOR_SHA256="$2" FETCH_TRIES="${4:-3}" bash "$SCRIPT" "$3" >"$T/out" 2>&1 </dev/null
}
hits() { curl -s "http://127.0.0.1:$PORT/_hits/$1"; }

run 1.0.0 "$GOOD" "$T/d1"; rc=$?
{ [ $rc -eq 0 ] && cmp -s "$T/d1/openapi-generator-cli.jar" "$T/body"; } && ok "right pin: jar written" || bad "right pin"
run 1.0.0 "$(printf 0%.0s {1..64})" "$T/d2"; rc=$?
{ [ $rc -ne 0 ] && [ ! -e "$T/d2/openapi-generator-cli.jar" ] && [ "$(hits 1.0.0)" = 2 ] ; } && ok "wrong pin: fails, no jar, not retried" || bad "wrong pin (rc=$rc, hits $(hits 1.0.0))"
run 2.0.0 "$GOOD" "$T/d3"; rc=$?
{ [ $rc -ne 0 ] && [ ! -e "$T/d3/openapi-generator-cli.jar" ] && [ "$(hits 2.0.0)" = 1 ]; } && ok "404: fails at once, one request" || bad "404 (rc=$rc, hits $(hits 2.0.0))"
run 3.0.0 "$GOOD" "$T/d4"; rc=$?
{ [ $rc -eq 0 ] && [ "$(hits 3.0.0)" = 2 ] && grep -q 'HTTP 429' "$T/out"; } && ok "429 then ok: retried, jar written" || bad "429 then ok (rc=$rc)"
run 5.0.0 "$GOOD" "$T/d5" 3; rc=$?
{ [ $rc -ne 0 ] && [ "$(hits 5.0.0)" = 3 ] && [ ! -e "$T/d5/openapi-generator-cli.jar" ]; } && ok "500 forever: three attempts then fails" || bad "500 forever (rc=$rc, hits $(hits 5.0.0))"
OPENAPI_GENERATOR_VERSION=1.0.0 OPENAPI_GENERATOR_SHA256=abc bash "$SCRIPT" "$T/d6" >/dev/null 2>&1 </dev/null && bad "bad pin format accepted" || ok "a malformed pin is refused"
echo "$PASS passed, $FAILN failed"
[ "$FAILN" -eq 0 ]
