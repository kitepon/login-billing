#!/usr/bin/env bash
# Gate for the desktop part: build, run the self-check against a real server part (tests/server.mjs over js/dist), pack. Warnings are errors.
# Needs node 22+ with js built (npm run build) and dotnet 10. Output: desktop/out/Kitepon.LoginBilling.Desktop.<version>.nupkg
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
version="$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' "$here/Kitepon.LoginBilling.Desktop.csproj")"
grep -q "\"version\": \"$version\"" "$here/../js/package.json" || { echo "version mismatch: js/package.json is not $version" >&2; exit 1; }
rm -rf "$here/out" "$here/bin" "$here/obj" "$here/tests/bin" "$here/tests/obj"
log="$(mktemp)"
node "$here/tests/server.mjs" > "$log" 2>&1 &
server=$!
trap 'kill $server 2>/dev/null || true; rm -f "$log"' EXIT
for _ in $(seq 100); do
  grep -q '^PORT ' "$log" && break
  kill -0 $server 2>/dev/null || { cat "$log" >&2; exit 1; }
  sleep 0.1
done
port="$(sed -n 's/^PORT //p' "$log")"
[ -n "$port" ] || { echo "the test server did not start" >&2; cat "$log" >&2; exit 1; }
LB_TEST_BASE="http://127.0.0.1:$port" dotnet run --project "$here/tests" -warnaserror
dotnet pack "$here" -c Release -o "$here/out" -warnaserror
sha256sum "$here/out/Kitepon.LoginBilling.Desktop.$version.nupkg"
