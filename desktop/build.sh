#!/usr/bin/env bash
# Gate for the desktop part: build, run the self-check, pack. Warnings are errors.
# Needs dotnet 10. Output: desktop/out/Kitepon.LoginBilling.Desktop.<version>.nupkg
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
version="$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' "$here/Kitepon.LoginBilling.Desktop.csproj")"
grep -q "\"version\": \"$version\"" "$here/../js/package.json" || { echo "version mismatch: js/package.json is not $version" >&2; exit 1; }
rm -rf "$here/out" "$here/bin" "$here/obj" "$here/tests/bin" "$here/tests/obj"
dotnet run --project "$here/tests" -warnaserror
dotnet pack "$here" -c Release -o "$here/out" -warnaserror
sha256sum "$here/out/Kitepon.LoginBilling.Desktop.$version.nupkg"
