#!/usr/bin/env bash
# 1.34 (N13): with nuget.org beside the project's own feed and no packageSourceMapping, a package of our id is restored from the public
# feed; with the mapping it never is. Offline: two local folders stand in for the two feeds; dummy packages carry a marker.
set -euo pipefail
id=Kitepon.LoginBilling.Android
version=9.9.9-maptest
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/local" "$work/public" # the project feed exists, empty at first
pack() { # pack <folder> <marker>
  mkdir -p "$1"
  python3 - "$1/$id.$version.nupkg" "$2" "$id" "$version" <<'PY'
import sys, zipfile
out, marker, pid, ver = sys.argv[1:]
nuspec = f'<?xml version="1.0"?><package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><id>{pid}</id><version>{ver}</version><authors>test</authors><description>map test</description></metadata></package>'
with zipfile.ZipFile(out, "w") as z:
    z.writestr(pid + ".nuspec", nuspec)
    z.writestr("content/marker.txt", marker)
PY
}
restore() { # restore <mapping yes|no> -> prints the marker of the restored package, or "none"
  local d="$work/run-$RANDOM"
  mkdir -p "$d"
  printf '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="%s" Version="%s" /></ItemGroup></Project>' "$id" "$version" > "$d/p.csproj"
  {
    echo '<?xml version="1.0" encoding="utf-8"?><configuration><packageSources><clear />'
    echo "<add key=\"login-billing\" value=\"$work/local\" /><add key=\"public\" value=\"$work/public\" /></packageSources>"
    if [ "$1" = yes ]; then
      echo '<packageSourceMapping><packageSource key="login-billing"><package pattern="Kitepon.LoginBilling.*" /></packageSource><packageSource key="public"><package pattern="*" /></packageSource></packageSourceMapping>'
    fi
    echo '</configuration>'
  } > "$d/nuget.config"
  if NUGET_PACKAGES="$d/packages" dotnet restore "$d/p.csproj" --configfile "$d/nuget.config" >"$d/log" 2>&1; then
    cat "$d/packages/$(echo "$id" | tr A-Z a-z)/$version/content/marker.txt"
  else
    [ -n "${SHOW_LOG:-}" ] && tail -5 "$d/log" >&2; echo none
  fi
}
fail() { echo "FAILED: $1" >&2; exit 1; }

pack "$work/public" public
got="$(restore no)"; echo "no mapping, only the public feed holds the id: restored from $got"
[ "$got" = public ] || fail "expected the public feed to be used without a mapping (the lead's effect)"
got="$(restore yes)"; echo "mapping, only the public feed holds the id: restored from $got"
[ "$got" = none ] || fail "with the mapping the public feed must never give our id"
pack "$work/local" local
got="$(restore yes)"; echo "mapping, both feeds hold the id: restored from $got"
[ "$got" = local ] || fail "with the mapping our id comes from our feed"
echo "source mapping checks: all passed"
