#!/usr/bin/env bash
# Gate for the .NET Android part: facade tests, the PassHandler self-check, the .nupkg, and a Release build of the sample with R8 warnings on.
# Needs JAVA_HOME, ANDROID_HOME and dotnet with the android workload. Output: android/dotnet/out/Kitepon.LoginBilling.Android.<version>.nupkg
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
version="$(sed -n 's/^version = "\(.*\)"/\1/p' "$here/build.gradle.kts")"
for f in "$here/../core/build.gradle.kts" "$here/../android/build.gradle.kts"; do
  grep -q "^version = \"$version\"" "$f" || { echo "version mismatch: $f is not $version" >&2; exit 1; }
done
grep -q "<Version>$version</Version>" "$here/csharp/Kitepon.LoginBilling.Android.csproj" || { echo "version mismatch: csproj is not $version" >&2; exit 1; }
props=(-c Release "-p:AndroidSdkDirectory=$ANDROID_HOME" "-p:JavaSdkDirectory=$JAVA_HOME")

(cd "$here/.." && ./gradlew --no-daemon -q :core:jar :android:assembleRelease :dotnet:assembleRelease :dotnet:test)
rm -rf "$here/out" "$here/csharp/bin" "$here/csharp/obj" "$here/sample/bin" "$here/sample/obj" "$here/tests/bin" "$here/tests/obj"
# The HTTP handler's rules (redirects, origins) in plain .NET, against two local servers.
dotnet run --project "$here/tests" -warnaserror
# 1.34 (N13): our package ids come from our own feed only (offline, two stand-in feeds).
bash "$here/source-mapping-test.sh"
dotnet pack "$here/csharp" "${props[@]}" -o "$here/out" -warnaserror
# The same version may be packed again: drop the cached copy so the sample restores this one.
rm -rf "${NUGET_PACKAGES:-$HOME/.nuget/packages}/kitepon.loginbilling.android/$version"
dotnet build "$here/sample" "${props[@]}" "-p:LibVersion=$version" -p:AndroidLinkTool=r8 -p:AndroidR8IgnoreWarnings=false -warnaserror
sha256sum "$here/out/Kitepon.LoginBilling.Android.$version.nupkg"
