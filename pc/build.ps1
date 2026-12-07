# Builds login_billing_pc for Windows x64 with MSVC and the Windows SDK only (no Valve file, no other dependency): out\login_billing_pc.dll + .lib,
# the test build of the portable core, the steam mock and the C++ scenario. Run from anywhere; needs Visual Studio Build Tools (C++ and the Windows SDK).
param([string]$Out = "$PSScriptRoot\out")
$ErrorActionPreference = "Stop"
if (-not (Get-Command cl -ErrorAction SilentlyContinue)) {
  $vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
  if (-not $vs) { throw "no Visual Studio C++ tools found" }
  cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul && set" | ForEach-Object { if ($_ -match '^([^=]+)=(.*)$') { Set-Item -Path "env:$($Matches[1])" -Value $Matches[2] } }
}
New-Item -ItemType Directory -Force "$Out\obj", "$Out\mock" | Out-Null
$src = "$PSScriptRoot\src"
function Run($what) { & cl @args; if ($LASTEXITCODE) { throw "cl failed" } }

# the library: static CRT so the DLL needs no redistributable
cl /nologo /O2 /MT /W3 /EHsc /std:c++17 /permissive- /Zc:__cplusplus /DLB_PC_BUILD /LD "/Fo$Out\obj\" "/Fe$Out\login_billing_pc.dll" "$src\lbpc_win.cpp" "$src\lbpc_msstore.cpp" "$src\lbpc_core.c" winhttp.lib crypt32.lib shell32.lib ole32.lib uuid.lib windowsapp.lib /link /DYNAMICBASE /NXCOMPAT
if ($LASTEXITCODE) { throw "library build failed" }
# the portable core alone, exporting its functions, for the vector tests
cl /nologo /O2 /MT /W3 /DLBPC_CORE_DLL /LD "/Fo$Out\obj\core_" "/Fe$Out\lbpc_core_test.dll" "$src\lbpc_core.c"
if ($LASTEXITCODE) { throw "core test build failed" }
cl /nologo /O2 /MT /W3 /LD "/Fo$Out\obj\mock_" "/Fe$Out\mock\steam_api64.dll" "$PSScriptRoot\tests\mock\mock_steam_api.c"
if ($LASTEXITCODE) { throw "steam mock build failed" }
cl /nologo /O2 /MT /W3 /EHsc /std:c++17 "/Fo$Out\obj\scn_" "/Fe$Out\scenario.exe" "$PSScriptRoot\tests\scenario.cpp" "$Out\login_billing_pc.lib"
if ($LASTEXITCODE) { throw "scenario build failed" }
Write-Host "built $Out"
