# The CI tests: the portable core against vectors/pc-standalone, then the real DLL through the Python wrapper and through the C++ wrapper,
# each against a mock steam_api64.dll and a mock License-DB on 127.0.0.1, with the same output required of both (golden.txt).
param([string]$Out = "$PSScriptRoot\..\out")
$ErrorActionPreference = "Stop"
$Out = (Resolve-Path $Out).Path
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$lic = Get-Content "$root\vectors\pc-standalone\license.json" -Raw | ConvertFrom-Json
$pub = $lic.keys[0].pub_hex
$tok = ($lic.cases | Where-Object { $_.name -eq "valid" }).token
$failed = $false

python "$PSScriptRoot\core_vectors.py" "$Out\lbpc_core_test.dll"
if ($LASTEXITCODE) { $failed = $true }

$port = 18765
$srv = Start-Process python -ArgumentList @("`"$PSScriptRoot\mock_license_server.py`"", $port, $tok) -PassThru -WindowStyle Hidden
try {
  for ($i = 0; $i -lt 50; $i++) { try { (New-Object Net.Sockets.TcpClient("127.0.0.1", $port)).Close(); break } catch { Start-Sleep -Milliseconds 200 } }
  $url = "http://127.0.0.1:$port/v1/activate"
  $tmp = Join-Path $env:RUNNER_TEMP "lbpc-tests"; if (-not $env:RUNNER_TEMP) { $tmp = Join-Path $env:TEMP "lbpc-tests" }
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force "$tmp\py", "$tmp\cpp" | Out-Null
  $real = $env:LOCALAPPDATA

  $env:LOCALAPPDATA = "$tmp\py"
  python "$PSScriptRoot\scenario.py" --dll "$Out\login_billing_pc.dll" --mock-steam "$Out\mock\steam_api64.dll" --url $url --pub $pub --token $tok | Set-Content "$tmp\py.txt"
  if ($LASTEXITCODE) { $failed = $true; Write-Host "python scenario failed" }
  Remove-Item Env:LB_MOCK_STEAM_OWNED -ErrorAction SilentlyContinue

  $env:LOCALAPPDATA = "$tmp\cpp"
  & "$Out\scenario.exe" "$Out\mock\steam_api64.dll" $url $pub $tok | Set-Content "$tmp\cpp.txt"
  if ($LASTEXITCODE) { $failed = $true; Write-Host "C++ scenario failed" }
  New-Item -ItemType Directory -Force "$tmp\race" | Out-Null
  $env:LOCALAPPDATA = "$tmp\race"
  python "$PSScriptRoot\concurrency.py" --dll "$Out\login_billing_pc.dll" --pub $pub --token $tok
  if ($LASTEXITCODE) { $failed = $true; Write-Host "concurrency test failed" }
  $env:LOCALAPPDATA = $real

  $py = Get-Content "$tmp\py.txt"; $cpp = Get-Content "$tmp\cpp.txt"; $gold = Get-Content "$PSScriptRoot\golden.txt"
  $diff = Compare-Object $py $cpp -SyncWindow 0
  if ($diff) { $failed = $true; Write-Host "Python and C++ differ:"; $diff | Out-Host }
  $diff = Compare-Object ($py | Where-Object { $_ -notmatch '^msstore' }) $gold -SyncWindow 0
  if ($diff) { $failed = $true; Write-Host "output differs from golden.txt:"; $diff | Out-Host }
  Write-Host ($py | Where-Object { $_ -match '^msstore' })

  # the state file is DPAPI-protected: no readable field in it, and no temp file left behind
  $f = "$tmp\py\dev.kitepon.testapp\login-billing"
  $bytes = [IO.File]::ReadAllBytes("$f\state.dpapi")
  if ([Text.Encoding]::ASCII.GetString($bytes) -match 'trial_started_at|lbp5') { $failed = $true; Write-Host "state.dpapi is readable text" }
  if (Test-Path "$f\state.dpapi.tmp") { $failed = $true; Write-Host "state.dpapi.tmp left behind" }
} finally { Stop-Process -Id $srv.Id -Force -ErrorAction SilentlyContinue }
if ($failed) { Write-Host "pc tests FAILED"; exit 1 }
Write-Host "pc tests ok"
