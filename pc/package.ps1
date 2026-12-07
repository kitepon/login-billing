# Packs the release asset login-billing-pc-win64-<version>.zip from a finished build.ps1. Usage: package.ps1 -Version 0.31.0
param([Parameter(Mandatory)][string]$Version, [string]$Out = "$PSScriptRoot\out", [string]$Dest = "$PSScriptRoot\out")
$ErrorActionPreference = "Stop"
$root = (Resolve-Path "$PSScriptRoot\..").Path
$name = "login-billing-pc-win64-$Version"
$stage = Join-Path $Dest $name
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$stage\include", "$stage\python", "$stage\vectors\pc-standalone" | Out-Null
Copy-Item "$Out\login_billing_pc.dll", "$Out\login_billing_pc.lib" $stage
Copy-Item "$PSScriptRoot\include\*" "$stage\include"
Copy-Item "$PSScriptRoot\python\login_billing_pc.py" "$stage\python"
Copy-Item "$root\vectors\pc-standalone\*.json" "$stage\vectors\pc-standalone"
Copy-Item "$PSScriptRoot\README.md" $stage
Copy-Item "$root\LICENSE" $stage -ErrorAction SilentlyContinue
$zip = Join-Path $Dest "$name.zip"
Remove-Item $zip -ErrorAction SilentlyContinue
Compress-Archive -Path $stage -DestinationPath $zip
(Get-FileHash $zip -Algorithm SHA256).Hash.ToLower() + "  $name.zip"
