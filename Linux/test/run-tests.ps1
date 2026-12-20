# Builds and runs the Linux core's self-checks on this machine. The Java interop harness is compiled from the Android app's
# own code in ..\..\Android (plus test\interop), so the Linux code is checked against it byte for byte; needs a JDK on PATH.
param([string]$Android = (Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'Android'), [string]$Samples = (Join-Path $Android 'test\samples'))
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$dotnet = Get-ChildItem "$root\tools\dotnet-*\dotnet.exe" | Select-Object -First 1 -ExpandProperty FullName
if (-not $dotnet) { throw 'run build.ps1 first (it downloads the .NET SDK)' }
$out = Join-Path $root 'out\test'
$java = Join-Path $out 'java'
$json = Join-Path $root 'tools\json-20240303.jar'
if (-not (Test-Path $json)) { Invoke-WebRequest -UseBasicParsing 'https://repo1.maven.org/maven2/org/json/json/20240303/json-20240303.jar' -OutFile $json }
if ((Get-FileHash $json -Algorithm SHA256).Hash -ne '3CF6CD6892E32E2B4C1C39E0F52F5248A2F5B37646FDFBB79A66B46B618414ED') { Remove-Item $json; throw "json.jar doesn't match its pinned SHA-256" }
New-Item -ItemType Directory -Force "$java\classes" | Out-Null
Copy-Item $json "$java\json.jar"
$jsrc = @('Argon2', 'Exporter', 'Importer', 'Transfer') | ForEach-Object { "$Android\src\app\privatenotes\$_.java" }
& javac -nowarn -encoding UTF-8 -cp "$java\json.jar" -d "$java\classes" @jsrc "$PSScriptRoot\interop\Interop.java" "$PSScriptRoot\interop\Vault.java"
if ($LASTEXITCODE) { throw 'Java harness build failed' }
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'; $env:DOTNET_NOLOGO = '1'
& $dotnet build "$PSScriptRoot\Tests.csproj" -c Release -o "$out\bin" --nologo -v q
if ($LASTEXITCODE) { throw 'test build failed' }
[Console]::OutputEncoding = [Text.Encoding]::UTF8
& "$out\bin\Tests.exe" $java $Samples
exit $LASTEXITCODE
