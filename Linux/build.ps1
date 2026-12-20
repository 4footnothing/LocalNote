# Builds out\LocalNote: one self-contained Linux x64 program (the .NET 10 runtime is inside), built on Windows.
# First run downloads the .NET SDK from Microsoft into .\tools (checked against its published SHA-512). NuGet packages are
# pinned by content hash in packages.lock.json. -Test also runs the self-checks (test\run-tests.ps1).
param([switch]$Test)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$tools = Join-Path $root 'tools'
$sdk = '10.0.405'
$sha512 = '0F6F74B00A3A610520F722AE54EF00FDD5039DF797EAE23F42ED705A0D7D156759CA4AEDBF888F5039D60D75E9A547E330E03E3F73A567A06C519FB09237C282'
$dotnet = Join-Path $tools "dotnet-$sdk\dotnet.exe"
if (-not (Test-Path $dotnet)) {
  New-Item -ItemType Directory -Force $tools | Out-Null
  $zip = Join-Path $tools "dotnet-sdk-$sdk.zip"
  Invoke-WebRequest -UseBasicParsing "https://builds.dotnet.microsoft.com/dotnet/Sdk/$sdk/dotnet-sdk-$sdk-win-x64.zip" -OutFile $zip
  if ((Get-FileHash $zip -Algorithm SHA512).Hash -ne $sha512) { Remove-Item $zip; throw ".NET SDK $sdk doesn't match its published SHA-512: refusing to use it" }
  Expand-Archive $zip (Join-Path $tools "dotnet-$sdk") -Force; Remove-Item $zip
}
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'; $env:DOTNET_NOLOGO = '1'; $env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'
$out = Join-Path $root 'out'
& $dotnet publish "$root\LocalNote.csproj" -c Release -o $out --nologo
if ($LASTEXITCODE) { throw 'build failed' }
Get-Item "$out\LocalNote" | Select-Object FullName, Length
"SHA-256: " + (Get-FileHash "$out\LocalNote" -Algorithm SHA256).Hash
if ($Test) { & "$root\test\run-tests.ps1"; if ($LASTEXITCODE) { throw 'tests failed' } }
