# Builds and runs the self-checks. The Java interop harness is compiled from the Android app's own code in ..\Android
# (plus test\interop) so Windows is checked against it byte for byte; needs a JDK on PATH. Samples are the Android app's test files.
param([string]$Android = (Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'Android'), [string]$Samples = (Join-Path $Android 'test\samples'))
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$csc = Join-Path $root 'tools\microsoft.net.compilers.toolset\tasks\net472\csc.exe'
$wv = Join-Path $root 'tools\microsoft.web.webview2\lib\net462'
$out = Join-Path $root 'out\test'
New-Item -ItemType Directory -Force $out | Out-Null

$java = Join-Path $out 'java'
$json = Join-Path $root 'tools\json-20240303.jar'
if (-not (Test-Path $json)) { Invoke-WebRequest -UseBasicParsing 'https://repo1.maven.org/maven2/org/json/json/20240303/json-20240303.jar' -OutFile $json }
if ((Get-FileHash $json -Algorithm SHA256).Hash -ne '3CF6CD6892E32E2B4C1C39E0F52F5248A2F5B37646FDFBB79A66B46B618414ED') { Remove-Item $json; throw "json.jar doesn't match its pinned SHA-256" }
New-Item -ItemType Directory -Force "$java\classes" | Out-Null
Copy-Item $json "$java\json.jar"
$jsrc = @('Argon2', 'Exporter', 'Importer', 'Transfer') | ForEach-Object { "$Android\src\app\privatenotes\$_.java" }
& javac -nowarn -encoding UTF-8 -cp "$java\json.jar" -d "$java\classes" @jsrc "$PSScriptRoot\interop\Interop.java" "$PSScriptRoot\interop\Vault.java"
if ($LASTEXITCODE) { throw 'Java harness build failed' }

Copy-Item "$wv\Microsoft.Web.WebView2.Core.dll", "$wv\Microsoft.Web.WebView2.WinForms.dll" $out
$src = Get-ChildItem "$root\src\*.cs" | ForEach-Object { $_.FullName }
& $csc /nologo /platform:x64 /unsafe /langversion:latest /nowarn:1998,649 /main:Tests /out:"$out\Tests.exe" `
  /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Web.Extensions.dll /r:System.IO.Compression.dll /r:System.Xml.dll /r:Microsoft.CSharp.dll `
  /r:"$out\Microsoft.Web.WebView2.Core.dll" /r:"$out\Microsoft.Web.WebView2.WinForms.dll" @src "$PSScriptRoot\Tests.cs"
if ($LASTEXITCODE) { throw 'test build failed' }
[Console]::OutputEncoding = [Text.Encoding]::UTF8
& "$out\Tests.exe" $java $Samples
$failed = $LASTEXITCODE
if (Get-Command node -ErrorAction SilentlyContinue) { & node "$PSScriptRoot\sanitizer.js"; $failed += $LASTEXITCODE } else { 'SKIP Sanitizer: needs Node.js' }
exit $failed
