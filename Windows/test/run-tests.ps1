# Builds and runs the self-checks. Arguments: the folder holding the compiled Android Java interop harness
# (classes\ + json.jar) and the Android app's test\samples folder.
param([Parameter(Mandatory)] [string]$JavaHarness, [Parameter(Mandatory)] [string]$Samples)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$csc = Join-Path $root 'tools\microsoft.net.compilers.toolset\tasks\net472\csc.exe'
$wv = Join-Path $root 'tools\microsoft.web.webview2\lib\net462'
$out = Join-Path $root 'out\test'
New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item "$wv\Microsoft.Web.WebView2.Core.dll", "$wv\Microsoft.Web.WebView2.WinForms.dll" $out
$src = Get-ChildItem "$root\src\*.cs" | ForEach-Object { $_.FullName }
& $csc /nologo /platform:x64 /unsafe /langversion:latest /nowarn:1998,649 /main:Tests /out:"$out\Tests.exe" `
  /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Web.Extensions.dll /r:System.IO.Compression.dll /r:System.Xml.dll /r:Microsoft.CSharp.dll `
  /r:"$out\Microsoft.Web.WebView2.Core.dll" /r:"$out\Microsoft.Web.WebView2.WinForms.dll" @src "$PSScriptRoot\Tests.cs"
if ($LASTEXITCODE) { throw 'test build failed' }
[Console]::OutputEncoding = [Text.Encoding]::UTF8
& "$out\Tests.exe" $JavaHarness $Samples
exit $LASTEXITCODE
