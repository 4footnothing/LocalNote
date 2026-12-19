# Builds out\LocalNote.exe (one file, .NET Framework 4.8, which every Windows 10/11 PC has).
# First run downloads the C# compiler and the WebView2 SDK from nuget.org into .\tools.
# -E2E builds a test-only copy into out\e2e\ whose page stays readable by UI Automation, so UI tests can drive the PIN pad.
param([switch]$E2E)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$tools = Join-Path $root 'tools'
# Version and SHA-512 of each package (the hash nuget.org publishes for it): a download that doesn't match is refused.
$packages = @{
  'microsoft.net.compilers.toolset' = @('5.13.0', 'E96EAB8573564E967DFECE12A021F9E0FA9FCD5A1F7C2B7C4050F9388C084F324ADD2D0EF5CF251AB075F65AAA492911016CBF055B27B978105011C3F8A64662')
  'microsoft.web.webview2' = @('1.0.4402.50', 'E36E2B9865345BE9BBE06DC733AB3E32F3C365AF2119D22C53CEEF4605439332A0EBBAB91E9DADEEABB37445D6AA1D4A9287D41E4720C078F6759B6CD5F0D1D1')
}
foreach ($p in $packages.Keys) {
  $dir = Join-Path $tools $p
  $version, $sha512 = $packages[$p]
  if (-not (Test-Path $dir)) {
    New-Item -ItemType Directory -Force $tools | Out-Null
    $zip = "$dir.zip"
    Invoke-WebRequest -UseBasicParsing "https://api.nuget.org/v3-flatcontainer/$p/$version/$p.$version.nupkg" -OutFile $zip
    if ((Get-FileHash $zip -Algorithm SHA512).Hash -ne $sha512) { Remove-Item $zip; throw "$p $version doesn't match its pinned SHA-512: refusing to use it" }
    Expand-Archive $zip $dir -Force; Remove-Item $zip
  }
}
$csc = Join-Path $tools 'microsoft.net.compilers.toolset\tasks\net472\csc.exe'
$wv = Join-Path $tools 'microsoft.web.webview2'
$out = Join-Path $root $(if ($E2E) { 'out\e2e' } else { 'out' })
$define = @(); if ($E2E) { $define = @('/define:E2E') }
New-Item -ItemType Directory -Force $out | Out-Null

& $csc /nologo /deterministic /target:library /optimize /out:"$out\LocalNote.CopyHook.dll" "$root\src\CopyHook\CopyHook.cs"
if ($LASTEXITCODE) { throw 'CopyHook build failed' }

$refs = @('System.dll','System.Core.dll','System.Drawing.dll','System.Windows.Forms.dll','System.Xml.dll','System.IO.Compression.dll',
          'System.Web.Extensions.dll','Microsoft.CSharp.dll', "$wv\lib\net462\Microsoft.Web.WebView2.Core.dll", "$wv\lib\net462\Microsoft.Web.WebView2.WinForms.dll") | ForEach-Object { "/r:$_" }
$res = @(
  "/resource:$root\web\index.html,LocalNote.index.html",
  "/resource:$out\LocalNote.CopyHook.dll,LocalNote.CopyHook.dll",
  "/resource:$wv\lib\net462\Microsoft.Web.WebView2.Core.dll,Microsoft.Web.WebView2.Core.dll",
  "/resource:$wv\lib\net462\Microsoft.Web.WebView2.WinForms.dll,Microsoft.Web.WebView2.WinForms.dll",
  "/resource:$wv\runtimes\win-x64\native\WebView2Loader.dll,WebView2Loader.x64.dll",
  "/resource:$wv\runtimes\win-x86\native\WebView2Loader.dll,WebView2Loader.x86.dll",
  "/resource:$wv\runtimes\win-arm64\native\WebView2Loader.dll,WebView2Loader.arm64.dll")
$src = Get-ChildItem "$root\src\*.cs" | ForEach-Object { $_.FullName }
& $csc /nologo /deterministic /target:winexe /platform:anycpu /optimize /unsafe /langversion:latest /nowarn:1998 /win32manifest:"$root\app.manifest" /out:"$out\LocalNote.exe" @define @refs @res @src
if ($LASTEXITCODE) { throw 'App build failed' }
Remove-Item "$out\LocalNote.CopyHook.dll"
Get-Item "$out\LocalNote.exe" | Select-Object FullName, Length
# Published with each release. Builds are deterministic, so building the release tag gives this same hash, and an installed
# exe can be checked against it (Get-FileHash LocalNote.exe).
"SHA-256: " + (Get-FileHash "$out\LocalNote.exe" -Algorithm SHA256).Hash
