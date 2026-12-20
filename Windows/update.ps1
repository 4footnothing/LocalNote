# Updates your installed LocalNote.exe to a newer build, keeping its protection. Close LocalNote first.
#   .\update.ps1 -Sha256 <the SHA-256 from the release notes>            # uses out\LocalNote.exe from build.ps1
#   .\update.ps1 -New D:\LocalNote.exe -Sha256 <...>
# The installed exe carries a deny entry (no delete, no writes) that LocalNote sets itself. This takes that entry off the exe
# only, overwrites the file, and puts back exactly the entry the app uses. Notes (in %LOCALAPPDATA%\LocalNote) aren't touched.
param([string]$New = (Join-Path $PSScriptRoot 'out\LocalNote.exe'), [Parameter(Mandatory)] [string]$Sha256)
$ErrorActionPreference = 'Stop'

$reg = Join-Path $env:LOCALAPPDATA 'LocalNote\data\app.json'
if (-not (Test-Path $reg)) { throw 'No installed LocalNote found (no app.json).' }
$exe = (Get-Content $reg -Raw | ConvertFrom-Json).exe
if (-not (Test-Path $exe)) { throw "The installed LocalNote ($exe) isn't there." }
if (Get-Process LocalNote -ErrorAction SilentlyContinue) { throw 'Close LocalNote first (it may lock itself; then close the window).' }

function Get-Sha([string]$path) { # Get-FileHash asks for more access than the installed exe's protection allows
  $sha = [Security.Cryptography.SHA256]::Create()
  try { return [BitConverter]::ToString($sha.ComputeHash([byte[]][IO.File]::ReadAllBytes($path))).Replace('-', '') } finally { $sha.Dispose() }
}
$newBytes = [IO.File]::ReadAllBytes($New)
if ((Get-Sha $New) -ne $Sha256.ToUpperInvariant()) { throw "$New doesn't match the SHA-256 you gave: not installing it." }
$version = [Diagnostics.FileVersionInfo]::GetVersionInfo($New).FileVersion
$backup = Join-Path $env:TEMP ('LocalNote-' + [Diagnostics.FileVersionInfo]::GetVersionInfo($exe).FileVersion + '-backup.exe')
Copy-Item $exe $backup -Force

$everyone = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
$acl = Get-Acl $exe
foreach ($r in @($acl.Access | Where-Object { $_.AccessControlType -eq 'Deny' })) { [void]$acl.RemoveAccessRuleSpecific($r) }
Set-Acl $exe $acl
try { [IO.File]::WriteAllBytes($exe, $newBytes) }
finally {
  # Exactly the app's entry (AppGuard.ExeDeny). Not icacls /deny: it adds SYNCHRONIZE, which stops the exe from even starting.
  $acl = Get-Acl $exe
  $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($everyone, [Security.AccessControl.FileSystemRights]'Delete, WriteData, AppendData', 'Deny')))
  Set-Acl $exe $acl
}
if ((Get-Sha $exe) -ne $Sha256.ToUpperInvariant()) { throw "The installed file doesn't match after writing. The previous version is saved at $backup." }
"Updated $exe to $version. Previous version saved at $backup (delete it once the new one unlocks fine)."
