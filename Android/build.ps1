# Builds and signs out\LocalNote.apk without Gradle or the Android SDK installer. Needs JDK 17+ (java, javac) on PATH.
# First run downloads the Android 14 platform jar, aapt2, d8 (r8) and apksig from Google into .\tools, checked against pinned SHA-256s.
# The signing key is keys\release.p12 with its password in keys\password.txt. It's kept out of git: lose it and installed copies can't be updated.
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$tools = Join-Path $root 'tools'
$dl = Join-Path $tools 'dl'
$g = 'https://dl.google.com/android'
$files = @{
  'platform-34-ext7_r03.zip'         = @("$g/repository/platform-34-ext7_r03.zip", '16FDB74C55E59AE3EF52DEF135AEC713508467BD56D7DABCD8C9BE31FA8B20F3')
  'aapt2-9.5.2-16666295-windows.jar' = @("$g/maven2/com/android/tools/build/aapt2/9.5.2-16666295/aapt2-9.5.2-16666295-windows.jar", '0CCA28660DD8F8AC75C28023C14E929392E6D094DDAC1564945D6CECA8FC6DF8')
  'r8-9.5.39.jar'                    = @("$g/maven2/com/android/tools/r8/9.5.39/r8-9.5.39.jar", '8CC4501C8D0809A790C794675349CA882ABF349244B236564CF5E8238A5DD032')
  'apksig-9.5.2.jar'                 = @("$g/maven2/com/android/tools/build/apksig/9.5.2/apksig-9.5.2.jar", '7AE2E5980C77D853E3513074EE7C822BBDCDCDE1668889D17FAA7FE8BC8AA821')
}
New-Item -ItemType Directory -Force $dl | Out-Null
foreach ($name in $files.Keys) {
  $path = Join-Path $dl $name
  $url, $sha256 = $files[$name]
  if (-not (Test-Path $path)) { Invoke-WebRequest -UseBasicParsing $url -OutFile $path }
  if ((Get-FileHash $path -Algorithm SHA256).Hash -ne $sha256) { Remove-Item $path; throw "$name doesn't match its pinned SHA-256: refusing to use it" }
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
function Expand-One([string]$zip, [string]$entry, [string]$to) {
  if (Test-Path $to) { return }
  $z = [IO.Compression.ZipFile]::OpenRead($zip)
  try { [IO.Compression.ZipFileExtensions]::ExtractToFile($z.GetEntry($entry), $to) } finally { $z.Dispose() }
}
$sdk = Join-Path $tools 'android.jar'; Expand-One (Join-Path $dl 'platform-34-ext7_r03.zip') 'android-34/android.jar' $sdk
$aapt2 = Join-Path $tools 'aapt2.exe'; Expand-One (Join-Path $dl 'aapt2-9.5.2-16666295-windows.jar') 'aapt2.exe' $aapt2
$r8 = Join-Path $dl 'r8-9.5.39.jar'; $apksig = Join-Path $dl 'apksig-9.5.2.jar'

function Run { $rest = @(); foreach ($x in $args[1..($args.Count - 1)]) { $rest += $x } # flattens file lists into separate arguments
  $ErrorActionPreference = 'Continue' # tools print warnings on stderr, which PowerShell 5.1 would treat as fatal; the exit code decides
  & $args[0] $rest 2>&1 | ForEach-Object { "$_" }; if ($LASTEXITCODE) { throw "$(Split-Path -Leaf $args[0]) failed" } }
$b = Join-Path $root 'build'; $out = Join-Path $root 'out'
if (Test-Path $b) { Remove-Item -Recurse -Force $b }
New-Item -ItemType Directory -Force "$b\classes", "$b\dex", $out | Out-Null

Run javac --release 8 '-Xlint:-options' -encoding UTF-8 -cp $sdk -d "$b\classes" (Get-ChildItem "$root\src\app\privatenotes\*.java").FullName
Run java -cp $r8 com.android.tools.r8.D8 --release --min-api 26 --lib $sdk --output "$b\dex" (Get-ChildItem -Recurse "$b\classes" -Filter *.class).FullName
Run $aapt2 compile --dir "$root\res" -o "$b\res.zip"
Run $aapt2 link -o "$b\base.apk" -I $sdk --manifest "$root\AndroidManifest.xml" -A "$root\assets" --min-sdk-version 26 --target-sdk-version 34 "$b\res.zip"
Run java "$root\tools\Package.java" "$b\base.apk" "$b\dex\classes.dex" "$b\unsigned.apk"
Run java -cp $apksig "$root\tools\Sign.java" "$root\keys\release.p12" "$root\keys\password.txt" "$b\unsigned.apk" "$out\LocalNote.apk"
Get-Item "$out\LocalNote.apk" | Select-Object FullName, Length
"SHA-256: " + (Get-FileHash "$out\LocalNote.apk" -Algorithm SHA256).Hash
