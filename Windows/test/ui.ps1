# UI-automation helpers for driving the real app window. Only works with the test build (.\build.ps1 -E2E):
# the normal build hides its page from UI Automation on purpose.
#   . .\test\ui.ps1; Install-App; Click 'Settings'; ...; Remove-App
# Never enter a wrong PIN: Windows' TPM locks PIN keys for hours after a few failures (and Windows Hello PIN shares the limit).
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms
Add-Type 'using System;using System.Runtime.InteropServices;public static class PnWin{[DllImport("user32.dll")]public static extern IntPtr SendMessage(IntPtr h,int m,IntPtr w,IntPtr l);[DllImport("kernel32.dll")]static extern IntPtr OpenProcess(int a,bool i,int p);[DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr h);[DllImport("kernel32.dll",CharSet=CharSet.Unicode)]static extern bool QueryFullProcessImageName(IntPtr h,int f,System.Text.StringBuilder s,ref int n);public static string ImagePath(int pid){IntPtr h=OpenProcess(0x1000,false,pid);if(h==IntPtr.Zero)return null;try{var s=new System.Text.StringBuilder(1024);int n=s.Capacity;return QueryFullProcessImageName(h,0,s,ref n)?s.ToString():null;}finally{CloseHandle(h);}}}'
$script:TA = [Windows.Automation.TreeScope]::Descendants
$script:pin = '2468024680'

function Use-App($id) { $p = Get-Process -Id $id; for ($i = 0; $i -lt 60 -and $p.MainWindowHandle -eq 0; $i++) { Start-Sleep -Milliseconds 500; $p.Refresh() }; $script:proc = $p; $script:root = [Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle) }
function Cond($type) { New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::ControlTypeProperty, $type) }
function Buttons { $script:root.FindAll($TA, (Cond ([Windows.Automation.ControlType]::Button))) }
function Names { @($script:root.FindAll($TA, [Windows.Automation.Condition]::TrueCondition) | ForEach-Object { $_.Current.Name } | Where-Object { $_ } | Select-Object -Unique) }
function Wait-Text($text, $secs = 30) { for ($i = 0; $i -lt $secs * 4; $i++) { if ((Names) -contains $text) { return $true }; Start-Sleep -Milliseconds 250 }; "  (waited for '$text', saw: " + ((Names | Select-Object -First 12) -join ' | ') + ")" | Out-Host; return $false }
function Inv($e) { $e.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke() }
function Click($name) { $b = Buttons | Where-Object { $_.Current.Name -like $name } | Select-Object -Last 1; if (-not $b) { throw "no button '$name'" }; Inv $b }
# Win32 message boxes show up in UIA as panes that can't be invoked: press them with BM_CLICK instead.
function Press-Native($name) { $b = $script:root.FindAll($TA, [Windows.Automation.Condition]::TrueCondition) | Where-Object { $_.Current.Name -eq $name } | Select-Object -First 1; [PnWin]::SendMessage([IntPtr]$b.Current.NativeWindowHandle, 0xF5, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null }
function Layout { ((Buttons | Where-Object { $_.Current.Name -match '^\d key \d$' } | ForEach-Object { $_.Current.Name.Substring(0, 1) }) -join '') }

# Clears the pad, then enters the PIN one digit at a time, confirming each press reshuffled the pad before the next.
# Stops before the 10th digit if any press was lost, so a partial PIN never reaches the TPM.
function Enter-Pin {
  $del = Buttons | Where-Object { $_.Current.Name -eq 'Delete' } | Select-Object -First 1
  if (-not $del) { "  no PIN pad visible (normal build? use .\build.ps1 -E2E)" | Out-Host; return $false }
  1..11 | ForEach-Object { Inv $del; Start-Sleep -Milliseconds 150 }
  $i = 0
  foreach ($d in $script:pin.ToCharArray()) {
    $i++; $before = Layout
    Inv (Buttons | Where-Object { $_.Current.Name -match "^$d key \d$" } | Select-Object -First 1)
    if ($i -eq 10) { return $true }
    $ok = $false; for ($k = 0; $k -lt 30 -and -not $ok; $k++) { Start-Sleep -Milliseconds 100; $ok = (Layout) -ne $before }
    if (-not $ok) { "  digit $i not registered; stopped" | Out-Host; return $false }
    Start-Sleep -Milliseconds 300
  }
}

# Points the helpers at the running test install (its process changes each time the app locks and restarts). Returns $true if found.
function Find-App([string]$Dir = "$env:USERPROFILE\PN-e2e-test", [string]$Exe = "$Dir\LocalNote\LocalNote.exe") {
  for ($i = 0; $i -lt 40; $i++) { $a = Get-Process LocalNote -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 -and [PnWin]::ImagePath($_.Id) -eq $Exe } | Select-Object -First 1; if ($a) { Use-App $a.Id; return $true }; Start-Sleep -Milliseconds 500 }
  $false
}

# Installs a fresh copy of the test build in $Dir, creates the PIN and leaves the notes open. Returns $true when ready.
function Install-App([string]$Exe = "$PSScriptRoot\..\out\e2e\LocalNote.exe", [string]$Dir = "$env:USERPROFILE\PN-e2e-test") {
  if (-not (Test-Path $Exe)) { "  no test build at $Exe (run .\build.ps1 -E2E)" | Out-Host; return $false }
  New-Item -ItemType Directory -Force $Dir | Out-Null; Copy-Item $Exe $Dir -Force
  Start-Process "$Dir\LocalNote.exe" -WorkingDirectory $Dir
  # found by path: LocalNote starts itself again when its launcher keeps a handle to it (Watchdog)
  $ok = $false # "LocalNote needs a folder of its own": press OK once the box is up
  for ($i = 0; $i -lt 20 -and -not $ok; $i++) { Start-Sleep -Milliseconds 500; if (Find-App -Exe "$Dir\LocalNote.exe") { try { Press-Native 'OK'; $ok = $true } catch { } } }
  if (-not $ok) { "  test build didn't start" | Out-Host; return $false }
  $app = $null; for ($i = 0; $i -lt 40 -and -not $app; $i++) { Start-Sleep -Milliseconds 500; $app = Get-Process LocalNote -ErrorAction SilentlyContinue | Where-Object { [PnWin]::ImagePath($_.Id) -eq "$Dir\LocalNote\LocalNote.exe" } | Select-Object -First 1 }
  if (-not $app) { "  installed copy didn't start" | Out-Host; return $false }
  Use-App $app.Id
  (Wait-Text 'Create a PIN' 20) -and (Enter-Pin) -and (Wait-Text 'Confirm your PIN' 10) -and (Enter-Pin) -and (Wait-Text 'About LocalNote' 60)
}

# Settings > Delete app (are-you-sure, DELETE, PIN) on the app Use-App points at, then removes the empty test folder.
function Remove-App([string]$Dir = "$env:USERPROFILE\PN-e2e-test") {
  if ($script:proc.HasExited) { Find-App $Dir | Out-Null } # the app restarts itself after every lock
  if ((Names) -contains 'Enter PIN') { if (-not ((Enter-Pin) -and (Wait-Text 'Settings' 60))) { return $false } }
  try { Click 'Back' } catch {}; Start-Sleep 1; Click 'Settings'; Start-Sleep 1
  Inv (Buttons | Where-Object { $_.Current.Name -like 'Delete app*' } | Select-Object -First 1)
  if (-not (Wait-Text 'Delete LocalNote?' 10)) { return $false }
  # set through UI Automation: SendKeys only reaches the window when it has the keyboard focus
  $script:root.FindFirst($TA, (Cond ([Windows.Automation.ControlType]::Edit))).GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue('DELETE'); Start-Sleep -Milliseconds 500
  Inv (Buttons | Where-Object { $_.Current.Name -eq 'Delete app' } | Select-Object -Last 1)
  if (-not ((Wait-Text 'To delete LocalNote and all its notes.' 10) -and (Enter-Pin))) { return $false }
  $script:proc.WaitForExit(30000) | Out-Null; Start-Sleep 6
  if ((Get-ChildItem $Dir -Force -ErrorAction SilentlyContinue).Count -eq 0) { Remove-Item $Dir -ErrorAction SilentlyContinue }
  -not (Test-Path "$env:LOCALAPPDATA\LocalNote")
}
