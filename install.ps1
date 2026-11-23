<#
.SYNOPSIS
  Install, update or remove HW Blackbox. Run it in an elevated PowerShell, from the release folder (python\, app\),
  or double-click Setup.exe / Uninstall.cmd there, which ask for admin rights themselves.

.DESCRIPTION
  .\install.ps1                         install, or update an installed one (settings and history are kept)
  .\install.ps1 -Uninstall              remove the service, the agent's task, the program and the shortcut;
                                        the data (logs, reports, settings) stays in %ProgramData%\HWBlackbox
  .\install.ps1 -Uninstall -RemoveData  ...and delete the data too
  -Set "k=v", ...                       settings for a first install's config.json (dashboard.port=9071)
  -NoStart                              install, but start nothing
  -PawnIO ask|yes|no                    when the PawnIO driver (the CPU and board sensors) is missing: ask (the
                                        default; with nobody to answer, it's left out), install it with winget, or
                                        leave it out
  -Pause                                at the end, keep the window open 15 seconds (or until a key): for Settings ->
                                        Apps -> Installed apps, whose Uninstall runs this

  HW Blackbox is listed in Settings -> Apps -> Installed apps; its Uninstall runs this script from the program's folder
  with -Uninstall -Pause. Unelevated, -Uninstall asks Windows for an admin itself (for this same script, in Program
  Files, which only admins can change).

  What it puts where:
  C:\Program Files\HWBlackbox     the program, with a Python of its own (only admins can change it: the service
                                  runs as SYSTEM)
  C:\ProgramData\HWBlackbox       the data: SYSTEM and admins write, everyone reads; each user's session agent
                                  writes in sessions\<their SID> (the service makes it, for that user alone); secrets\
                                  is for SYSTEM and admins only
  the service "HWBlackbox"        LocalSystem, automatic start, restarted by Windows if it fails
  the task "HWBlackboxAgent"      at every sign-in, as that user, not elevated: the session agent
  Start menu: "HW Blackbox"       opens the dashboard
#>
param(
  [switch]$Uninstall,
  [switch]$RemoveData,
  [string[]]$Set,
  [switch]$NoStart,
  [string]$Report,
  [ValidateSet('ask', 'yes', 'no')][string]$PawnIO = 'ask',
  [switch]$Pause
)
$ErrorActionPreference = 'Stop'
# Windows PowerShell's own modules, before any is loaded: started from PowerShell 7, the module path it hands down puts
# 7's modules first, which don't load here, and then Get-FileHash and Get-AuthenticodeSignature aren't found (the
# release run's first install test, 2026-11-20). Setup.exe, the updater and run-install.cmd set the same for it.
if ($PSVersionTable.PSEdition -ne 'Core') {
  $env:PSModulePath = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules'
}
# Windows' QuickEdit: a click in a console window starts selecting text, and while it selects, whatever writes to the
# window waits. 2026-11-06: an update's window sat at "== 9. Check" (its title "Select ...") until it was closed. Off
# for this window, so a click can't hold the install up.
try {
  Add-Type -Namespace HWB -Name Console -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern IntPtr GetStdHandle(int n);
[DllImport("kernel32.dll")] public static extern bool GetConsoleMode(IntPtr h, out uint m);
[DllImport("kernel32.dll")] public static extern bool SetConsoleMode(IntPtr h, uint m);
'@
  $conIn = [HWB.Console]::GetStdHandle(-10)
  $conMode = [uint32]0
  if ([HWB.Console]::GetConsoleMode($conIn, [ref]$conMode)) {
    $conMode = $conMode -bor 0x80                                  # ENABLE_EXTENDED_FLAGS (needed to change QuickEdit)
    if ($conMode -band 0x40) { $conMode -= 0x40 }                 # ENABLE_QUICK_EDIT_MODE off
    [void][HWB.Console]::SetConsoleMode($conIn, [uint32]$conMode)
  }
} catch { }
$Service = 'HWBlackbox'
$TaskName = 'HWBlackboxAgent'
# Windows' own folders from Windows, never from environment variables: this runs elevated in the user's session, and a
# program running as that user can set variables for every program they start after (HKCU\Environment). Until 1.1.3
# these came from $env:ProgramFiles and the like (the 2026-11-14 review's H1).
$Win = [Environment]::GetFolderPath('Windows')
$Sys = [Environment]::SystemDirectory
$Dest = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'HWBlackbox'
$Data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HWBlackbox'
$Py = Join-Path $Dest 'python\pythonw.exe'
$PyCon = Join-Path $Dest 'python\python.exe'
$StartMenu = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'HW Blackbox.lnk'
$AppsKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\HWBlackbox'     # (Installed apps' entry)
$ToastKey = 'HKLM:\SOFTWARE\Classes\AppUserModelId\HWBlackbox'                        # (its notifications' name)
$Stage = "$Dest.new"                        # (the new program, copied and checked before the old one is touched)
$Old = "$Dest.old"
$script:MoveWait = 10                       # (seconds the installed folder may refuse to move aside, then copied over)
$script:RenameWait = 60                     # (seconds the new folder may refuse its rename: an antivirus scanning it)
$script:failed = @()
$script:warned = @()
# The report: -Report's file (the updater's, in the data folder), else logs\install.txt in the data folder once that's
# checked; until then its lines wait here. Never the user's TEMP folder, as until 1.1.3: this writes as an admin, and
# a link put there would have pointed it at any file (the 2026-11-14 review's H6).
$script:lines = New-Object Collections.Generic.List[string]
$script:reportOn = $false
function Start-Report([string]$Path) {
  if ($script:reportOn) { return }
  $script:Report = $Path
  $script:lines | Out-File -LiteralPath $Path -Encoding utf8
  $script:reportOn = $true
}

function Warn($m) { $script:warned += $m; Say "WARNING: $m" }
# HW Blackbox's own commands, their output (stdout and stderr) into the report. (Windows PowerShell turns a native
# program's stderr into errors, which 'Stop' would make fatal: so not here.)
function Run-Hwb([string[]]$a) {
  $old = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try { & $PyCon -m hwblackbox @a 2>&1 | ForEach-Object { Say "  $_" } } finally { $ErrorActionPreference = $old }
}
function Say($m) {
  $line = '{0}  {1}' -f (Get-Date -Format 'HH:mm:ss'), $m
  if ($script:reportOn) { $line | Out-File -LiteralPath $script:Report -Append -Encoding utf8 } else { $script:lines.Add($line) }
  Write-Host $line
}
function Fail($m) { $script:failed += $m; Say "FAILED: $m" }
# -Pause: the window stays a while at the end, so whoever started it (Installed apps' Uninstall) sees how it went:
# 15 seconds, or until a key; with warnings or failures, 2 minutes.
function Wait-End {
  if (-not $Pause) { return }
  try {
    if (-not [Environment]::UserInteractive -or [Console]::IsInputRedirected) { return }
    $long = $script:warned -or $script:failed
    Write-Host ''
    Write-Host $(if ($long) { 'Press a key to close this window.' } else { 'This window closes in 15 seconds, or press a key.' })
    $until = (Get-Date).AddSeconds($(if ($long) { 120 } else { 15 }))
    while ((Get-Date) -lt $until -and -not [Console]::KeyAvailable) { Start-Sleep -Milliseconds 100 }
  } catch { }
}

function Stop-HWBlackbox {
  $svc = Get-Service -Name $Service -ErrorAction SilentlyContinue
  if ($svc -and $svc.Status -ne 'Stopped') {
    Say 'stopping the service'
    try { Stop-Service -Name $Service -Force -ErrorAction Stop } catch { Say "  stop: $($_.Exception.Message)" }
    $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
  }
  # whatever still runs from the program folder: the session agents, an "open" window's server
  Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($Dest + '\', [StringComparison]::OrdinalIgnoreCase) } |
    ForEach-Object { Say "  ending pid $($_.ProcessId) ($($_.CommandLine))"; Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}
# The session agent's task run now, in this window's session (as the user signed in there). $null once started, else
# why not.
function Start-Agent {
  try {
    $ts = New-Object -ComObject Schedule.Service
    $ts.Connect()
    $session = (Get-Process -Id $PID).SessionId
    $null = $ts.GetFolder('\').GetTask($TaskName).RunEx($null, 4, $session, '')
    Say "started the agent in session $session"
    return $null
  } catch { return $_.Exception.Message }
}

# The data folder. The service writes there as SYSTEM, so nobody else may own it or the folders in it, and none of them
# may be a link to somewhere else: someone who could do either could make SYSTEM write or delete any file. It's made
# with its owner and permissions final before anything goes in it (SYSTEM and admins: everything; users: read). A
# folder someone else made first, or a link, is moved aside, never used.
# (the attributes of the path itself, not of where a link points: $null when there's nothing there, even a link to
# something gone, which Test-Path calls missing)
function Get-OwnAttributes([string]$Path) { try { [IO.File]::GetAttributes($Path) } catch { $null } }
function Test-TrustedFolder([string]$Path, [string[]]$Owners) {
  $a = Get-OwnAttributes $Path
  if (($a -band [IO.FileAttributes]::ReparsePoint) -or -not ($a -band [IO.FileAttributes]::Directory)) { return $false }
  return $Owners -contains (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
}
# SYSTEM, Administrators, TrustedInstaller
$SystemOwners = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
function Initialize-DataFolder([string]$Root) {
  # who may own them: SYSTEM, Administrators, TrustedInstaller, or an admin's own account (where a policy gives an
  # admin's new folders to the admin instead of the Administrators group)
  $owners = $SystemOwners
  try { $owners += @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { $_.SID.Value }) }
  catch { Say "  (the Administrators group's members can't be listed: $($_.Exception.Message))" }
  $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
  $aside = {
    param($p)
    try { Rename-Item -LiteralPath $p -NewName ("{0}.untrusted-{1}" -f (Split-Path $p -Leaf), $stamp) }
    catch { Say "$p was made by someone else, or is a link, and can't be moved aside: $($_.Exception.Message)"; exit 1 }
    Warn "$p was made by someone other than SYSTEM or an admin, or is a link to somewhere else: moved aside to $p.untrusted-$stamp"
  }
  if ((Get-OwnAttributes $Root) -and -not (Test-TrustedFolder $Root $owners)) { & $aside $Root }
  $sec = New-Object Security.AccessControl.DirectorySecurity
  $sec.SetSecurityDescriptorSddlForm('O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)',
                                     'Owner, Group, Access')
  if (-not (Get-OwnAttributes $Root)) { [void][IO.Directory]::CreateDirectory($Root, $sec) }
  $kids = 'logs', 'state', 'incidents', 'sessions', 'secrets'
  foreach ($d in $kids) {
    $p = Join-Path $Root $d
    if ((Get-OwnAttributes $p) -and -not (Test-TrustedFolder $p $owners)) { & $aside $p }
  }
  # (only now, with nothing but trusted folders in it, since setting these passes them down to what's inside: for
  # one that was there, the owner, and no grants but these)
  Set-Acl -LiteralPath $Root -AclObject $sec
  foreach ($d in $kids) {
    $p = Join-Path $Root $d
    if (-not (Get-OwnAttributes $p)) { [void](New-Item -ItemType Directory -Path $p) }
  }
  # sessions\: the service makes each user's folder there as they sign in (named by their account's SID, for them
  # alone). Users can't make folders in it: until 1.1.0 they could (each agent made its own, by the user's name), and
  # any user could make anyone's. Those grants come off an older install.
  & icacls.exe (Join-Path $Root 'sessions') /remove:g '*S-1-5-32-545' '*S-1-3-0' /Q | Out-Null
  if ($LASTEXITCODE) { Say "setting the permissions of sessions\ failed (icacls $LASTEXITCODE)"; exit 1 }
  # secrets\: SYSTEM and admins.
  & icacls.exe (Join-Path $Root 'secrets') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
  if ($LASTEXITCODE) { Say "setting the permissions of secrets\ failed (icacls $LASTEXITCODE)"; exit 1 }
}

# The PawnIO driver: LibreHardwareMonitor reads the CPU's and the board's sensors through it. It's someone else's
# (namazso's, signed, freeware), so it's only installed on a yes. winget runs in this window, so anything it asks
# (an agreement on a PC that has never used it) is asked here, and answered by whoever is installing.
$PawnPage = 'https://github.com/namazso/PawnIO.Setup/releases/latest'
function Get-PawnIO { Get-CimInstance Win32_SystemDriver -Filter "Name='PawnIO'" -ErrorAction SilentlyContinue }
# a yes or no from whoever is at this window: $true, $false, or $null when nobody can answer (no window to type in,
# or no key in 2 minutes). Enter is yes.
function Read-YesNo([string]$q) {
  try {
    if (-not [Environment]::UserInteractive -or [Console]::IsInputRedirected) { return $null }
    while ([Console]::KeyAvailable) { [void][Console]::ReadKey($true) }    # (keys pressed earlier aren't the answer)
    Write-Host ''
    Write-Host "$q [Y/n] " -ForegroundColor Yellow -NoNewline
    $until = (Get-Date).AddMinutes(2)
    while ((Get-Date) -lt $until) {
      if ([Console]::KeyAvailable) {
        $k = [Console]::ReadKey($true)
        if ($k.Key -eq 'Enter' -or $k.Key -eq 'Y') { Write-Host 'yes'; return $true }
        if ($k.Key -eq 'N' -or $k.Key -eq 'Escape') { Write-Host 'no'; return $false }
      }
      Start-Sleep -Milliseconds 100
    }
    Write-Host 'no answer'
  } catch { }
  return $null
}
function Install-PawnIO {
  $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
  if (-not $winget) {
    Say "winget isn't on this PC: opening PawnIO's download page ($PawnPage). Run its installer, then restart the PC"
    try { Start-Process $PawnPage } catch { Say "  (the page didn't open: $($_.Exception.Message))" }
    return
  }
  Say 'installing PawnIO with winget (namazso.PawnIO)'
  $old = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try { & $winget.Source install --id namazso.PawnIO --exact --source winget; $code = $LASTEXITCODE }
  catch { $code = $null; Say "  winget: $($_.Exception.Message)" }
  finally { $ErrorActionPreference = $old }
  if ($null -ne $code) { Say ('  winget finished: exit {0} (0x{0:X8})' -f $code) }
  $d = Get-PawnIO
  if ($d -and $d.State -ne 'Running') { & sc.exe start PawnIO | Out-Null; $d = Get-PawnIO }
  if ($d) { Say "PawnIO driver: $($d.State)" }
}

# The program's files as the build listed them (MANIFEST.json): which of them, in $Root, are missing or changed.
function Get-Mismatches([string]$Root, $Manifest) {
  $bad = @()
  foreach ($p in $Manifest.sha256.PSObject.Properties) {
    $file = Join-Path $Root ($p.Name -replace '/', '\')
    if (-not (Test-Path -LiteralPath $file) -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $p.Value.ToUpper()) {
      $bad += $p.Name
    }
  }
  return ,$bad
}
# A certificate's signing identity besides its name: Azure Artifact Signing puts the account's identity in as key
# usages (1.3.6.1.4.1.311.97...), the same in each of its three-day certificates. A name is something another
# certificate authority could issue too, so from 1.1.3 the catalog must match this script in both.
function Get-SigningIdentity($Cert) {
  (@($Cert.EnhancedKeyUsageList) | ForEach-Object { $_.ObjectId } | Where-Object { $_ -like '1.3.6.1.4.1.311.97.*' } |
    Sort-Object) -join ','
}
# A signed release (from 1.1.1: this script signed by its publisher): every file in $Root must match its catalog,
# HWBlackbox.cat, signed by the same publisher as this script. $null when it does, or when this script isn't signed (a
# build made on a PC: the manifest's check is all there is); else why not, in words. The manifest comes from the
# same zip as the files, so it catches damage; the signed catalog also catches a file changed on purpose.
function Test-Catalog([string]$Root) {
  if (-not $PSCommandPath) { return $null }
  $me = Get-AuthenticodeSignature -LiteralPath $PSCommandPath
  if ($me.Status -ne 'Valid') { return $null }
  $who = $me.SignerCertificate.GetNameInfo('SimpleName', $false)
  $cat = Join-Path $Root 'HWBlackbox.cat'
  if (-not (Test-Path -LiteralPath $cat)) { return "the release's signed catalog (HWBlackbox.cat) is missing" }
  $s = Get-AuthenticodeSignature -LiteralPath $cat
  if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -ne $me.SignerCertificate.Subject -or
      (Get-SigningIdentity $s.SignerCertificate) -ne (Get-SigningIdentity $me.SignerCertificate)) {
    return "the release's catalog isn't signed by $who ($($s.Status))"
  }
  $r = Test-FileCatalog -Path $Root -CatalogFilePath $cat -FilesToSkip 'HWBlackbox.cat'
  if ("$r" -ne 'Valid') { return "the release's files don't match its catalog, signed by $who" }
  Say "signed by ${who}: every file matches the release's catalog"
  return $null
}
# The new program into $To (a folder of its own in Program Files), the build's files only, each checked. Returns how
# many, or $null (having said why) when one doesn't match: nothing installed has been touched then.
function Copy-Staged([string]$From, [string]$To, $Manifest) {
  if (Get-OwnAttributes $To) { & cmd.exe /c rmdir /s /q "$To" }           # (left by an install that stopped)
  if (Get-OwnAttributes $To) { Say "$To is left from an earlier install and can't be removed: restart, then try again"; return $null }
  & robocopy.exe $From $To /MIR /R:2 /W:1 /NFL /NDL /NJH /NJS /NP /XF 'hwblackbox-install*.txt' | Out-Null
  if ($LASTEXITCODE -ge 8) { Say "copying failed (robocopy $LASTEXITCODE)"; return $null }
  # anything that isn't the build's (added to the folder it came from) is left out: it never reaches Program Files,
  # where the service would load it (a .pth file there would run as SYSTEM)
  $want = @{ 'manifest.json' = $true; 'hwblackbox.cat' = $true }
  foreach ($p in $Manifest.sha256.PSObject.Properties) { $want[($p.Name -replace '/', '\').ToLowerInvariant()] = $true }
  $extra = @()
  foreach ($f in Get-ChildItem -LiteralPath $To -Recurse -File -Force) {
    $rel = $f.FullName.Substring($To.TrimEnd('\').Length + 1)
    if (-not $want.ContainsKey($rel.ToLowerInvariant())) { $extra += $rel; Remove-Item -LiteralPath $f.FullName -Force }
  }
  if ($extra) { Warn "left out $($extra.Count) file(s) that aren't the build's: $(($extra | Select-Object -First 5) -join ', ')" }
  $bad = Get-Mismatches $To $Manifest
  if ($bad.Count) {
    Say "these files don't match the build: $(($bad | Select-Object -First 10) -join ', '). Nothing was changed: download the release again"
    & cmd.exe /c rmdir /s /q "$To"
    return $null
  }
  $why = Test-Catalog $To
  if ($why) {
    Say "$why. Nothing was changed: download the release again"
    & cmd.exe /c rmdir /s /q "$To"
    return $null
  }
  # (a downloaded release carries Windows' "from the internet" mark, which would make the shortcut ask before it runs)
  Get-ChildItem -LiteralPath $To -Recurse -File | Unblock-File
  return ($want.Count - 2)
}
# A folder renamed, waiting up to $Seconds while Windows refuses: it won't rename a folder while any program has a file
# in it open, and an antivirus scans the files just copied for a while (the update of a laptop with ESET failed so on
# 2026-11-23, two seconds after the copy was checked; the second try went in). $null once renamed, else why not.
function Rename-Patiently([string]$Path, [string]$Name, [int]$Seconds) {
  $until = (Get-Date).AddSeconds($Seconds)
  $said = $false
  while ($true) {
    try { Rename-Item -LiteralPath $Path -NewName $Name -ErrorAction Stop; return $null }
    catch { $why = $_.Exception.Message }
    if ((Get-Date) -ge $until) { return $why }
    if (-not $said) { Say "  (a program has a file in $Path open, likely an antivirus checking it: waiting up to $Seconds s)"; $said = $true }
    Start-Sleep -Seconds 2
  }
}
# The checked copy in place of the installed program: the installed one moved aside, the new one renamed in, the old
# one removed. If the installed folder can't be moved (a window open in it), or the new one can't be renamed in a
# minute, the new files go over the installed ones instead and are checked again there. $true, or $false (having said
# why) with the installed program as it was.
function Swap-Program([string]$New, [string]$To, [string]$Aside, $Manifest) {
  if (Get-OwnAttributes $Aside) { & cmd.exe /c rmdir /s /q "$Aside" }
  $moved = $false
  if (Get-OwnAttributes $To) {
    $why = Rename-Patiently $To (Split-Path $Aside -Leaf) $script:MoveWait
    if ($why) { Say "  ($To is in use, so the new files go over it: $why)" } else { $moved = $true }
  }
  if ($moved -or -not (Get-OwnAttributes $To)) {
    $why = Rename-Patiently $New (Split-Path $To -Leaf) $script:RenameWait
    if (-not $why) {
      if ($moved) {
        & cmd.exe /c rmdir /s /q "$Aside"
        if (Get-OwnAttributes $Aside) { Warn "the old program is left in $Aside (a file in it was held open): delete it after a restart" }
      }
      Say "in place: $To"
      return $true
    }
    # (until 1.2.1 the install stopped here, the old program put back)
    Say "  (the new folder can't be renamed, so its files are copied instead: $why)"
    if ($moved) {
      $back = Rename-Patiently $Aside (Split-Path $To -Leaf) $script:MoveWait
      if ($back) { Warn "the old program is left in $Aside ($back): delete it after a restart" }
    }
  }
  & robocopy.exe $New $To /MIR /R:3 /W:2 /NFL /NDL /NJH /NJS /NP | Out-Null
  $rc = $LASTEXITCODE
  & cmd.exe /c rmdir /s /q "$New"
  $bad = Get-Mismatches $To $Manifest
  if ($rc -ge 8 -or $bad.Count) {
    Say "copying over $To failed (robocopy $rc; $($bad.Count) files don't match): close what has it open (or restart), then run this again"
    return $false
  }
  Say "copied over: $To"
  return $true
}

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
           [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin -and $Uninstall) {
  # Installed apps' Uninstall starts this unelevated: Windows asks for an admin, for this same script (in Program
  # Files, where only admins can change it), in a window of its own; this one waits for it.
  Write-Host 'HW Blackbox: removing it needs admin rights. Windows asks for them now.'
  $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Uninstall')
  if ($RemoveData) { $a += '-RemoveData' }
  if ($Pause) { $a += '-Pause' }
  if ($Report) { $a += @('-Report', "`"$Report`"") }
  try { $p = Start-Process (Join-Path $Sys 'WindowsPowerShell\v1.0\powershell.exe') -Verb RunAs -Wait -PassThru -ArgumentList $a; exit $p.ExitCode }
  catch {
    Write-Host "HW Blackbox was not removed: Windows didn't get admin rights. Try again, and choose Yes when it asks."
    $script:failed += 'no admin rights'
    Wait-End
    exit 1
  }
}
$script:lines.Add("HW Blackbox $(if ($Uninstall) { 'uninstall' } else { 'install' }): $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), user $([Environment]::UserName), from $PSScriptRoot")
if (-not $admin) { Say 'NOT elevated: run this in an elevated PowerShell'; exit 1 }
if ($Report) { Start-Report $Report }
elseif (-not $Uninstall -and (Test-TrustedFolder $Data $SystemOwners) -and (Test-TrustedFolder (Join-Path $Data 'logs') $SystemOwners)) {
  Start-Report (Join-Path $Data 'logs\install.txt')         # (an update: the data folder is there already)
}
if (-not [Environment]::Is64BitOperatingSystem) { Say 'HW Blackbox needs 64-bit Windows'; exit 1 }

# ---------------------------------------------------------------------------------------------------------------------
if ($Uninstall) {
  # (out of the program's folder first: this script may be running from it, and a process's current folder can't be
  # removed. Set-Location only moves PowerShell's own idea of it; the process's is CurrentDirectory. PowerShell has
  # read the whole script already, so removing the file itself is fine.)
  Set-Location $Win
  [Environment]::CurrentDirectory = $Win
  Stop-HWBlackbox
  if (Get-Service -Name $Service -ErrorAction SilentlyContinue) { sc.exe delete $Service | Out-Null; Say 'removed the service' }
  if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false; Say 'removed the agent task'
  }
  if (Test-Path $StartMenu) { Remove-Item $StartMenu -Force; Say 'removed the Start menu shortcut' }
  if (Test-Path $AppsKey) { Remove-Item $AppsKey -Recurse -Force; Say 'removed it from Installed apps' }
  if (Test-Path $ToastKey) { Remove-Item $ToastKey -Recurse -Force; Say 'removed its notifications'' name' }
  foreach ($p in $Stage, $Old) { if (Get-OwnAttributes $p) { & cmd.exe /c rmdir /s /q "$p" } }
  if (Test-Path $Dest) {
    # (a moment for the processes just ended to let go of their files, then once more)
    $gone = $false
    foreach ($try in 1..3) {
      try { Remove-Item $Dest -Recurse -Force -ErrorAction Stop; $gone = $true; break }
      catch { $why = $_.Exception.Message; Start-Sleep -Seconds 2 }
    }
    if ($gone) { Say "removed $Dest" }
    else { Warn "$Dest couldn't all be removed ($why): delete what's left after a restart" }
  }
  if ($RemoveData -and (Get-OwnAttributes $Data)) {
    # (rmdir removes a link it meets without going into it; Windows PowerShell's Remove-Item -Recurse can follow one)
    if ((Get-OwnAttributes $Data) -band [IO.FileAttributes]::ReparsePoint) { & cmd.exe /c rmdir "$Data" }
    else { & cmd.exe /c rmdir /s /q "$Data" }
    Say "removed $Data"
  }
  elseif (Test-Path $Data) { Say "kept the data in $Data (its logs, reports and settings; delete the folder to remove them)" }
  Say $(if ($script:warned) { "DONE (uninstalled) WITH WARNINGS: $($script:warned -join '; ')" } else { 'DONE (uninstalled)' })
  Wait-End
  exit 0
}

# ---------------------------------------------------------------------------------------------------------------------
Say '== 1. Check the build'
foreach ($f in 'python\pythonw.exe', 'python\python312._pth', 'app\hwblackbox\__init__.py', 'app\lib\LibreHardwareMonitorLib.dll', 'MANIFEST.json') {
  if (-not (Test-Path (Join-Path $PSScriptRoot $f))) { Say "the build is incomplete: $f is missing (run tools\build.py)"; exit 1 }
}
$manifest = Get-Content (Join-Path $PSScriptRoot 'MANIFEST.json') -Raw | ConvertFrom-Json
Say "HW Blackbox $($manifest.version), built $($manifest.built), $($manifest.files) files"
if ($PSScriptRoot.TrimEnd('\') -ieq $Dest) { Say 'run the install from the built folder, not from the installed one'; exit 1 }
# the CPU and motherboard sensors need the PawnIO driver (LibreHardwareMonitor reads them through it)
$pawn = Get-PawnIO
$pawnHint = 'install the PawnIO driver (winget install namazso.PawnIO, or run Setup.exe again and answer yes), then restart the PC'
if ($pawn) { Say "PawnIO driver: $($pawn.State)" }
else {
  Say "the PawnIO driver isn't installed: without it there are no CPU or motherboard sensors (the CPU temperature and power, the rails)"
  $yes = if ($PawnIO -eq 'yes') { $true } elseif ($PawnIO -eq 'no') { $false } else {
    Read-YesNo 'Install PawnIO now? It is a signed driver, freeware by namazso (pawnio.eu), installed with winget'
  }
  if ($yes) { Install-PawnIO }
  elseif ($null -eq $yes) { Say '  (nobody to ask: left out)' }
  else { Say '  left out' }
  $pawn = Get-PawnIO
  if (-not $pawn) { Warn "the PawnIO driver isn't installed, so there will be no CPU or motherboard sensors (the rails, the CPU temperature): $pawnHint" }
  elseif ($pawn.State -ne 'Running') { Warn "the PawnIO driver is installed but $($pawn.State.ToLower()): restart the PC to start it" }
}

Say "== 2. Copy the program to $Stage and check it"
# Into a folder of its own in Program Files first (only admins can change it), and checked there, while whatever is
# installed keeps running: a damaged or changed copy is never put where the service runs it, as SYSTEM. Only the
# build's own files: anything else in the folder it came from is left out. (Until 1.1.0 the copy went straight over
# the installed program and was checked after; a bad copy stopped the install with the service pointing at it.)
$copied = Copy-Staged $PSScriptRoot $Stage $manifest
if (-not $copied) { exit 1 }
Say "copied and checked $copied files"

Say '== 3. Stop a running HW Blackbox (an update)'
Stop-HWBlackbox

Say "== 4. Put it in $Dest"
if (-not (Swap-Program $Stage $Dest $Old $manifest)) {
  # (the old program, as it was: started again, the service and this session's agent, so an update that couldn't go
  # in leaves the PC watched. Until 1.2.1 the agent waited for the next sign-in.)
  if (Get-Service -Name $Service -ErrorAction SilentlyContinue) {
    try { Start-Service -Name $Service; Say 'started the installed HW Blackbox again' } catch { Say "  starting the service: $($_.Exception.Message)" }
    $why = Start-Agent
    if ($why) { Say "  starting the agent: $why (it starts at the next sign-in)" }
  }
  exit 1
}

Say "== 5. The data folder $Data"
Initialize-DataFolder $Data
Start-Report (Join-Path $Data 'logs\install.txt')            # (a first install's report: from here, with what came before)
$initArgs = @('init', '--data-dir', $Data)
foreach ($s in $Set) { $initArgs += @('--set', $s) }
Run-Hwb $initArgs
if (-not (Test-Path (Join-Path $Data 'config.json'))) { Say 'no config.json: the settings could not be written'; exit 1 }

Say '== 6. The service'
$bin = '"{0}" -m hwblackbox service' -f $Py
$desc = 'HW Blackbox: every sensor and the voltage rails into crash-safe logs, the apps that close or crash, Windows'' records, the ports, and a report for every power-off. The dashboard: HW Blackbox in the Start menu.'
if (Get-Service -Name $Service -ErrorAction SilentlyContinue) {
  # (through WMI: sc.exe can't be handed a path in quotes from Windows PowerShell)
  $r = Get-CimInstance Win32_Service -Filter "Name='$Service'" |
       Invoke-CimMethod -MethodName Change -Arguments @{ PathName = $bin; StartMode = 'Automatic'; DisplayName = 'HW Blackbox' }
  if ($r.ReturnValue -ne 0) { Say "updating the service failed: $($r.ReturnValue)"; exit 1 }
} else {
  New-Service -Name $Service -BinaryPathName $bin -DisplayName 'HW Blackbox' -StartupType Automatic -Description $desc | Out-Null
}
Set-Service -Name $Service -Description $desc
# restart on failure: after 5 s, 30 s, then 2 min; the count resets after a day. Failure includes a stop with an error
# code (failureflag), which is how the service ends itself when a part of it is stuck.
sc.exe failure $Service reset= 86400 actions= restart/5000/restart/30000/restart/120000 | Out-Null
sc.exe failureflag $Service 1 | Out-Null
# time to write its last record when Windows shuts down (milliseconds)
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$Service" -Name PreshutdownTimeout -Value 15000 -Type DWord
$q = sc.exe qc $Service
Say ("registered: " + (($q | Select-String 'BINARY_PATH_NAME|START_TYPE|SERVICE_START_NAME') -join ' | ') -replace '\s+', ' ')

Say '== 7. The session agent: at every sign-in, as that user'
$users = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545')).Translate([Security.Principal.NTAccount]).Value
$action = New-ScheduledTaskAction -Execute $Py -Argument '-m hwblackbox agent' -WorkingDirectory (Join-Path $Dest 'app')
$trigger = New-ScheduledTaskTrigger -AtLogOn
$principal = New-ScheduledTaskPrincipal -GroupId $users -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
  -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances Parallel -Priority 4
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
  -Description 'HW Blackbox''s session agent: the screens, the app in front, sign-outs, and the dashboard.' -Force | Out-Null
Say "registered $TaskName (group $users)"

Say '== 8. The Start menu shortcut, Installed apps, and the notifications'' name'
$ws = New-Object -ComObject WScript.Shell
$lnk = $ws.CreateShortcut($StartMenu)
$lnk.TargetPath = $Py
$lnk.Arguments = '-m hwblackbox open'
$lnk.WorkingDirectory = Join-Path $Dest 'app'
$lnk.IconLocation = "$Sys\perfmon.exe,0"
$lnk.Description = 'HW Blackbox: the dashboard'
$lnk.Save()
Say "made $StartMenu"
# Settings -> Apps -> Installed apps: its Uninstall runs the installed copy of this script (which asks for an admin).
# Nice to have, so never a reason to stop: a failure here is a warning, and the install carries on to start it.
# (Not "$uninstall": PowerShell's names ignore case, and that's this script's -Uninstall switch. The first 1.0.11
# build stopped here, before starting the service.)
try {
  $ps = Join-Path $Sys 'WindowsPowerShell\v1.0\powershell.exe'
  $appsUninstall = "`"$ps`" -NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $Dest 'install.ps1')`" -Uninstall -Pause"
  New-Item -Path $AppsKey -Force | Out-Null
  $entry = [ordered]@{
    DisplayName = 'HW Blackbox'; DisplayVersion = [string]$manifest.version; Publisher = 'James Cupps'
    Comments = 'A hardware monitor and black box for Windows'; InstallLocation = $Dest
    DisplayIcon = "$Sys\perfmon.exe,0"; UninstallString = $appsUninstall
    URLInfoAbout = 'https://github.com/jamesccupps/HW-Blackbox'
    URLUpdateInfo = 'https://github.com/jamesccupps/HW-Blackbox/releases'
    HelpLink = 'https://github.com/jamesccupps/HW-Blackbox#readme'; InstallDate = (Get-Date -Format 'yyyyMMdd')
  }
  foreach ($k in $entry.Keys) { New-ItemProperty -Path $AppsKey -Name $k -Value $entry[$k] -PropertyType String -Force | Out-Null }
  foreach ($k in 'NoModify', 'NoRepair') { New-ItemProperty -Path $AppsKey -Name $k -Value 1 -PropertyType DWord -Force | Out-Null }
  New-ItemProperty -Path $AppsKey -Name EstimatedSize -PropertyType DWord -Force `
    -Value ([int]([long]$manifest.bytes / 1KB)) | Out-Null                      # (in KB)
  Say 'listed in Settings -> Apps -> Installed apps (its Uninstall removes HW Blackbox and keeps the data)'
} catch { Warn "listing it in Installed apps: $($_.Exception.Message) (Uninstall.cmd still removes it)" }
# Windows' notifications name the app they come from: registered here as "HW Blackbox", with its icon (else they'd
# say "Windows PowerShell", which shows them). Nice to have too: a warning if it fails.
try {
  New-Item -Path $ToastKey -Force | Out-Null
  New-ItemProperty -Path $ToastKey -Name DisplayName -Value 'HW Blackbox' -PropertyType String -Force | Out-Null
  New-ItemProperty -Path $ToastKey -Name IconUri -PropertyType String -Force `
    -Value (Join-Path $Dest 'app\hwblackbox\dashboard\icon.png') | Out-Null
  Say 'its notifications show as "HW Blackbox"'
} catch { Warn "naming its notifications: $($_.Exception.Message) (they show as Windows PowerShell's)" }

if ($NoStart) { Say 'DONE (not started: -NoStart)'; exit 0 }

Say '== 9. Start'
$t0 = Get-Date
try {
  Start-Service -Name $Service
  (Get-Service -Name $Service).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
  Say "service: $((Get-Service -Name $Service).Status)"
} catch { Fail "starting the service: $($_.Exception.Message)" }
# the agent, in this session (later sign-ins start it themselves)
$why = Start-Agent
if ($why) { Warn "starting the agent now: $why (it starts at the next sign-in)" }

Say '== 10. Check'
$status = Join-Path $Data 'state\status.json'
$deadline = (Get-Date).AddSeconds(90)
$st = $null
Say 'waiting for the service''s first readings (usually 10-40 seconds)'
do {
  Start-Sleep -Seconds 3
  if ((Test-Path $status) -and (Get-Item $status).LastWriteTime -gt $t0) {
    try { $st = Get-Content $status -Raw | ConvertFrom-Json } catch { $st = $null }
  }
} while (-not ($st -and $st.sensors -and $st.sensors.rows -gt 1) -and (Get-Date) -lt $deadline)
if (-not $st) { Fail 'the service wrote no status in 90 s' }
else {
  Say "service: state $($st.state), watching $(@($st.apps).Count) apps, problems: $(if ($st.problems) { ($st.problems) -join '; ' } else { 'none' })"
  if ($st.sensors) {
    Say "sensors: LibreHardwareMonitor $($st.sensors.lhm), NVML $($st.sensors.nvml), admin $($st.sensors.admin), $($st.sensors.sensors) sensors, rails $($st.sensors.rails_ok), CPU temperature $($st.sensors.cpu_temp_ok)"
    if (-not $st.sensors.admin) { Fail 'the sensors are not elevated' }
    # (a laptop, or a board whose chip can't be read: no rails to read, and no fault. Without the driver, step 1 has
    # said so already. Until 1.0.11 every laptop's install ended "DONE WITH PROBLEMS: no rail voltages".)
    if ($st.attributes.rails -eq 'none on this PC') { Say "rails: none on this PC ($($st.attributes.board_note))" }
    elseif (-not $st.sensors.rails_ok -and $pawn) { Fail 'no rail voltages (the board''s sensor chip didn''t answer)' }
  } else { Fail 'the sensors have not started' }
}
$hbFile = Get-ChildItem (Join-Path $Data 'sessions') -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'agent.json' } |
  Where-Object { (Test-Path -LiteralPath $_) -and -not ((Get-OwnAttributes $_) -band [IO.FileAttributes]::ReparsePoint) -and
                 (Get-Item -LiteralPath $_).LastWriteTime -gt $t0 } | Select-Object -First 1
$deadline = (Get-Date).AddSeconds(45)
if (-not $hbFile) { Say 'waiting for the session agent (up to 45 seconds)' }
while (-not $hbFile -and (Get-Date) -lt $deadline) {
  Start-Sleep -Seconds 3
  $hbFile = Get-ChildItem (Join-Path $Data 'sessions') -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'agent.json' } |
    Where-Object { (Test-Path -LiteralPath $_) -and -not ((Get-OwnAttributes $_) -band [IO.FileAttributes]::ReparsePoint) -and
                   (Get-Item -LiteralPath $_).LastWriteTime -gt $t0 } | Select-Object -First 1
}
$port = 0
if ($hbFile) {
  $hb = Get-Content -LiteralPath $hbFile -Raw | ConvertFrom-Json
  # (the user's own file: its port only as a number, never text in the URL; "80@example.org" would send this
  # elevated request elsewhere. The 2026-11-14 review's H6.)
  if (-not ([int]::TryParse([string]$hb.dashboard.port, [ref]$port) -and $port -gt 0 -and $port -lt 65536)) { $port = 0 }
  Say "agent: $($hb.user), session $($hb.session), dashboard port $(if ($port) { $port } else { '-' }) $($hb.dashboard.error)"
  if ($port) {
    try {
      $ping = Invoke-RestMethod "http://127.0.0.1:$port/api/ping" -TimeoutSec 5
      Say "dashboard answers: $($ping.app) $($ping.version)"
    } catch { Warn "the dashboard doesn't answer: $($_.Exception.Message)" }
  } else { Warn "the dashboard isn't serving: $($hb.dashboard.error)" }
} else { Warn 'no session agent heartbeat in 45 s (the service starts it within minutes, and every sign-in does)' }

$open = 'Open HW Blackbox from the Start menu' + $(if ($port) { " (or http://127.0.0.1:$port/ in a browser)." } else { '.' })
if ($script:failed) { Say "DONE WITH PROBLEMS: $($script:failed -join '; ')"; Say $open; exit 2 }
if ($script:warned) { Say "DONE WITH WARNINGS: $($script:warned -join '; ')"; Say $open; exit 0 }
Say "DONE. $open"
exit 0
