<#
.SYNOPSIS
  Atlas Kanıt Modülü için salt okunur kanıt toplayıcı (Windows PowerShell 5.1 ve üzeri).
.DESCRIPTION
  Hedef uygulamayı başlatmaz, durdurmaz, değiştirmez; paket yakalamaz ve ağa veri göndermez.
  Komut satırlarını, kullanıcı adını ve bilgisayar adını kaydetmez. Tek yazdığı dosya JSON çıktısıdır.
.EXAMPLE
  .\Collect-AtlasEvidence.ps1 -TargetDir 'C:\Program Files\Byte Software' -SampleMinutes 10
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$TargetDir,
  [string[]]$Targets = @('Byte Software.exe', 'main.exe', 'ByteLevelBot.dll'),
  [int]$DaysBack = 7,
  [ValidateRange(0, 720)][double]$SampleMinutes = 5,
  [ValidateRange(1, 60)][int]$IntervalSec = 2,
  [string]$OutFile = (Join-Path (Get-Location) ('atlas-kanit-{0:yyyyMMdd-HHmmss}.json' -f (Get-Date)))
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $TargetDir -PathType Container)) { throw "Klasör bulunamadı: $TargetDir" }
if (Test-Path -LiteralPath $OutFile) { throw "Çıktı dosyası zaten var, üzerine yazılmadı: $OutFile" }
$sep = [IO.Path]::DirectorySeparatorChar
$root = (Resolve-Path -LiteralPath $TargetDir).ProviderPath.TrimEnd($sep) + $sep
$since = (Get-Date).AddDays(-$DaysBack)
$events = New-Object System.Collections.ArrayList
$network = New-Object System.Collections.ArrayList
$sources = New-Object System.Collections.ArrayList
$ignoreCase = [StringComparison]::OrdinalIgnoreCase

$admin = $false
try { $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { Write-Verbose 'Yetki düzeyi okunamadı.' }

function Get-Leaf([string]$p) { if ($p) { ($p -split '[\\/]')[-1] } else { '' } }
function Hide-User([string]$p) {
  if ($p -and $env:USERPROFILE -and $p.StartsWith($env:USERPROFILE, $ignoreCase)) { return '%USERPROFILE%' + $p.Substring($env:USERPROFILE.Length) }
  return $p
}
# 'path': yol hedef klasörde. 'name': yol bilinmiyor, yalnızca ad eşleşti. $null: ilgisiz.
function Get-Match([string]$p) {
  if (-not $p) { return $null }
  if ($p.StartsWith($root, $ignoreCase)) { return 'path' }
  if (($p -notmatch '[\\/]') -and ($Targets -contains $p)) { return 'name' }
  return $null
}
function ConvertTo-Utc($d) { ([datetime]$d).ToUniversalTime().ToString('o') }
function ConvertTo-Pid([string]$v) {
  if (-not $v) { return $null }
  try { if ($v -match '^0x') { [Convert]::ToInt32($v.Substring(2), 16) } else { [int]$v } } catch { $null }
}
# Application günlüğünde kimlik önek olmadan onaltılık yazılır.
function ConvertFrom-Hex([string]$v) { if ($v -match '^(0x)?[0-9a-fA-F]+$') { [Convert]::ToInt64(($v -replace '^0x', ''), 16) } else { $null } }
function Add-Source($name, $status, $count, $detail) { [void]$sources.Add([ordered]@{ name = $name; status = $status; count = $count; detail = $detail }) }
function Add-Event($h) { [void]$events.Add($h) }

function Read-Log([string]$Label, [hashtable]$Filter, [string]$EmptyHint, [scriptblock]$Each) {
  $before = $events.Count + $network.Count
  $seen = 0
  try {
    Get-WinEvent -FilterHashtable $Filter -ErrorAction Stop | ForEach-Object {
      $seen++
      $x = [xml]$_.ToXml()
      $named = @{}; $list = @()
      foreach ($d in @($x.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']"))) {
        $list += $d.InnerText
        if ($d.GetAttribute('Name')) { $named[$d.GetAttribute('Name')] = $d.InnerText }
      }
      $time = $x.SelectSingleNode("//*[local-name()='TimeCreated']").GetAttribute('SystemTime')
      & $Each ([int]$_.Id) $time ([string]$_.RecordId) $named $list
    }
    $hit = $events.Count + $network.Count - $before
    if ($hit) { Add-Source $Label 'ok' $hit "$seen kayıt tarandı." }
    else { Add-Source $Label 'empty' 0 "$seen kayıt tarandı, hedefe ait kayıt yok. $EmptyHint" }
  } catch {
    $id = $_.FullyQualifiedErrorId; $msg = $_.Exception.Message
    if ($Filter.LogName -eq 'Security' -and -not $admin) { Add-Source $Label 'denied' 0 'Yönetici olarak çalıştırın.' }
    elseif ($id -like 'NoMatchingEventsFound*') { Add-Source $Label 'empty' 0 $EmptyHint }
    elseif ($id -like 'NoMatchingLogsFound*' -or $id -like 'NoMatchingProvidersFound*') { Add-Source $Label 'missing' 0 $EmptyHint }
    elseif ($_.Exception -is [UnauthorizedAccessException]) { Add-Source $Label 'denied' 0 'Yönetici olarak çalıştırın.' }
    else { Add-Source $Label 'error' 0 $msg }
  }
}

# --- Dosyalar ---
$files = @(); $pdb = @()
foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue)) {
  if ($f.Extension -eq '.pdb') { $pdb += (Hide-User $f.FullName) }
  if ($Targets -notcontains $f.Name) { continue }
  $sig = $null; $hash = ''
  try { $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName } catch { Write-Warning "İmza okunamadı: $($f.Name)" }
  try { $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash } catch { Write-Warning "Özet alınamadı: $($f.Name)" }
  $signer = ''; if ($sig -and $sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject }
  $status = ''; if ($sig) { $status = [string]$sig.Status }
  $files += [ordered]@{
    name = $f.Name; path = (Hide-User $f.FullName); size = $f.Length; sha256 = $hash
    version = $f.VersionInfo.FileVersion; product = $f.VersionInfo.ProductName; company = $f.VersionInfo.CompanyName
    signature = $status; signer = $signer
  }
}
$fileState = 'ok'; if (-not $files.Count) { $fileState = 'empty' }
Add-Source 'Dosya sistemi' $fileState $files.Count 'Hedef adlar klasörde özyinelemeli arandı.'

# --- Mevcut olay kayıtları ---
Read-Log 'Application günlüğü (1000/1002/1026)' @{ LogName = 'Application'; Id = 1000, 1002, 1026; StartTime = $since } 'Bu dönemde çökme kaydı olmayabilir.' {
  param($id, $time, $rec, $n, $l)
  if ($id -eq 1026) {
    $m = [regex]::Match(($l -join "`n"), '(?m)^Application:\s*(.+?)\s*$')
    if ($m.Success -and (Get-Match $m.Groups[1].Value)) {
      Add-Event ([ordered]@{ time = $time; kind = 'dotnet-error'; process = $m.Groups[1].Value; pid = $null; source = 'Application/1026'; recordId = $rec; match = 'name' })
    }
    return
  }
  if ($id -eq 1000) { $pi = 8; $si = 9; $xi = 10; $kind = 'crash' } else { $pi = 2; $si = 3; $xi = 5; $kind = 'hang' }
  if ($l.Count -le $si) { return }
  $path = $l[0]; if ($l.Count -gt $xi -and $l[$xi]) { $path = $l[$xi] }
  $match = Get-Match $path
  if (-not $match) { return }
  $procId = ConvertFrom-Hex $l[$pi]; $detail = ''
  if ($id -eq 1000) { $detail = "Hatalı modül: $($l[3]); özel durum: $($l[6])" }
  $ft = ConvertFrom-Hex $l[$si]
  if ($ft) {
    Add-Event ([ordered]@{ time = [datetime]::FromFileTimeUtc($ft).ToString('o'); kind = 'start'; process = $l[0]; pid = $procId; source = "Application/$id başlangıç alanı"; recordId = $rec; match = $match })
  }
  Add-Event ([ordered]@{ time = $time; kind = $kind; process = $l[0]; pid = $procId; source = "Application/$id"; recordId = $rec; match = $match; detail = $detail })
}

Read-Log 'Security günlüğü (4688/4689)' @{ LogName = 'Security'; Id = 4688, 4689; StartTime = $since } 'Süreç oluşturma denetimi kapalı olabilir.' {
  param($id, $time, $rec, $n, $l)
  if ($id -eq 4688) {
    $match = Get-Match $n['NewProcessName']; if (-not $match) { return }
    Add-Event ([ordered]@{ time = $time; kind = 'start'; process = (Get-Leaf $n['NewProcessName']); pid = (ConvertTo-Pid $n['NewProcessId']); parent = (Get-Leaf $n['ParentProcessName']); parentPid = (ConvertTo-Pid $n['ProcessId']); source = 'Security/4688'; recordId = $rec; match = $match })
  } else {
    $match = Get-Match $n['ProcessName']; if (-not $match) { return }
    Add-Event ([ordered]@{ time = $time; kind = 'stop'; process = (Get-Leaf $n['ProcessName']); pid = (ConvertTo-Pid $n['ProcessId']); source = 'Security/4689'; recordId = $rec; match = $match })
  }
}

Read-Log 'Sysmon (1/3/5/7)' @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1, 3, 5, 7; StartTime = $since } 'Sysmon kurulu değil veya ilgili olaylar kapalı.' {
  param($id, $time, $rec, $n, $l)
  $match = Get-Match $n['Image']; if (-not $match) { return }
  $name = Get-Leaf $n['Image']; $procId = ConvertTo-Pid $n['ProcessId']
  if ($id -eq 1) { Add-Event ([ordered]@{ time = $time; kind = 'start'; process = $name; pid = $procId; parent = (Get-Leaf $n['ParentImage']); parentPid = (ConvertTo-Pid $n['ParentProcessId']); source = 'Sysmon/1'; recordId = $rec; match = $match }) }
  elseif ($id -eq 5) { Add-Event ([ordered]@{ time = $time; kind = 'stop'; process = $name; pid = $procId; source = 'Sysmon/5'; recordId = $rec; match = $match }) }
  elseif ($id -eq 7) { Add-Event ([ordered]@{ time = $time; kind = 'load'; process = $name; pid = $procId; module = (Get-Leaf $n['ImageLoaded']); inTarget = ((Get-Match $n['ImageLoaded']) -eq 'path'); source = 'Sysmon/7'; recordId = $rec; match = $match }) }
  elseif ($id -eq 3 -and $n['Initiated'] -ne 'false') { [void]$network.Add([ordered]@{ firstSeen = $time; lastSeen = $time; process = $name; pid = $procId; proto = ([string]$n['Protocol']).ToUpperInvariant(); remote = $n['DestinationIp']; port = (ConvertTo-Pid $n['DestinationPort']); localPort = (ConvertTo-Pid $n['SourcePort']); hostHint = $n['DestinationHostname']; bytesOut = $null; bytesIn = $null; source = 'Sysmon/3'; recordId = $rec; match = $match }) }
}

Read-Log 'Defender günlüğü (1116/1117)' @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117; StartTime = $since } 'Bu dönemde algılama kaydı olmayabilir.' {
  param($id, $time, $rec, $n, $l)
  $p = [string]$n['Path']
  if ($p.IndexOf($root, $ignoreCase) -lt 0) { return }
  Add-Event ([ordered]@{ time = $time; kind = 'defender'; process = (Get-Leaf $p); pid = $null; source = "Defender/$id"; recordId = $rec; match = 'path'; detail = [string]$n['Threat Name'] })
}

# --- Canlı örnekleme ---
$live = @{}; $conns = @{}; $samples = 0; $sampleError = ''; $netError = ''; $modError = 0
$end = (Get-Date).AddMinutes($SampleMinutes)
Write-Host "Örnekleme: $SampleMinutes dakika. Uygulamayı normal biçimde kullanabilirsiniz."
while ($SampleMinutes -gt 0) {
  try {
    $all = @(Get-CimInstance Win32_Process -ErrorAction Stop)
    $byId = @{}; foreach ($p in $all) { $byId[[int]$p.ProcessId] = $p }
    $now = Get-Date; $samples++
    foreach ($p in $all) {
      $match = Get-Match $p.ExecutablePath
      if (-not $match -and -not $p.ExecutablePath) { $match = Get-Match $p.Name }
      if (-not $match) { continue }
      $key = "$($p.ProcessId)|$(ConvertTo-Utc $p.CreationDate)"
      if ($live.ContainsKey($key)) { continue }
      $live[$key] = @{ name = $p.Name; pid = [int]$p.ProcessId; match = $match; stopped = $false }
      # PID yeniden kullanılmış olabilir: üst süreç ancak alt süreçten önce başladıysa kabul edilir.
      $parent = ''; $pp = $byId[[int]$p.ParentProcessId]
      if ($pp -and $pp.CreationDate -and $pp.CreationDate -le $p.CreationDate) { $parent = $pp.Name }
      Add-Event ([ordered]@{ time = (ConvertTo-Utc $p.CreationDate); kind = 'start'; process = $p.Name; pid = [int]$p.ProcessId; parent = $parent; parentPid = [int]$p.ParentProcessId; source = 'Win32_Process'; recordId = ''; match = $match })
    }
    foreach ($key in @($live.Keys)) {
      $v = $live[$key]; if ($v.stopped) { continue }
      $cur = $byId[$v.pid]
      if (-not $cur -or "$($v.pid)|$(ConvertTo-Utc $cur.CreationDate)" -ne $key) {
        $v.stopped = $true
        Add-Event ([ordered]@{ time = (ConvertTo-Utc $now); kind = 'stop'; process = $v.name; pid = $v.pid; source = 'Örnekleme (süreç kayboldu)'; recordId = ''; match = $v.match; tolSec = $IntervalSec })
        continue
      }
      if (-not $v.ContainsKey('mods')) { $v.mods = @{} }
      try {
        foreach ($m in @((Get-Process -Id $v.pid -ErrorAction Stop).Modules)) {
          if (-not $m -or $v.mods.ContainsKey($m.FileName)) { continue }
          $v.mods[$m.FileName] = 1
          if ((Get-Match $m.FileName) -eq 'path' -and $m.ModuleName -ne $v.name) {
            Add-Event ([ordered]@{ time = (ConvertTo-Utc $now); kind = 'load'; process = $v.name; pid = $v.pid; module = $m.ModuleName; inTarget = $true; source = 'Süreç modül listesi'; recordId = ''; match = $v.match; tolSec = $IntervalSec })
          }
        }
      } catch { $modError++ }
      try {
        foreach ($c in @(Get-NetTCPConnection -OwningProcess $v.pid -ErrorAction SilentlyContinue)) {
          if (-not $c -or [string]$c.State -in 'Listen', 'Bound' -or -not $c.RemotePort) { continue }
          $ck = "$key|$($c.LocalPort)|$($c.RemoteAddress)|$($c.RemotePort)"
          if ($conns.ContainsKey($ck)) { $conns[$ck].lastSeen = ConvertTo-Utc $now }
          else { $conns[$ck] = [ordered]@{ firstSeen = (ConvertTo-Utc $now); lastSeen = (ConvertTo-Utc $now); process = $v.name; pid = $v.pid; proto = 'TCP'; remote = [string]$c.RemoteAddress; port = [int]$c.RemotePort; localPort = [int]$c.LocalPort; hostHint = ''; bytesOut = $null; bytesIn = $null; source = 'TCP tablosu örneklemesi'; recordId = ''; match = $v.match } }
        }
      } catch { $netError = $_.Exception.Message }
    }
  } catch { $sampleError = $_.Exception.Message; break }
  if ((Get-Date) -ge $end) { break }
  Start-Sleep -Seconds $IntervalSec
}
# DNS önbelleği bilgisayar geneline aittir; yalnızca görülen adreslere ad ipucu olarak eklenir.
if ($conns.Count) {
  $names = @{}
  try { foreach ($d in @(Get-DnsClientCache -ErrorAction Stop)) { if ($d.Data) { $names[[string]$d.Data] = [string]$d.Entry } } } catch { Write-Warning 'DNS önbelleği okunamadı.' }
  foreach ($c in $conns.Values) { if ($names.ContainsKey($c.remote)) { $c.hostHint = $names[$c.remote] }; [void]$network.Add($c) }
}
if ($SampleMinutes -le 0) { Add-Source 'Canlı örnekleme' 'empty' 0 'SampleMinutes 0 verildi.' }
elseif ($sampleError) { Add-Source 'Canlı örnekleme' 'error' $live.Count $sampleError }
elseif (-not $live.Count) { Add-Source 'Canlı örnekleme' 'empty' 0 "$samples örnekte uygulama çalışmıyordu." }
else {
  Add-Source 'Canlı örnekleme' 'ok' $live.Count "$samples örnek, $IntervalSec sn aralık. Aralıktan kısa bağlantılar kaçabilir; UDP kapsam dışı."
  if ($modError) { Add-Source 'Süreç modül listesi' 'denied' 0 "$modError okuma başarısız. Yönetici olarak ve 64 bit PowerShell ile deneyin." }
  if ($netError) { Add-Source 'TCP tablosu' 'error' 0 $netError }
}

$result = [ordered]@{
  schema = 'atlas-evidence/1'; collectedAt = (ConvertTo-Utc (Get-Date)); since = (ConvertTo-Utc $since); sampleMinutes = $SampleMinutes; admin = $admin
  targets = @($Targets); sources = @($sources); files = @($files); pdbFiles = @($pdb); events = @($events); network = @($network)
}
[IO.File]::WriteAllText($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile), ($result | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding $false))
Write-Host "Kanıt dosyası: $OutFile"
$sources | ForEach-Object { '{0,-40} {1,-8} {2}' -f $_.name, $_.status, $_.detail } | Write-Host
