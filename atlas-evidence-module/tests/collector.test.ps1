# Windows komutlarını taklit ederek toplayıcıyı uçtan uca dener. Gerçek Windows testi değildir.
$ErrorActionPreference = 'Stop'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('atlas-' + [guid]::NewGuid()); $app = Join-Path $tmp 'App'
New-Item -ItemType Directory $app | Out-Null
'x' | Set-Content (Join-Path $app 'main.exe'); 'y' | Set-Content (Join-Path $app 'ByteLevelBot.dll')
$global:app = $app + [IO.Path]::DirectorySeparatorChar; $global:tick = 0
$global:born = (Get-Date).AddMinutes(-3)
function global:Get-AuthenticodeSignature { param($LiteralPath) [pscustomobject]@{ Status = 'NotSigned'; SignerCertificate = $null } }
function global:Rec($id, $data) {
  $d = ($data.GetEnumerator() | ForEach-Object { $n = if ($_.Key -match '^\d+$') { '' } else { " Name='$($_.Key)'" }; "<Data$n>$([Security.SecurityElement]::Escape($_.Value))</Data>" }) -join ''
  $o = [pscustomobject]@{ Id = $id; RecordId = 77; X = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><TimeCreated SystemTime='2026-01-01T10:00:00.1234567Z'/></System><EventData>$d</EventData></Event>" }
  $o | Add-Member ScriptMethod ToXml { $this.X } -PassThru
}
function global:Get-WinEvent {
  [CmdletBinding()]param($FilterHashtable)
  switch -Wildcard ($FilterHashtable.LogName) {
    'Application' {
      $ft = [datetime]::Parse('2026-01-01T09:00:00Z').ToUniversalTime().ToFileTimeUtc().ToString('x')
      Rec 1000 ([ordered]@{ '0' = 'main.exe'; '1' = '1'; '2' = 'a'; '3' = 'ntdll.dll'; '4' = '1'; '5' = 'a'; '6' = 'c0000005'; '7' = '1'; '8' = '10'; '9' = $ft; '10' = "$($global:app)main.exe"; '11' = 'z' })
      Rec 1000 ([ordered]@{ '0' = 'main.exe'; '1' = '1'; '2' = 'a'; '3' = 'q'; '4' = '1'; '5' = 'a'; '6' = 'c'; '7' = '1'; '8' = '11'; '9' = $ft; '10' = 'C:\Baska\main.exe'; '11' = 'z' })
    }
    'Security' { throw [UnauthorizedAccessException]'yok' }
    '*Sysmon*' {
      Rec 3 ([ordered]@{ Image = "$($global:app)main.exe"; ProcessId = '16'; Protocol = 'tcp'; Initiated = 'true'; DestinationIp = '203.0.113.5'; DestinationPort = '443'; DestinationHostname = '' })
    }
    default { $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new([Exception]'yok', 'NoMatchingEventsFound', 'ObjectNotFound', $null)) }
  }
}
function global:Get-CimInstance {
  [CmdletBinding()]param($ClassName)
  $global:tick++
  [pscustomobject]@{ ProcessId = 5; ParentProcessId = 1; Name = 'explorer.exe'; ExecutablePath = 'C:\Windows\explorer.exe'; CreationDate = $global:born.AddMinutes(-9) }
  if ($global:tick -lt 3) { [pscustomobject]@{ ProcessId = 900; ParentProcessId = 5; Name = 'main.exe'; ExecutablePath = "$($global:app)main.exe"; CreationDate = $global:born } }
}
function global:Get-Process { [CmdletBinding()]param($Id) [pscustomobject]@{ Modules = @([pscustomobject]@{ ModuleName = 'ByteLevelBot.dll'; FileName = "$($global:app)ByteLevelBot.dll" }) } }
function global:Get-NetTCPConnection { [CmdletBinding()]param($OwningProcess) [pscustomobject]@{ State = 'Established'; LocalPort = 5000; RemoteAddress = '203.0.113.9'; RemotePort = 443 } }
function global:Get-DnsClientCache { [CmdletBinding()]param() [pscustomobject]@{ Data = '203.0.113.9'; Entry = 'api.example.com' } }

$out = if ($env:ATLAS_TEST_OUT) { $env:ATLAS_TEST_OUT } else { Join-Path $tmp 'o.json' }
& (Join-Path $PSScriptRoot '../collector/Collect-AtlasEvidence.ps1') -TargetDir $app -OutFile $out -SampleMinutes 0.08 -IntervalSec 1
$j = Get-Content $out -Raw | ConvertFrom-Json -DateKind String
$fail = 0
function Check($n, $c) { if ($c) { "ok   $n" } else { $script:fail++; "HATA $n" } }
Check 'çökme yalnızca hedef klasörden alındı' (@($j.events | Where-Object kind -eq 'crash').Count -eq 1)
Check 'çökme PID onaltılık çözüldü' (($j.events | Where-Object kind -eq 'crash').pid -eq 16)
Check 'çökme kaydından başlangıç zamanı' (@($j.events | Where-Object { $_.source -like 'Application/1000 b*' -and $_.time -like '2026-01-01T09:00*' }).Count -eq 1)
Check 'yetki hatası denied' (($j.sources | Where-Object name -like 'Security*').status -eq 'denied')
Check 'kayıt yoksa empty' (($j.sources | Where-Object name -like 'Defender*').status -eq 'empty')
Check 'canlı süreç, üst süreç' (@($j.events | Where-Object { $_.pid -eq 900 -and $_.kind -eq 'start' -and $_.parent -eq 'explorer.exe' }).Count -eq 1)
Check 'kapanma gözlendi' (@($j.events | Where-Object { $_.pid -eq 900 -and $_.kind -eq 'stop' }).Count -eq 1)
Check 'modül bir kez yazıldı' (@($j.events | Where-Object kind -eq 'load').Count -eq 1)
Check 'bağlantı bir kez, ad ipucuyla' (@($j.network | Where-Object { $_.remote -eq '203.0.113.9' -and $_.hostHint -eq 'api.example.com' }).Count -eq 1)
Check 'bayt uydurulmadı' (@($j.network | Where-Object { $null -ne $_.bytesOut }).Count -eq 0)
Check 'dosya özeti ve eksik hedef' ($j.files.Count -eq 2 -and $j.files[0].sha256.Length -eq 64)
$again = $false; try { & (Join-Path $PSScriptRoot '../collector/Collect-AtlasEvidence.ps1') -TargetDir $app -OutFile $out -SampleMinutes 0 } catch { $again = $true }
Check 'var olan dosyanın üzerine yazılmaz' $again
Remove-Item -Recurse -Force $tmp
exit $fail
