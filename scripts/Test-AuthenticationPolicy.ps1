[CmdletBinding()]
param(
    [ValidateSet('Enabled','Disabled','Pending')]
    [string]$Manual123 = 'Pending',
    [string]$ReportDirectory = 'C:\SecurityLab\Reports'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell.' }
$time = Get-Date
$base = $env:COMPUTERNAME + '_Authentication_' + $time.ToString('yyyyMMdd_HHmmss_fff')
New-Item -ItemType Directory -Path $ReportDirectory -Force | Out-Null
$csv = Join-Path $ReportDirectory ($base + '.csv')
$inf = Join-Path $ReportDirectory ($base + '.inf')
if ((Test-Path $inf) -or (Test-Path $csv)) { throw 'Report name already exists.' }
& secedit.exe /export /cfg $inf /areas SECURITYPOLICY /quiet
if ($LASTEXITCODE -ne 0 -or !(Test-Path $inf)) { throw 'Security policy export failed.' }
$policy = @{}
$inside = $false
foreach ($line in Get-Content -LiteralPath $inf) {
    if ($line -match '^\s*\[(.+?)\]') {
        $inside = $Matches[1] -eq 'System Access'
    } elseif ($inside -and $line -match '^\s*(\w+)\s*=\s*(.*?)\s*$') {
        $policy[$Matches[1]] = $Matches[2]
    }
}
if (!$policy.Count) { throw 'Missing or empty System Access section.' }

function Test-Setting($id, $name, $expected, [scriptblock]$check) {
    $method = 'secedit'
    $state = 'ERROR'
    $value = 'Unknown'
    $note = ''
    try {
        if ($id -eq '1.1.6') {
            $method = 'Registry'
            $key = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SAM'
            if ($key.GetValueNames() -notcontains $name) {
                $value = 'Not Configured'
                $state = 'FAIL'
                $note = 'Registry value absent'
            } elseif ($key.GetValueKind($name).ToString() -ne 'DWord') {
                $value = $key.GetValueKind($name).ToString()
                $state = 'FAIL'
                $note = 'Expected REG_DWORD'
            } else {
                $value = $key.GetValue($name)
                if ($null -eq $value) { throw 'Registry read failed' }
                $state = if (& $check $value) { 'PASS' } else { 'FAIL' }
            }
        } elseif ($id -eq '1.2.3') {
            $method = 'Manual (secpol.msc)'
            $value = $Manual123
            $state = switch ($Manual123) {
                'Pending'  { 'PENDING' }
                'Enabled'  { 'PASS' }
                'Disabled' { 'FAIL' }
            }
            if ($policy.ContainsKey($name)) {
                $note = "INF: $($policy[$name])"
                if ($Manual123 -ne 'Pending' -and $policy[$name] -ne [string][int]($Manual123 -eq 'Enabled')) {
                    throw 'Manual observation conflicts with export. Review again.'
                }
            }
        } else {
            if (!$policy.ContainsKey($name)) { throw 'Missing INF field' }
            if ($policy[$name] -notmatch '^-?\d+$') { throw 'Invalid INF field' }
            $value = [int]$policy[$name]
            $state = if (& $check $value) { 'PASS' } else { 'FAIL' }
        }
    } catch {
        $state = 'ERROR'
        $note = $_.Exception.Message
    }
    [pscustomobject]@{
        ControlID=$id
        Control=$name
        Current=$value
        Expected=$expected
        Status=$state
        Method=$method
        Detail=$note
        Hostname=$env:COMPUTERNAME
        Timestamp=$time.ToString('o')
        PolicyExport=[IO.Path]::GetFileName($inf)
    }
}
$rows = @(
    Test-Setting '1.1.1' PasswordHistorySize '>=24' { $args[0] -ge 24 }
    Test-Setting '1.1.2' MaximumPasswordAge '1..365' { $args[0] -in (1..365) }
    Test-Setting '1.1.3' MinimumPasswordAge '>=1' { $args[0] -ge 1 }
    Test-Setting '1.1.4' MinimumPasswordLength '>=14' { $args[0] -ge 14 }
    Test-Setting '1.1.5' PasswordComplexity '1' { $args[0] -eq 1 }
    Test-Setting '1.1.6' RelaxMinimumPasswordLengthLimits 'DWORD 1' { $args[0] -eq 1 }
    Test-Setting '1.1.7' ClearTextPassword '0' { $args[0] -eq 0 }
    Test-Setting '1.2.1' LockoutDuration '>=15' { $args[0] -ge 15 }
    Test-Setting '1.2.2' LockoutBadCount '1..5' { $args[0] -in (1..5) }
    Test-Setting '1.2.3' AllowAdministratorLockout 'Enabled' $null
    Test-Setting '1.2.4' ResetLockoutCount '>=15' { $args[0] -ge 15 }
)
$rows | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8 -NoClobber
$pass = @($rows | Where-Object Status -eq 'PASS').Count
$fail = @($rows | Where-Object Status -eq 'FAIL').Count
$pending = @($rows | Where-Object Status -eq 'PENDING').Count
$errCount = @($rows | Where-Object Status -eq 'ERROR').Count
$n = $pass + $fail
$percent = if ($n) { [math]::Round(100*$pass/$n,2) } else { 'N/A' }
Write-Host "CIS Windows 11 Stand-alone v5.0.1 | 1.1 + 1.2 | $env:COMPUTERNAME | $time"
$rows | Format-Table ControlID,Control,Current,Expected,Status -AutoSize -Wrap
Write-Host "PASS $pass | FAIL $fail | ERROR $errCount | PENDING $pending"
Write-Host "Coverage $n/$($rows.Count) | Compliance (%) $percent | Manual 1.2.3 $Manual123"
Write-Host "CSV: $csv"
$rows | Where-Object Status -eq 'ERROR' | Format-List ControlID,Detail
