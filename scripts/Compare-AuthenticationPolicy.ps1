[CmdletBinding()]
param([string]$Directory = 'C:\SecurityLab\Reports', [switch]$SelfTest)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-Change([string]$Old, [string]$New) {
    switch ("$Old/$New") {
        'FAIL/PASS' { return 'Remediated' }
        'PASS/FAIL' { return 'Regression' }
        'PASS/PASS' { return 'StablePASS' }
        'FAIL/FAIL' { return 'StillFAIL' }
        default { return 'Review' }
    }
}
function Get-ControlMap([object[]]$Rows, [string]$Label) {
    $map = @{}
    foreach ($r in $Rows) {
        foreach ($field in 'Hostname','ControlID','Control','Current','Expected','Status','Method') {
            if ($r.PSObject.Properties.Name -notcontains $field -or
                [string]::IsNullOrWhiteSpace([string]$r.$field)) {
                throw "$Label - missing field or empty value: $field"
            }
        }
        $id = $r.ControlID
        if ($r.Hostname -ne 'FIN-PC01') { throw "$Label - unexpected endpoint" }
        if ($id -notmatch '^1\.(1\.[1-7]|2\.[1-4])$') { throw "$Label - unexpected ID $id" }
        if ($map.ContainsKey($id)) { throw "$Label - duplicate ID $id" }
        if ($r.Status -notin 'PASS','FAIL','PENDING','ERROR') { throw "$Label - invalid status $id" }
        $map[$id] = $r
    }
    if ($map.Count -ne 11) { throw "$Label - expected 11 distinct controls, got $($map.Count)" }
    return $map
}

if ($SelfTest) {
    $cases = @{'FAIL/PASS'='Remediated';'PASS/FAIL'='Regression';'PASS/PASS'='StablePASS';
        'FAIL/FAIL'='StillFAIL';'ERROR/PASS'='Review';'PASS/PENDING'='Review'}
    foreach ($key in $cases.Keys) {
        $pair = $key.Split('/')
        if ((Get-Change $pair[0] $pair[1]) -ne $cases[$key]) { throw "Failed: $key" }
    }
    $fake = [pscustomobject]@{Hostname='FIN-PC01';ControlID='1.1.1';Control='Test';
        Current='0';Expected='24';Status='FAIL';Method='Test'}
    foreach ($count in 1,2) {
        $reason = if ($count -eq 1) { 'expected 11' } else { 'duplicate ID' }
        try {
            $null = Get-ControlMap -Rows (@($fake) * $count) -Label 'Test'
            throw 'Invalid sample accepted'
        } catch {
            if ($_.Exception.Message -notlike "*$reason*") { throw }
        }
    }
    Write-Host 'Self-test PASS: 6 transitions, missing controls, duplicate ID. No files written.'
    return
}

$stamps = '20261230_223424_190','20261230_224803_399','20261230_225126_830'
$maps = foreach ($stamp in $stamps) {
    $file = Join-Path $Directory "FIN-PC01_Authentication_$stamp.csv"
    $rows = @(Import-Csv -LiteralPath $file -Encoding UTF8)
    Get-ControlMap -Rows $rows -Label $stamp
}
$result = foreach ($id in ($maps[0].Keys | Sort-Object)) {
    $a = $maps[0][$id]
    $b = $maps[1][$id]
    $c = $maps[2][$id]
    foreach ($field in 'Control','Expected','Method') {
        if ($a.$field -ne $b.$field -or $a.$field -ne $c.$field) { throw "$id - different $field" }
    }
    [pscustomobject]@{
        ID=$id
        Control=$a.Control
        Before=$a.Current
        After1=$b.Current
        After2=$c.Current
        Step1=(Get-Change $a.Status $b.Status)
        Step2=(Get-Change $b.Status $c.Status)
        Overall=(Get-Change $a.Status $c.Status)
        InitialStatus=$a.Status
        InterimStatus=$b.Status
        FinalStatus=$c.Status
        Expected=$a.Expected
        Method=$a.Method
        Hostname=$a.Hostname
        Inputs=($stamps -join ' | ')
    }
}
$out = Join-Path $Directory ("FIN-PC01_AuthComparison_{0}.csv" -f (Get-Date -Format 'yyyyMMdd_HHmmss_fff'))
$result | Export-Csv -LiteralPath $out -NoTypeInformation -Encoding UTF8 -NoClobber
Write-Host 'FIN-PC01 | CIS 1.1 + 1.2 | 2026-12-30 | 22:34 -> 22:48 -> 22:51'
$result | Format-Table ID,Before,After1,After2,Overall -AutoSize
$summary = foreach ($stage in 'Step1','Step2','Overall') {
    [pscustomobject]@{
        Stage=$stage
        Remediated=@($result | Where-Object { $_.$stage -eq 'Remediated' }).Count
        StablePASS=@($result | Where-Object { $_.$stage -eq 'StablePASS' }).Count
        StillFAIL=@($result | Where-Object { $_.$stage -eq 'StillFAIL' }).Count
        Regression=@($result | Where-Object { $_.$stage -eq 'Regression' }).Count
        Review=@($result | Where-Object { $_.$stage -eq 'Review' }).Count
    }
}
$summary | Format-Table -AutoSize
Write-Host "CSV: $out"
