function Test-FirewallControl {
    param(
        [Parameter(Mandatory)]
        [string]$ControlID,

        [Parameter(Mandatory)]
        [ValidateSet('Public','Private','Domain')]
        [string]$Profile,

        [Parameter(Mandatory)]
        [ValidateSet('Enabled','LogBlocked')]
        [string]$Property,

        [Parameter(Mandatory)]
        [ValidateSet('True','False')]
        [string]$ExpectedValue,

        [Parameter(Mandatory)]
        [string]$RiskID
    )

    try {
        $firewall = Get-NetFirewallProfile `
            -Name $Profile `
            -PolicyStore ActiveStore `
            -ErrorAction Stop

        $CurrentValue = [string]$firewall.$Property

        if ($CurrentValue -notin @('True','False')) {
            $Status = 'ERROR'
        }
        elseif ($CurrentValue -eq $ExpectedValue) {
            $Status = 'PASS'
        }
        else {
            $Status = 'FAIL'
        }
    }
    catch {
        $CurrentValue = $_.Exception.Message
        $Status = 'ERROR'
    }

    [PSCustomObject]@{
        ControlID     = $ControlID
        Category      = 'Windows Firewall'
        Profile       = $Profile
        Control       = $Property
        CurrentValue  = $CurrentValue
        ExpectedValue = $ExpectedValue
        Status        = $Status
        RiskID        = $RiskID
        Hostname      = $env:COMPUTERNAME
        Timestamp     = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    }
}

$Results = @(

    Test-FirewallControl `
        -ControlID 'LAB-001' `
        -Profile 'Public' `
        -Property 'Enabled' `
        -ExpectedValue 'True' `
        -RiskID 'RSK-006'

    Test-FirewallControl `
        -ControlID 'LAB-002' `
        -Profile 'Private' `
        -Property 'Enabled' `
        -ExpectedValue 'True' `
        -RiskID 'RSK-006'

    Test-FirewallControl `
        -ControlID 'LAB-003' `
        -Profile 'Domain' `
        -Property 'Enabled' `
        -ExpectedValue 'True' `
        -RiskID 'RSK-006'

    Test-FirewallControl `
        -ControlID 'LAB-004' `
        -Profile 'Public' `
        -Property 'LogBlocked' `
        -ExpectedValue 'True' `
        -RiskID 'RSK-004'

    Test-FirewallControl `
        -ControlID 'LAB-005' `
        -Profile 'Private' `
        -Property 'LogBlocked' `
        -ExpectedValue 'True' `
        -RiskID 'RSK-004'

    Test-FirewallControl `
        -ControlID 'LAB-006' `
        -Profile 'Domain' `
        -Property 'LogBlocked' `
        -ExpectedValue 'True' `
        -RiskID 'RSK-004'

)

$Total = $Results.Count

$Passed = @(
    $Results | Where-Object Status -eq 'PASS'
).Count

$Failed = @(
    $Results | Where-Object Status -eq 'FAIL'
).Count

$Errors = @(
    $Results | Where-Object Status -eq 'ERROR'
).Count

$Evaluated = $Passed + $Failed

if ($Evaluated -gt 0) {
    $Compliance = [math]::Round(
        ($Passed / $Evaluated) * 100, 2
    )
}
else {
    $Compliance = 'N/A'
}

[PSCustomObject]@{
    Hostname             = $env:COMPUTERNAME
    TotalControls        = $Total
    PassedControls       = $Passed
    FailedControls       = $Failed
    EvaluationErrors     = $Errors
    CompliancePercentage = $Compliance
} | Format-List

Clear-Host

Write-Host "=============================================" -ForegroundColor Cyan
Write-Host " ENDPOINT SECURITY AUDIT - FIREWALL MODULE" -ForegroundColor Cyan
Write-Host "=============================================" -ForegroundColor Cyan

Write-Host "Endpoint: $env:COMPUTERNAME"
Write-Host "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"

$Results |
Format-Table ControlID, Profile, Control,
CurrentValue, ExpectedValue, Status, RiskID -AutoSize

Write-Host "AUDIT SUMMARY" -ForegroundColor Cyan
Write-Host "Total controls: $Total"
Write-Host "Passed: $Passed" -ForegroundColor Green
Write-Host "Failed: $Failed" -ForegroundColor Red
Write-Host "Errors: $Errors" -ForegroundColor Yellow
Write-Host "Compliance (%): $Compliance"

# ============================================
# EXPORT AUDIT RESULTS
# ============================================

$ReportDirectory = "C:\SecurityLab\Reports"

if (-not (Test-Path -Path $ReportDirectory)) {
    New-Item -Path $ReportDirectory `
        -ItemType Directory `
        -Force | Out-Null
}

$ReportTimestamp = Get-Date -Format "yyyyMMdd_HHmmss"

$ReportName = "$($env:COMPUTERNAME)_Firewall_$ReportTimestamp.csv"

$ReportPath = Join-Path -Path $ReportDirectory `
    -ChildPath $ReportName

try {
    $Results | Export-Csv `
        -Path $ReportPath `
        -NoTypeInformation `
        -Encoding UTF8 `
        -NoClobber `
        -ErrorAction Stop

    Write-Host ""
    Write-Host "[SUCCESS] Report exported successfully" `
        -ForegroundColor Green

    Write-Host "Location: $ReportPath"
}
catch {
    Write-Host "[ERROR] Report export failed" `
        -ForegroundColor Red

    Write-Host $_.Exception.Message
}