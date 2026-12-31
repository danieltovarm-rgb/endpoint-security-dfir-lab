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

# ============================================
# CIS REGISTRY AUDIT FUNCTION
# ============================================

function Test-RegistryControl {
    param(
        [Parameter(Mandatory)]
        [string]$ControlID,

        [Parameter(Mandatory)]
        [string]$ControlName,

        [Parameter(Mandatory)]
        [string]$RegistryPath,

        [Parameter(Mandatory)]
        [string]$ValueName,

        [Parameter(Mandatory)]
        [int]$ExpectedValue,

        [Parameter(Mandatory)]
        [string]$RiskID,

        [Parameter(Mandatory)]
        [string]$ISOControl
    )

    $Status = 'ERROR'
    $CurrentValue = 'Unknown'
    $ValueType = 'Unknown'
    $Reason = ''
    $Key = $null

    try {
        $Key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
            $RegistryPath, $false
        )

        if ($null -eq $Key) {
            $Status = 'FAIL'
            $CurrentValue = 'Not Configured'
            $ValueType = 'N/A'
            $Reason = 'Registry key not found'
        }
        elseif ($Key.GetValueNames() -notcontains $ValueName) {
            $Status = 'FAIL'
            $CurrentValue = 'Not Configured'
            $ValueType = 'N/A'
            $Reason = 'Registry value not found'
        }
        else {
            $CurrentValue = $Key.GetValue($ValueName)
            $ValueType = $Key.GetValueKind($ValueName).ToString()

            if ($ValueType -ne 'DWord') {
                $Status = 'FAIL'
                $Reason = 'Incorrect registry data type'
            }
            elseif ($CurrentValue -eq $ExpectedValue) {
                $Status = 'PASS'
                $Reason = 'Configuration matches benchmark'
            }
            else {
                $Status = 'FAIL'
                $Reason = 'Incorrect registry value'
            }
        }
    }
    catch {
        $Status = 'ERROR'
        $CurrentValue = 'Unknown'
        $Reason = $_.Exception.Message
    }
    finally {
        if ($null -ne $Key) {
            $Key.Close()
        }
    }

    [PSCustomObject]@{
        ControlID     = $ControlID
        Category      = 'Windows Firewall'
        Control       = $ControlName
        RegistryPath  = "HKLM\$RegistryPath"
        ValueName     = $ValueName
        ValueType     = $ValueType
        CurrentValue  = $CurrentValue
        ExpectedValue = $ExpectedValue
        ExpectedType  = 'DWord'
        Status        = $Status
        Reason        = $Reason
        RiskID        = $RiskID
        ISOControl    = $ISOControl
        Hostname      = $env:COMPUTERNAME
        Timestamp     = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    }
}

# ============================================
# CIS WINDOWS 11 STAND-ALONE v5.0.1
# FIREWALL POLICY ASSESSMENT
# ============================================

$FirewallBasePath = 'SOFTWARE\Policies\Microsoft\WindowsFirewall'

$CISResults = @(

    Test-RegistryControl `
        -ControlID '9.2.1' `
        -ControlName 'Private Firewall State' `
        -RegistryPath "$FirewallBasePath\PrivateProfile" `
        -ValueName 'EnableFirewall' `
        -ExpectedValue 1 `
        -RiskID 'RSK-006' `
        -ISOControl 'A.8.20'

    Test-RegistryControl `
        -ControlID '9.2.6' `
        -ControlName 'Private Log Dropped Packets' `
        -RegistryPath "$FirewallBasePath\PrivateProfile\Logging" `
        -ValueName 'LogDroppedPackets' `
        -ExpectedValue 1 `
        -RiskID 'RSK-004' `
        -ISOControl 'A.8.15'

    Test-RegistryControl `
        -ControlID '9.3.1' `
        -ControlName 'Public Firewall State' `
        -RegistryPath "$FirewallBasePath\PublicProfile" `
        -ValueName 'EnableFirewall' `
        -ExpectedValue 1 `
        -RiskID 'RSK-006' `
        -ISOControl 'A.8.20'

    Test-RegistryControl `
        -ControlID '9.3.6' `
        -ControlName 'Public Log Dropped Packets' `
        -RegistryPath "$FirewallBasePath\PublicProfile\Logging" `
        -ValueName 'LogDroppedPackets' `
        -ExpectedValue 1 `
        -RiskID 'RSK-004' `
        -ISOControl 'A.8.15'

)

# ============================================
# CIS AUDIT SUMMARY
# ============================================

$CISTotal = $CISResults.Count

$CISPassed = @(
    $CISResults | Where-Object Status -eq 'PASS'
).Count

$CISFailed = @(
    $CISResults | Where-Object Status -eq 'FAIL'
).Count

$CISErrors = @(
    $CISResults | Where-Object Status -eq 'ERROR'
).Count

$CISEvaluated = $CISPassed + $CISFailed

if ($CISEvaluated -gt 0) {
    $CISCompliance = [math]::Round(
        ($CISPassed / $CISEvaluated) * 100, 2
    )
}
else {
    $CISCompliance = 'N/A'
}

Write-Host ""
Write-Host "====================================================" -ForegroundColor Cyan
Write-Host " CIS WINDOWS 11 STAND-ALONE v5.0.1" -ForegroundColor Cyan
Write-Host " FIREWALL POLICY ASSESSMENT - LEVEL 1" -ForegroundColor Cyan
Write-Host "====================================================" -ForegroundColor Cyan

Write-Host "Endpoint: $env:COMPUTERNAME"
Write-Host "Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"

$CISResults |
Format-Table ControlID, Control, CurrentValue,
ExpectedValue, Status, Reason -AutoSize -Wrap

Write-Host "CIS AUDIT SUMMARY - SELECTED CONTROLS" -ForegroundColor Cyan
Write-Host "Total controls: $CISTotal"
Write-Host "Passed: $CISPassed" -ForegroundColor Green
Write-Host "Failed: $CISFailed" -ForegroundColor Red
Write-Host "Errors: $CISErrors" -ForegroundColor Yellow
Write-Host "Compliance (%): $CISCompliance"