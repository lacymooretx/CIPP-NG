# The list can hold entries other tools depend on (for example an inline mail filter), so the
# standard must only ever ADD what is missing and never send a plain replacement list.

BeforeAll {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    function Test-CIPPStandardLicense { param($StandardName, $TenantFilter, $Preset) }
    function New-ExoRequest { param($tenantid, $cmdlet, $cmdParams) }
    function Write-LogMessage { param($API, $tenant, $message, $sev, $LogData) }
    function Write-StandardsAlert { param($message, $object, $tenant, $standardName, $standardId) }
    function Set-CIPPStandardsCompareField { param($FieldName, $CurrentValue, $ExpectedValue, $TenantFilter) }
    function Get-CippException { param($Exception) @{ NormalizedError = "$Exception" } }
    . (Join-Path $RepoRoot 'Modules/CIPPCore/Public/Standards/Get-CIPPConnectionFilterAllowListReview.ps1')
    . (Join-Path $RepoRoot 'Modules/CIPPStandards/Public/Standards/Invoke-CIPPStandardConnectionFilterIPAllowListAdd.ps1')
}

Describe 'Invoke-CIPPStandardConnectionFilterIPAllowListAdd' {
    BeforeEach {
        $script:Set = $null
        $script:Allow = @('198.51.100.7', '203.0.113.9/32')
        Mock Test-CIPPStandardLicense { $true }
        Mock New-ExoRequest { [PSCustomObject]@{ IPAllowList = $script:Allow } } -ParameterFilter { $cmdlet -like 'Get-*' }
        Mock New-ExoRequest { $script:Set = $cmdParams } -ParameterFilter { $cmdlet -like 'Set-*' }
        Mock Write-LogMessage { }
        Mock Write-StandardsAlert { }
        Mock Set-CIPPStandardsCompareField { }
    }

    It 'adds only missing entries, as an Add edit' {
        $Settings = @{ remediate = $true; IPAllowListAdd = @([PSCustomObject]@{ label = 'a'; value = '192.0.2.0/24' }, '203.0.113.9') }
        Invoke-CIPPStandardConnectionFilterIPAllowListAdd -Tenant 'contoso.com' -Settings $Settings
        $script:Set.IPAllowList['@odata.type'] | Should -Be '#Exchange.GenericHashTable'
        @($script:Set.IPAllowList.Add) | Should -Be @('192.0.2.0/24')
        $script:Set.IPAllowList.Contains('Remove') | Should -BeFalse
    }

    It 'adds to an empty list' {
        $script:Allow = @('')
        Invoke-CIPPStandardConnectionFilterIPAllowListAdd -Tenant 'contoso.com' -Settings @{ remediate = $true; IPAllowListAdd = @('192.0.2.1', '192.0.2.2') }
        @($script:Set.IPAllowList.Add) | Should -Be @('192.0.2.1', '192.0.2.2')
    }

    It 'writes nothing when every entry is present' {
        Invoke-CIPPStandardConnectionFilterIPAllowListAdd -Tenant 'contoso.com' -Settings @{ remediate = $true; IPAllowListAdd = @('198.51.100.7/32') }
        $script:Set | Should -BeNullOrEmpty
    }

    It 'reports entries that are neither added nor approved' {
        Invoke-CIPPStandardConnectionFilterIPAllowListAdd -Tenant 'contoso.com' -Settings @{ report = $true; IPAllowListAdd = @('198.51.100.7'); ApprovedEntries = @() }
        Should -Invoke Set-CIPPStandardsCompareField -Times 1 -Exactly -ParameterFilter { $CurrentValue.UnexpectedEntries -eq '203.0.113.9/32' -and $ExpectedValue.UnexpectedEntries -eq '' }
    }

    It 'accepts approved entries without adding them' {
        Invoke-CIPPStandardConnectionFilterIPAllowListAdd -Tenant 'contoso.com' -Settings @{ remediate = $true; report = $true; IPAllowListAdd = @('198.51.100.7'); ApprovedEntries = @([PSCustomObject]@{ label = 'x'; value = '203.0.113.9' }, '192.0.2.50') }
        $script:Set | Should -BeNullOrEmpty
        Should -Invoke Set-CIPPStandardsCompareField -Times 1 -Exactly -ParameterFilter { $CurrentValue.UnexpectedEntries -eq '' }
    }

    It 'writes nothing in report mode and reports the missing entries' {
        Invoke-CIPPStandardConnectionFilterIPAllowListAdd -Tenant 'contoso.com' -Settings @{ report = $true; IPAllowListAdd = @('192.0.2.1') }
        $script:Set | Should -BeNullOrEmpty
        Should -Invoke Set-CIPPStandardsCompareField -Times 1 -Exactly -ParameterFilter { $CurrentValue.MissingEntries -eq '192.0.2.1' }
    }

    It 'refuses <_>' -ForEach @('10.0.0.0/8', '0.0.0.0/0', '192.0.2.0/23', '2001:db8::/32', 'host.example') {
        Invoke-CIPPStandardConnectionFilterIPAllowListAdd -Tenant 'contoso.com' -Settings @{ remediate = $true; IPAllowListAdd = @('192.0.2.1', $_) }
        $script:Set | Should -BeNullOrEmpty
    }

    It 'writes nothing when the policy cannot be read' {
        Mock New-ExoRequest { throw 'denied' } -ParameterFilter { $cmdlet -like 'Get-*' }
        Invoke-CIPPStandardConnectionFilterIPAllowListAdd -Tenant 'contoso.com' -Settings @{ remediate = $true; IPAllowListAdd = @('192.0.2.1') }
        $script:Set | Should -BeNullOrEmpty
    }
}
