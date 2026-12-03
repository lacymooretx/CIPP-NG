# Aspendora fork (CW 61813): unapproved connection filter IP allow list entries. Each one notifies once and resolves
# when removed or approved; a failed read notifies nothing and resolves nothing. Runs on the real AlertLifecycle.

BeforeAll {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $RepoRoot 'Tests/Alerts/AlertLifecycleHarness.ps1')
    . (Join-Path $RepoRoot 'Modules/CIPPCore/Public/Standards/Get-CIPPConnectionFilterAllowListReview.ps1')
    . (Join-Path $RepoRoot 'Modules/CIPPAlerts/Public/Alerts/Get-CIPPAlertConnectionFilterUnapprovedEntry.ps1')

    function New-ExoRequest {
        [CmdletBinding()] param($tenantid, $cmdlet, $cmdParams)
        if ($script:ExoThrows) { throw 'The operation could not be performed because the object could not be found' }
        [pscustomobject]@{ Identity = 'Default'; IPAllowList = $script:AllowList }
    }
    function Get-CIPPStandards {
        [CmdletBinding()] param($TenantFilter)
        if ($script:StdThrows) { throw 'table read failed' }
        $script:Standards
    }
    function Std { param($Add, $Approved) [pscustomobject]@{ Standard = 'ConnectionFilterIPAllowListAdd'; Settings = [pscustomobject]@{ IPAllowListAdd = @($Add | ForEach-Object { @{ value = $_ } }); ApprovedEntries = @($Approved | ForEach-Object { @{ value = $_ } }) } } }
    function Run { @(Get-CIPPAlertConnectionFilterUnapprovedEntry -TenantFilter 'contoso.com' | Where-Object { $_ }) }
}

Describe 'Get-CIPPAlertConnectionFilterUnapprovedEntry' {
    BeforeEach {
        Reset-AlertStore
        $script:ExoThrows = $false; $script:StdThrows = $false
        $script:Standards = @(Std @('203.0.113.0/24') @('198.51.100.7'))
        $script:AllowList = @('203.0.113.0/24', '198.51.100.7/32')
    }

    It 'is quiet when every entry is approved (single addresses match with or without /32)' {
        Run | Should -BeNullOrEmpty
        $script:Logs | Should -BeNullOrEmpty
    }

    It 'raises each unapproved entry once and resolves it when removed' {
        $script:AllowList = @('203.0.113.0/24', '198.51.100.7', '192.0.2.10/32', '192.0.2.0/24')
        $Out = Run
        @($Out.Id | Sort-Object) | Should -Be @('Entry|192.0.2.0/24', 'Entry|192.0.2.10')
        $Out[0].Severity | Should -Be 'Warning'
        ($Out | Where-Object Id -EQ 'Entry|192.0.2.10').Message | Should -Match '^192\.0\.2\.10/32 is on the connection filter IP allow list but is not approved'
        Run | Should -BeNullOrEmpty

        $script:AllowList = @('203.0.113.0/24', '192.0.2.0/24')
        Run | Should -BeNullOrEmpty
        (Get-LifecycleState -CmdletName 'Get-CIPPAlertConnectionFilterUnapprovedEntry')['Entry|192.0.2.10'] | Should -Be 'Resolved'
    }

    It 'treats a wider range than the approved one as unapproved' {
        $script:AllowList = @('203.0.113.0/23')
        (Run).Id | Should -Be @('Entry|203.0.113.0/23')
    }

    It 'resolves an entry once it is approved' {
        $script:AllowList = @('192.0.2.10')
        (Run).Id | Should -Be @('Entry|192.0.2.10')
        $script:Standards = @(Std @('203.0.113.0/24') @('198.51.100.7', '192.0.2.10'))
        Run | Should -BeNullOrEmpty
        (Get-LifecycleState -CmdletName 'Get-CIPPAlertConnectionFilterUnapprovedEntry')['Entry|192.0.2.10'] | Should -Be 'Resolved'
    }

    It 'reports every entry when no standard applies, and says so' {
        $script:Standards = @()
        $Out = Run
        @($Out.Id | Sort-Object) | Should -Be @('Entry|198.51.100.7', 'Entry|203.0.113.0/24')
        $Out[0].Message | Should -Match 'No connection filter allow list standard applies'
    }

    It 'notifies and resolves nothing when a read fails, and logs it' {
        $script:AllowList = @('192.0.2.10')
        (Run).Id | Should -Be @('Entry|192.0.2.10')
        foreach ($Case in 'Exo', 'Std') {
            $script:ExoThrows = $Case -eq 'Exo'; $script:StdThrows = $Case -eq 'Std'
            Run | Should -BeNullOrEmpty
            (Get-LifecycleState -CmdletName 'Get-CIPPAlertConnectionFilterUnapprovedEntry')['Entry|192.0.2.10'] | Should -Be 'Open'
        }
        @($script:Logs.Message) -match 'allow list check failed' | Should -HaveCount 2
    }

    It 'is quiet on an empty allow list' {
        $script:AllowList = $null
        Run | Should -BeNullOrEmpty
    }
}
