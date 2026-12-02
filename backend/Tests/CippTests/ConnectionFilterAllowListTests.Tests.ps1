# Approved allow list entries must pass; anything else must fail, or a new entry would go unnoticed.

BeforeAll {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $RepoRoot 'Modules/CIPPCore/Public/Standards/Get-CIPPConnectionFilterAllowListReview.ps1')
    . (Join-Path $RepoRoot 'Modules/CIPPTests/Public/Tests/CIS/Identity/Invoke-CippTestCIS_2_1_12.ps1')
    . (Join-Path $RepoRoot 'Modules/CIPPTests/Public/Tests/ORCA/Identity/Invoke-CippTestORCA114.ps1')

    function Get-CIPPTestData { param($TenantFilter, $Type) if ($Type -eq 'ExoHostedConnectionFilterPolicy') { $script:Policies } }
    function Get-CIPPStandards { param($TenantFilter) if ($script:StandardsError) { throw $script:StandardsError }; $script:Standards }
    function Add-CippTestResult { param($TenantFilter, $TestId, $TestType, $Status, $ResultMarkdown, $Risk, $Name, $UserImpact, $ImplementationEffort, $Category) $script:Result = @{ Status = $Status; Markdown = "$ResultMarkdown" } }
    function Write-LogMessage { }
    function Get-CippException { param($Exception) @{ NormalizedError = $Exception.Exception.Message } }
}

Describe '<_>' -ForEach 'CIS_2_1_12', 'ORCA114' {
    BeforeEach {
        $script:Test = "Invoke-CippTest$_"
        $script:StandardsError = $null
        $script:Standards = @(
            [pscustomobject]@{ Standard = 'OtherStandard'; Settings = [pscustomobject]@{ IPAllowListAdd = @('192.0.2.99') } }
            [pscustomobject]@{ Standard = 'ConnectionFilterIPAllowListAdd'; Settings = [pscustomobject]@{
                    IPAllowListAdd  = @([pscustomobject]@{ label = 'a'; value = '198.51.100.0/24' })
                    ApprovedEntries = @([pscustomobject]@{ label = 'b'; value = '203.0.113.9' })
                }
            }
        )
        $script:Policies = @([pscustomobject]@{ Identity = 'Default'; IPAllowList = @('198.51.100.0/24', '203.0.113.9/32') })
    }

    It 'passes when every entry is approved and lists them' {
        & $script:Test -Tenant 't.com'
        $script:Result.Status | Should -Be 'Passed'
        $script:Result.Markdown | Should -Match 'approved exceptions'
        $script:Result.Markdown | Should -Match '198\.51\.100\.0/24'
    }

    It 'fails and names only the unapproved entry' {
        $script:Policies[0].IPAllowList += '192.0.2.99'
        & $script:Test -Tenant 't.com'
        $script:Result.Status | Should -Be 'Failed'
        $script:Result.Markdown | Should -Match '1 connection filter IP allow list entries are not approved:\s+- 192\.0\.2\.99\s'
    }

    It 'fails on a wider range than the approved one' {
        $script:Policies[0].IPAllowList = @('203.0.113.0/24')
        & $script:Test -Tenant 't.com'
        $script:Result.Status | Should -Be 'Failed'
    }

    It 'passes on an empty list' {
        $script:Policies[0].IPAllowList = @()
        & $script:Test -Tenant 't.com'
        $script:Result.Status | Should -Be 'Passed'
    }

    It 'approves nothing without the standard' {
        $script:Standards = @()
        & $script:Test -Tenant 't.com'
        $script:Result.Status | Should -Be 'Failed'
    }

    It 'never passes when the approved list cannot be read' {
        $script:StandardsError = 'table unavailable'
        & $script:Test -Tenant 't.com'
        $script:Result.Status | Should -Be 'Failed'
    }

    It 'is skipped without cached data' {
        $script:Policies = @()
        & $script:Test -Tenant 't.com'
        $script:Result.Status | Should -Be 'Skipped'
    }
}
