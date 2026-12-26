# HARD RULE (2026-12-26): stale devices are never disabled or deleted without Lacy approving the exact
# device. These tests pin that guard on the classic standard, the baseline prepare hook and the helper.
BeforeAll {
    $Root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
    . (Join-Path $Root 'Modules/CIPPCore/Public/Get-CIPPStaleDeviceApprovedIds.ps1')
    . (Join-Path $Root 'Modules/CIPPStandards/Public/Standards/Invoke-CIPPStandardStaleEntraDevices.ps1')
    . (Join-Path $Root 'Modules/CIPPBaselines/Public/PrepareHooks/Get-CIPPBaselineStaleEntraDevicesState.ps1')
    function Get-CippTable { param($tablename) @{ TableName = $tablename } }
    function Get-CIPPAzDataTableEntity { param($TableName, $Filter) }
    function Write-LogMessage { param($API, $Tenant, $Message, $Sev) }
    function New-GraphGetRequest { param($uri, $tenantid) }
    function New-GraphBulkRequest { param($tenantid, $Version, $Requests) }
    function Get-NormalizedError { param($Message) $Message }
    function New-CIPPDbRequest { param($TenantFilter, $Type, $Fields) }
    function Test-CIPPBaselineCacheCollected { param($TenantFilter, $Type) $true }
    $script:Old = (Get-Date).AddDays(-400)  # Graph JSON arrives as [datetime], which the standard compares against
    $script:Future = (Get-Date).ToUniversalTime().AddDays(3).ToString('o')
    $script:Past = (Get-Date).ToUniversalTime().AddDays(-1).ToString('o')
    function New-Dev($id, $enabled = $true) {
        [PSCustomObject]@{ id = $id; displayName = "dev-$id"; approximateLastSignInDateTime = $script:Old; accountEnabled = $enabled; onPremisesSyncEnabled = $null; isManaged = $null; isCompliant = $null; physicalIds = @() }
    }
}

Describe 'Get-CIPPStaleDeviceApprovedIds' {
    It 'returns nothing when the table is empty' {
        Mock Get-CIPPAzDataTableEntity { @() }
        (Get-CIPPStaleDeviceApprovedIds -TenantFilter 't.com' -Action Disable).Count | Should -Be 0
    }
    It 'returns nothing when the lookup throws' {
        Mock Get-CIPPAzDataTableEntity { throw 'storage down' }
        (Get-CIPPStaleDeviceApprovedIds -TenantFilter 't.com' -Action Disable).Count | Should -Be 0
    }
    It 'ignores expired, unsigned, undated and other-action rows' {
        Mock Get-CIPPAzDataTableEntity { @(
                [PSCustomObject]@{ RowKey = 'ok'; Action = 'Disable'; ApprovedBy = 'lacy'; ExpiresAt = $script:Future }
                [PSCustomObject]@{ RowKey = 'expired'; Action = 'Disable'; ApprovedBy = 'lacy'; ExpiresAt = $script:Past }
                [PSCustomObject]@{ RowKey = 'nobody'; Action = 'Disable'; ApprovedBy = ''; ExpiresAt = $script:Future }
                [PSCustomObject]@{ RowKey = 'nodate'; Action = 'Disable'; ApprovedBy = 'lacy' }
                [PSCustomObject]@{ RowKey = 'delete'; Action = 'Delete'; ApprovedBy = 'lacy'; ExpiresAt = $script:Future }
            ) }
        $Ids = Get-CIPPStaleDeviceApprovedIds -TenantFilter 't.com' -Action Disable
        @($Ids) | Should -Be @('ok')
    }
}

Describe 'Invoke-CIPPStandardStaleEntraDevices remediation' {
    BeforeEach {
        $script:Sent = @()
        Mock New-GraphGetRequest { @((New-Dev 'a'), (New-Dev 'b'), (New-Dev 'c' $false)) }
        Mock New-GraphBulkRequest { $script:Sent += , @($Requests); @($Requests | ForEach-Object { @{ id = $_.id; status = 204 } }) }
    }
    It 'changes nothing when no device is approved' {
        Mock Get-CIPPAzDataTableEntity { @() }
        Invoke-CIPPStandardStaleEntraDevices -Tenant 't.com' -Settings ([PSCustomObject]@{ remediate = $true; deviceAgeThreshold = 90; deviceDeleteThreshold = 30 })
        Should -Invoke New-GraphBulkRequest -Times 0 -Exactly
    }
    It 'disables only the approved device' {
        Mock Get-CIPPAzDataTableEntity { @([PSCustomObject]@{ RowKey = 'b'; Action = 'Disable'; ApprovedBy = 'lacy'; ExpiresAt = $script:Future }) }
        Invoke-CIPPStandardStaleEntraDevices -Tenant 't.com' -Settings ([PSCustomObject]@{ remediate = $true; deviceAgeThreshold = 90; deviceDeleteThreshold = 30 })
        Should -Invoke New-GraphBulkRequest -Times 1 -Exactly
        @($script:Sent[0]).Count | Should -Be 1
        $script:Sent[0][0].url | Should -Be 'devices/b'
        $script:Sent[0][0].method | Should -Be 'PATCH'
    }
    It 'does not treat a Disable approval as a Delete approval' {
        Mock Get-CIPPAzDataTableEntity { @([PSCustomObject]@{ RowKey = 'c'; Action = 'Disable'; ApprovedBy = 'lacy'; ExpiresAt = $script:Future }) }
        Invoke-CIPPStandardStaleEntraDevices -Tenant 't.com' -Settings ([PSCustomObject]@{ remediate = $true; deviceAgeThreshold = 90; deviceDeleteThreshold = 30 })
        Should -Invoke New-GraphBulkRequest -Times 0 -Exactly
    }
}

Describe 'Get-CIPPBaselineStaleEntraDevicesState write sets' {
    BeforeEach { Mock New-CIPPDbRequest { @((New-Dev 'a'), (New-Dev 'b'), (New-Dev 'c' $false)) } }
    BeforeAll { $script:Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ deviceAgeThreshold = 90; deviceDeleteThreshold = 30 } } }
    It 'reports every stale device but writes none without approval' {
        Mock Get-CIPPAzDataTableEntity { @() }
        $Cur = (Get-CIPPBaselineStaleEntraDevicesState -Item $script:Item -TenantFilter 't.com').Current
        @($Cur.offenders).Count | Should -Be 3
        @($Cur.devicesToDisable).Count | Should -Be 0
        @($Cur.devicesToDelete).Count | Should -Be 0
    }
    It 'puts only approved ids in the write sets' {
        Mock Get-CIPPAzDataTableEntity { @(
                [PSCustomObject]@{ RowKey = 'a'; Action = 'Disable'; ApprovedBy = 'lacy'; ExpiresAt = $script:Future }
                [PSCustomObject]@{ RowKey = 'c'; Action = 'Delete'; ApprovedBy = 'lacy'; ExpiresAt = $script:Future }
            ) }
        $Cur = (Get-CIPPBaselineStaleEntraDevicesState -Item $script:Item -TenantFilter 't.com').Current
        @($Cur.devicesToDisable.id) | Should -Be @('a')
        @($Cur.devicesToDelete.id) | Should -Be @('c')
    }
}
