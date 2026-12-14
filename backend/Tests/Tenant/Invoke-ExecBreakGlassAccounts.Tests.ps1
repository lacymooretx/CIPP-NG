# Aspendora fork (Vikunja CIPP-3): break-glass account registry.

BeforeAll {
    $BackendRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    ([PSObject].Assembly.GetType('System.Management.Automation.TypeAccelerators')).GetMethod('Add').Invoke($null, @('HttpStatusCode', [System.Net.HttpStatusCode]))
    class HttpResponseContext { [int]$StatusCode; [object]$Body }

    function Get-CIPPTable { param($tablename) @{ TableName = $tablename } }
    function Get-CIPPAzDataTableEntity { param($TableName, $Filter) @($script:Store.GetEnumerator() | Where-Object { $_.Key -like "$TableName|*" -and (-not $Filter -or $Filter -match "PartitionKey eq '$($_.Value.PartitionKey)'") } | ForEach-Object Value) }
    function Add-CIPPAzDataTableEntity { param($TableName, $Entity, [switch]$Force) $script:Store["$TableName|$($Entity.PartitionKey)|$($Entity.RowKey)"] = [pscustomobject]$Entity }
    function Remove-AzDataTableEntity { param($TableName, $Entity, [switch]$Force) foreach ($E in $Entity) { $script:Store.Remove("$TableName|$($E.PartitionKey)|$($E.RowKey)") } }
    function Get-Tenants { param($TenantFilter, [switch]$IncludeAll) [pscustomobject]@{ customerId = 'T1'; defaultDomainName = 'contoso.com' } }
    function Write-LogMessage { param($headers, $API, $tenant, $message, $Sev) }
    function Get-CippException { param($Exception) @{ NormalizedError = "$($Exception.Exception.Message)" } }
    function Get-CIPPCABreakGlassCandidate { param($Policies) [pscustomobject]@{ id = 'u-ca'; type = 'user'; count = 4 } }
    function New-GraphGetRequest {
        param($uri, $tenantid)
        if ($uri -match 'conditionalAccess') { return @(@{ id = 'p1' }) }
        if ($uri -match '/users/u-ca') { return [pscustomobject]@{ id = 'u-ca'; userPrincipalName = 'admin2@contoso.com'; displayName = 'Admin Two' } }
        if ($uri -match '/users/') { return [pscustomobject]@{ id = 'bg1'; userPrincipalName = 'bg@contoso.com'; displayName = 'Break Glass' } }
        if ($uri -match '/users\?') { return @([pscustomobject]@{ id = 'bg1'; userPrincipalName = 'bg@contoso.com'; displayName = 'Break Glass' }, [pscustomobject]@{ id = 'n1'; userPrincipalName = 'ann@contoso.com'; displayName = 'Ann' }) }
    }
    function Get-CIPPBreakGlassAccounts { param($TenantFilter) @(Get-CIPPAzDataTableEntity -TableName 'BreakGlassAccounts') }
    function Get-CIPPBreakGlassMaintenance { param($TenantFilter) @(Get-CIPPAzDataTableEntity -TableName 'BreakGlassMaintenance') }
    . (Join-Path $BackendRoot 'Modules/CIPPHTTP/Public/Entrypoints/HTTP Functions/Identity/Administration/Users/Invoke-ExecBreakGlassAccounts.ps1')
    function Call { param($Body) Invoke-ExecBreakGlassAccounts -Request ([pscustomobject]@{ Headers = @{}; Query = @{}; Body = $Body }) }
}

Describe 'Invoke-ExecBreakGlassAccounts' {
    BeforeEach { $script:Store = @{} }

    It 'adds by UPN, keyed by tenant id and user object id, and lists it' {
        (Call @{ tenantFilter = 'contoso.com'; Action = 'Add'; UserPrincipalName = 'bg@contoso.com'; Note = 'vault' }).StatusCode | Should -Be 200
        $script:Store.Keys | Should -Be @('BreakGlassAccounts|t1|bg1')
        $L = Call @{ tenantFilter = 'contoso.com' }
        $L.Body.Results.UserPrincipalName | Should -Be 'bg@contoso.com'
        $L.Body.Results.Tenant | Should -Be 'contoso.com'
    }

    It 'removes a registered account and 404s an unknown one' {
        $null = Call @{ tenantFilter = 'contoso.com'; Action = 'Add'; UserPrincipalName = 'bg@contoso.com' }
        (Call @{ tenantFilter = 'contoso.com'; Action = 'Remove'; UserPrincipalName = 'bg@contoso.com' }).StatusCode | Should -Be 200
        @($script:Store.Keys | Where-Object { $_ -like 'BreakGlassAccounts|*' }).Count | Should -Be 0
        (Call @{ tenantFilter = 'contoso.com'; Action = 'Remove'; UserId = 'nope' }).StatusCode | Should -Be 404
    }

    It 'suggests the CA-exclusion candidate and break-glass-named accounts, flagging registered ones' {
        $null = Call @{ tenantFilter = 'contoso.com'; Action = 'Add'; UserId = 'bg1' }
        $S = (Call @{ tenantFilter = 'contoso.com'; Action = 'Suggest' }).Body.Results
        $S.UserPrincipalName | Should -Be @('admin2@contoso.com', 'bg@contoso.com')
        ($S | Where-Object UserId -EQ 'bg1').Registered | Should -BeTrue
        ($S | Where-Object UserId -EQ 'u-ca').Reason | Should -Match 'Conditional Access'
    }

    It 'requires a tenant and a user' {
        (Call @{ Action = 'Add' }).StatusCode | Should -Be 400
        (Call @{ tenantFilter = 'contoso.com'; Action = 'Add' }).StatusCode | Should -Be 400
    }

    Context 'maintenance windows' {
        BeforeEach { $null = Call @{ tenantFilter = 'contoso.com'; Action = 'Add'; UserId = 'bg1' } }

        It 'sets a tenant-wide window with defaults, lists it as open, and ends it' {
            $R = Call @{ tenantFilter = 'contoso.com'; Action = 'SetMaintenance'; Reason = 'FIDO2 enrolment'; AllowedIps = '76.247.107.61, 10.0.0.0/24'; TicketId = '60803' }
            $R.StatusCode | Should -Be 200
            $W = $R.Body.Results
            (([datetime]$W.EndUtc) - ([datetime]$W.StartUtc)).TotalMinutes | Should -Be 120
            $W.AllowedIps | Should -Be '76.247.107.61,10.0.0.0/24'
            $Row = $script:Store["BreakGlassMaintenance|t1|$($W.WindowId)"]
            $Row.UserId | Should -Be '*'
            $Row.TicketId | Should -Be '60803'
            $L = (Call @{ tenantFilter = 'contoso.com'; Action = 'ListMaintenance' }).Body.Results
            $L.Open | Should -BeTrue
            (Call @{ tenantFilter = 'contoso.com'; Action = 'EndMaintenance'; WindowId = $W.WindowId }).StatusCode | Should -Be 200
            ([datetime]$script:Store["BreakGlassMaintenance|t1|$($W.WindowId)"].EndUtc) | Should -BeLessOrEqual (Get-Date).ToUniversalTime().AddSeconds(5)
            (Call @{ tenantFilter = 'contoso.com'; Action = 'EndMaintenance' }).StatusCode | Should -Be 404
        }

        It 'scopes a window to one registered account and 404s an unregistered one' {
            (Call @{ tenantFilter = 'contoso.com'; Action = 'SetMaintenance'; Reason = 'x'; UserPrincipalName = 'bg@contoso.com'; Minutes = 30 }).Body.Results.Account | Should -Be 'bg@contoso.com'
            (Call @{ tenantFilter = 'contoso.com'; Action = 'SetMaintenance'; Reason = 'x'; UserId = 'someone' }).StatusCode | Should -Be 404
        }

        It 'refuses missing reasons, long or backdated windows, bad IPs and bad ticket numbers' {
            (Call @{ tenantFilter = 'contoso.com'; Action = 'SetMaintenance' }).StatusCode | Should -Be 400
            (Call @{ tenantFilter = 'contoso.com'; Action = 'SetMaintenance'; Reason = 'x'; Minutes = 600 }).StatusCode | Should -Be 400
            (Call @{ tenantFilter = 'contoso.com'; Action = 'SetMaintenance'; Reason = 'x'; StartUtc = (Get-Date).ToUniversalTime().AddHours(-2).ToString('o') }).StatusCode | Should -Be 400
            (Call @{ tenantFilter = 'contoso.com'; Action = 'SetMaintenance'; Reason = 'x'; AllowedIps = 'home' }).StatusCode | Should -Be 400
            (Call @{ tenantFilter = 'contoso.com'; Action = 'SetMaintenance'; Reason = 'x'; TicketId = 'CW-1' }).StatusCode | Should -Be 400
            @($script:Store.Keys | Where-Object { $_ -like 'BreakGlassMaintenance|*' }).Count | Should -Be 0
        }
    }
}
