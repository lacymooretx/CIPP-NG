function Get-CIPPBreakGlassMaintenance {
    <#
    .SYNOPSIS
        Declared maintenance windows for break-glass accounts (planned FIDO2 enrolment, test sign-ins, method cleanup).
    .DESCRIPTION
        Rows live in table BreakGlassMaintenance: PartitionKey = tenant id (customerId), RowKey = window id (guid),
        plus UserId ('*' = every registered break-glass account in the tenant), UserPrincipalName, StartUtc, EndUtc,
        AllowedIps (comma-separated addresses or IPv4 CIDR ranges; empty = any), Reason, TicketId, CreatedBy,
        CreatedUtc. Windows are set through ExecBreakGlassAccounts (Action=SetMaintenance / EndMaintenance) and read
        by the BreakGlassActivity alert, which documents matching activity instead of ticketing it. Ended windows are
        kept, not deleted, so events that happened inside one stay classified as planned on later runs.
        Aspendora fork addition (break-glass planned work, 2026-12-13).
    .FUNCTIONALITY
        Internal
    #>
    [CmdletBinding()]
    param(
        # Tenant default domain or id. Omit for every tenant.
        [string]$TenantFilter,
        # Only windows that ended within this many days (or have not ended yet).
        [int]$Days = 30
    )
    $Table = Get-CIPPTable -tablename 'BreakGlassMaintenance'
    $Since = (Get-Date).ToUniversalTime().AddDays(-$Days)
    $Rows = if (-not $TenantFilter) {
        @(Get-CIPPAzDataTableEntity @Table)
    } else {
        $TenantId = if ($TenantFilter -match '^[0-9a-fA-F-]{36}$') { $TenantFilter } else { (Get-Tenants -TenantFilter $TenantFilter).customerId }
        if (-not $TenantId) { return @() }
        @(Get-CIPPAzDataTableEntity @Table -Filter "PartitionKey eq '$(([string]$TenantId).ToLower())'")
    }
    return @($Rows | Where-Object { $_.EndUtc -and ([datetimeoffset]$_.EndUtc).UtcDateTime -ge $Since })
}
