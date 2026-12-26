function Get-CIPPStaleDeviceApprovedIds {
    <#
    .SYNOPSIS
        Device object ids Lacy has approved for a stale-device disable or delete in one tenant.
    .DESCRIPTION
        HARD RULE (Aspendora, 2026-12-26): a stale device is never disabled or deleted in any
        tenant unless Lacy approved that exact device. Remote and away-from-office laptops look
        stale but are in use; one was deleted before and had to be set up again.

        Approvals live in the StaleDeviceApprovals table: PartitionKey = tenant default domain,
        RowKey = Entra device object id, plus Action ('Disable' or 'Delete'), ApprovedBy and
        ExpiresAt (UTC). An approval with no ExpiresAt, or one that has expired, does not count.

        Returns an empty list on any error, so a failed lookup means "nothing is approved".
    .FUNCTIONALITY
        Internal
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TenantFilter,
        [Parameter(Mandatory)][ValidateSet('Disable', 'Delete')][string]$Action
    )

    $Approved = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    try {
        $Table = Get-CippTable -tablename 'StaleDeviceApprovals'
        $SafeTenant = $TenantFilter -replace "'", "''"
        $Rows = @(Get-CIPPAzDataTableEntity @Table -Filter "PartitionKey eq '$SafeTenant'")
    } catch {
        return , $Approved
    }

    $Now = (Get-Date).ToUniversalTime()
    foreach ($Row in $Rows) {
        if (-not $Row -or [string]::IsNullOrWhiteSpace([string]$Row.RowKey)) { continue }
        if ([string]$Row.Action -ne $Action) { continue }
        if ([string]::IsNullOrWhiteSpace([string]$Row.ApprovedBy)) { continue }
        $Expires = $null
        if ($Row.ExpiresAt -is [datetime]) { $Expires = $Row.ExpiresAt.ToUniversalTime() }
        elseif ($Row.ExpiresAt -is [datetimeoffset]) { $Expires = $Row.ExpiresAt.UtcDateTime }
        else {
            try { $Expires = [datetimeoffset]::Parse([string]$Row.ExpiresAt, [cultureinfo]::InvariantCulture).UtcDateTime } catch { continue }
        }
        if ($Expires -le $Now) { continue }
        $null = $Approved.Add([string]$Row.RowKey)
    }
    return , $Approved
}
