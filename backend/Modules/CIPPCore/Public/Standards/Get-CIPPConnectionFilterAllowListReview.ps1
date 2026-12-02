function Get-CIPPConnectionFilterAllowListReview {
    <#
    .SYNOPSIS
        Split connection filter IP allow list entries into approved and unexpected ones for a tenant
    .DESCRIPTION
        An entry is approved when the ConnectionFilterIPAllowListAdd standard that applies to the tenant either adds it
        (IPAllowListAdd) or lists it as an approved exception (ApprovedEntries). Everything else is unexpected. Entries
        must match exactly, except that a single address is the same with or without /32: a wider range than the one
        approved is unexpected. Without an applicable standard nothing is approved. Aspendora fork addition (CW 61813).
    .FUNCTIONALITY
        Internal
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$TenantFilter,
        [AllowNull()]
        $Entries,
        # Pass the standard's own settings when they are already known; otherwise they are looked up for the tenant.
        $Settings
    )

    if (-not $PSBoundParameters.ContainsKey('Settings')) {
        $Settings = @(Get-CIPPStandards -TenantFilter $TenantFilter | Where-Object { $_.Standard -eq 'ConnectionFilterIPAllowListAdd' }).Settings
    }

    $ApprovedSet = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($Setting in @($Settings)) {
        foreach ($Item in @($Setting.IPAllowListAdd) + @($Setting.ApprovedEntries)) {
            $Value = "$($Item.value ?? $Item)".Trim() -replace '/32$', ''
            if ($Value) { $null = $ApprovedSet.Add($Value) }
        }
    }

    $Approved = [System.Collections.Generic.List[string]]::new()
    $Unexpected = [System.Collections.Generic.List[string]]::new()
    foreach ($Entry in @($Entries)) {
        $Text = "$Entry".Trim()
        if (-not $Text) { continue }
        if ($ApprovedSet.Contains(($Text -replace '/32$', ''))) { $Approved.Add($Text) } else { $Unexpected.Add($Text) }
    }

    [pscustomobject]@{
        Approved   = @($Approved)
        Unexpected = @($Unexpected)
    }
}
