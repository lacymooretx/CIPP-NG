function Get-CIPPAlertConnectionFilterUnapprovedEntry {
    <#
    .SYNOPSIS
        Alert when the connection filter IP allow list holds an entry that is not approved
    .DESCRIPTION
        Mail from an address on the hosted connection filter IP allow list skips Microsoft spam filtering, so an
        entry nobody approved is a way in. This reads the Default policy live from Exchange and compares it with the
        ConnectionFilterIPAllowListAdd standard that applies to the tenant (its IPAllowListAdd and ApprovedEntries,
        through Get-CIPPConnectionFilterAllowListReview). Each unapproved entry raises a Warning once, whoever added
        it (MSP, CIPP, client or Microsoft), and resolves when it is removed or approved. Without an applicable
        standard nothing is approved, so every entry is reported. A failed read reports nothing, because "could not
        check" is not "clear". Report only. Aspendora fork addition (CW 61813).
    .FUNCTIONALITY
        Entrypoint
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $false)]
        [Alias('input')]
        $InputValue,
        [Parameter(Mandatory)]
        $TenantFilter
    )
    $CmdletName = [string]$MyInvocation.MyCommand
    try {
        $Policy = New-ExoRequest -tenantid $TenantFilter -cmdlet 'Get-HostedConnectionFilterPolicy' -cmdParams @{ Identity = 'Default' } -ErrorAction Stop
        if (-not $Policy) { throw 'Get-HostedConnectionFilterPolicy returned nothing for the Default policy' }
        $Settings = @(Get-CIPPStandards -TenantFilter $TenantFilter -ErrorAction Stop | Where-Object { $_.Standard -eq 'ConnectionFilterIPAllowListAdd' }).Settings
        $Review = Get-CIPPConnectionFilterAllowListReview -TenantFilter $TenantFilter -Entries $Policy.IPAllowList -Settings $Settings
    } catch {
        $ErrorData = Get-CippException -Exception $_
        Write-LogMessage -API 'Alerts' -tenant $TenantFilter -message "Connection filter allow list check failed: $($ErrorData.NormalizedError)" -sev (Get-CIPPAlertFailureSeverity -ErrorText "$($ErrorData.NormalizedError) $_") -LogData $ErrorData
        return
    }

    $Hint = if (@($Settings | Where-Object { $_ }).Count -gt 0) {
        "Remove it (Set-HostedConnectionFilterPolicy), or, if its owner is known and the mail is needed, add it to 'Other approved entries' in the connection filter allow list standard."
    } else {
        'No connection filter allow list standard applies to this tenant, so no entry is approved. Remove it, or bring the tenant under the standard and approve it there.'
    }
    $Rows = @(foreach ($Entry in @($Review.Unexpected)) {
            $Key = "$Entry".Trim() -replace '/32$', ''
            [pscustomobject]@{
                Id       = "Entry|$Key"
                Severity = 'Warning'
                Entry    = [string]$Entry
                Policy   = 'Default'
                Message  = "$Entry is on the connection filter IP allow list but is not approved. Mail from it skips spam filtering. $Hint"
            }
        })
    @(Write-AlertTrace -cmdletName $CmdletName -tenantFilter $TenantFilter -data $Rows | Where-Object { $_ })
}
