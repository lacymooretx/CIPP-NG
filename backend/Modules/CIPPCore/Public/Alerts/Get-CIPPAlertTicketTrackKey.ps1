function Get-CIPPAlertTicketTrackKey {
    <#
    .SYNOPSIS
        Returns the key a scheduled alert's ConnectWise ticket is tracked under, or $null if that alert is not tracked.
    .DESCRIPTION
        Aspendora fork addition (Vikunja MSP-3, todo-cipp-enhancements C2 / todo-cipp-bugs #10 B).

        A tracked alert keeps one ConnectWise ticket per tenant: a later notification for the same tenant becomes a note
        on that ticket while it is open, and the alert itself closes the ticket when its condition clears
        (Close-ConnectWiseAlertTicket). Only alerts that can tell when they have cleared are listed. Every other alert
        keeps upstream behaviour, one ticket per notification.

        The key is '<cmdlet>|<tenant>' in lower case. It is an Azure Table RowKey, so characters a RowKey refuses are
        replaced.
    .PARAMETER CmdletName
        The scheduled task's command, e.g. Get-CIPPAlertStorageQuota.
    .PARAMETER TenantFilter
        The tenant the alert ran for.
    .FUNCTIONALITY
        Internal
    #>
    [CmdletBinding()]
    param(
        [string]$CmdletName,
        [string]$TenantFilter
    )

    $Tracked = @('Get-CIPPAlertStorageQuota')
    if ([string]::IsNullOrWhiteSpace($CmdletName) -or [string]::IsNullOrWhiteSpace($TenantFilter)) { return $null }
    if ($CmdletName.Trim() -notin $Tracked) { return $null }
    ("$($CmdletName.Trim())|$($TenantFilter.Trim())".ToLowerInvariant()) -replace '[/\\#?\x00-\x1f\x7f]', '_'
}
