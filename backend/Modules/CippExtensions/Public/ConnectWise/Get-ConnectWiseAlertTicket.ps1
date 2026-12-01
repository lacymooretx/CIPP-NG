function Get-ConnectWiseAlertTicket {
    <#
    .SYNOPSIS
        Returns the tracked ConnectWise ticket row for an alert track key, or $null when there is no open one.
    .DESCRIPTION
        Aspendora fork addition (Vikunja MSP-3). Rows live in the PSATickets table under PartitionKey
        'ConnectWiseAlertTicket', RowKey = the track key from Get-CIPPAlertTicketTrackKey. New-CippExtAlert writes the
        row when it opens a ticket for a tracked alert; Close-ConnectWiseAlertTicket stamps ClosedUtc when the ticket is
        closed (by ControlR-style close-on-clear, or found closed by hand). A row with ClosedUtc is history, not open.
    .PARAMETER TrackKey
        The key from Get-CIPPAlertTicketTrackKey.
    .PARAMETER IncludeClosed
        Return the row even when it is marked closed.
    .FUNCTIONALITY
        Internal
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TrackKey,
        [switch]$IncludeClosed
    )
    $Table = Get-CIPPTable -TableName 'PSATickets'
    $SafeKey = $TrackKey -replace "'", "''"
    $Row = Get-CIPPAzDataTableEntity @Table -Filter "PartitionKey eq 'ConnectWiseAlertTicket' and RowKey eq '$SafeKey'" | Select-Object -First 1
    if (-not $Row -or -not $Row.TicketID) { return $null }
    if ($Row.ClosedUtc -and -not $IncludeClosed) { return $null }
    $Row
}
