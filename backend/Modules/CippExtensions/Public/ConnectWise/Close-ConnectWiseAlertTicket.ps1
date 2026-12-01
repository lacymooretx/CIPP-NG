function Close-ConnectWiseAlertTicket {
    <#
    .SYNOPSIS
        Closes the tracked ConnectWise ticket of an alert whose condition has cleared, with an internal note saying why.
    .DESCRIPTION
        Aspendora fork addition (Vikunja MSP-3, todo-cipp-enhancements C2 / todo-cipp-bugs #10 B). Upstream CIPP opens
        a ConnectWise ticket per alert and never closes one, so a storage-quota ticket stayed open after the mailbox
        was cleaned up and someone had to close it by hand.

        Steps, each safe to retry:
          1. Read the tracked row (Get-ConnectWiseAlertTicket). None: nothing to do.
          2. Read the ticket. Already closed in ConnectWise (or gone): mark the row closed, post nothing.
             A ticket that now belongs to another company is left alone.
          3. Post the internal note (no email), once: NotedUtc on the row stops a retry posting it twice.
          4. Set a closed status from the ticket's own board: the configured ConnectWise.AlertCloseStatus name if set,
             else '>Closed - No Email', else '>Closed', else the board's first closed status.
          5. Mark the row closed (ClosedUtc, CloseReason 'Cleared').
        Never throws. Any failure returns Success = $false and leaves the row open, so the next run tries again.
    .PARAMETER TrackKey
        The key from Get-CIPPAlertTicketTrackKey.
    .PARAMETER Text
        The resolution note, e.g. the live figures that show the condition cleared.
    .PARAMETER TenantFilter
        For log lines.
    .PARAMETER Configuration
        The ConnectWise extension config; read from Extensionsconfig when omitted.
    .FUNCTIONALITY
        Internal
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$TrackKey,
        [Parameter(Mandatory)][string]$Text,
        [string]$TenantFilter,
        $Configuration
    )

    $Out = {
        param([bool]$Success, [string]$Action, [string]$Message, $TicketId)
        [pscustomobject]@{ Success = $Success; Action = $Action; TicketId = $TicketId; Message = $Message }
    }

    try {
        if (-not $Configuration) {
            $ConfigTable = Get-CIPPTable -TableName Extensionsconfig
            $Configuration = ((Get-CIPPAzDataTableEntity @ConfigTable).config | ConvertFrom-Json).ConnectWise
        }
        if (-not $Configuration -or -not $Configuration.Enabled -or -not $Configuration.BaseURL) {
            return & $Out $false 'NotConfigured' 'The ConnectWise Manage integration is not enabled.' $null
        }

        $Row = Get-ConnectWiseAlertTicket -TrackKey $TrackKey
        if (-not $Row) { return & $Out $true 'None' "No open tracked ticket for $TrackKey." $null }
        $TicketId = [int]$Row.TicketID
        $Table = Get-CIPPTable -TableName 'PSATickets'
        $SaveRow = {
            param($Changes)
            $Entity = @{}
            foreach ($P in $Row.PSObject.Properties) {
                if ($P.Name -in @('PartitionKey', 'RowKey', 'TicketID', 'CompanyId', 'OpenedUtc', 'NotedUtc', 'ClosedUtc', 'CloseReason', 'TenantFilter')) { $Entity[$P.Name] = $P.Value }
            }
            foreach ($K in $Changes.Keys) { $Entity[$K] = $Changes[$K] }
            Add-CIPPAzDataTableEntity @Table -Entity $Entity -Force
            foreach ($K in $Changes.Keys) { $Row | Add-Member -NotePropertyName $K -NotePropertyValue $Changes[$K] -Force }
        }

        $Headers = Get-ConnectWiseHeaders -Configuration $Configuration
        $BaseURL = "$($Configuration.BaseURL)/v4_6_release/apis/3.0"
        try {
            $Ticket = Invoke-RestMethod -AllowInsecureRedirect -Uri "$BaseURL/service/tickets/$($TicketId)?fields=id,summary,company,closedFlag,board,status" -Method GET -Headers $Headers
        } catch {
            if ("$($_.Exception.Message) $($_.ErrorDetails.Message)" -match '404|not found') { $Ticket = $null } else { throw }
        }
        if (-not $Ticket.id -or $Ticket.closedFlag) {
            & $SaveRow @{ ClosedUtc = [datetimeoffset]::UtcNow.ToString('o'); CloseReason = 'ClosedInConnectWise' }
            return & $Out $true 'AlreadyClosed' "ConnectWise ticket $TicketId is already closed; nothing posted." $TicketId
        }
        if ($Row.CompanyId -and [int]$Ticket.company.id -ne [int]$Row.CompanyId) {
            return & $Out $false 'CompanyMismatch' "Ticket $TicketId now belongs to company $($Ticket.company.id), not $($Row.CompanyId). Left open." $TicketId
        }

        if (-not $Row.NotedUtc) {
            $Note = Add-ConnectWiseTicketNote -TicketId $TicketId -Text $Text -ExpectedCompanyId ([int]$Ticket.company.id) -RequireOpen -Configuration $Configuration
            if (-not $Note.Success) { return & $Out $false 'NoteFailed' $Note.Message $TicketId }
            & $SaveRow @{ NotedUtc = [datetimeoffset]::UtcNow.ToString('o') }
        }

        $BoardId = [int]$Ticket.board.id
        $Statuses = @(Invoke-RestMethod -AllowInsecureRedirect -Uri "$BaseURL/service/boards/$BoardId/statuses?conditions=closedStatus=true&fields=id,name&pageSize=100" -Method GET -Headers $Headers)
        if ($Statuses.Count -eq 0) { return & $Out $false 'NoClosedStatus' "Board $BoardId has no closed status. Ticket $TicketId left open." $TicketId }
        $Preferred = @(@($Configuration.AlertCloseStatus, '>Closed - No Email', '>Closed') | Where-Object { $_ })
        $Status = $null
        foreach ($Name in $Preferred) {
            $Status = $Statuses | Where-Object { [string]$_.name -eq [string]$Name } | Select-Object -First 1
            if ($Status) { break }
        }
        if (-not $Status) { $Status = $Statuses | Select-Object -First 1 }

        if ($PSCmdlet.ShouldProcess("ConnectWise ticket $TicketId", "Close as $($Status.name)")) {
            $Patch = ConvertTo-Json -Compress -Depth 5 -InputObject @(@{ op = 'replace'; path = 'status'; value = @{ id = [int]$Status.id } })
            $null = Invoke-RestMethod -AllowInsecureRedirect -Uri "$BaseURL/service/tickets/$TicketId" -Method PATCH -Headers $Headers -Body $Patch -ContentType 'application/json'
            & $SaveRow @{ ClosedUtc = [datetimeoffset]::UtcNow.ToString('o'); CloseReason = 'Cleared' }
            Write-LogMessage -API 'Alerts' -tenant $TenantFilter -message "ConnectWise: closed alert ticket $TicketId ($TrackKey) as '$($Status.name)' because the condition cleared." -sev Info
            return & $Out $true 'Closed' "Closed ConnectWise ticket $TicketId as '$($Status.name)'." $TicketId
        }
        return & $Out $false 'WhatIf' 'WhatIf: nothing closed.' $TicketId
    } catch {
        $Message = if ($_.ErrorDetails.Message) { $_.ErrorDetails.Message } else { $_.Exception.Message }
        Write-LogMessage -API 'Alerts' -tenant $TenantFilter -message "ConnectWise: could not close alert ticket for $($TrackKey): $Message. Will retry next run." -sev Warning
        return & $Out $false 'Error' $Message $null
    }
}
