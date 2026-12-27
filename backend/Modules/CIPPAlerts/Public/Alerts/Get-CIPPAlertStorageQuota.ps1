function Get-CIPPAlertStorageQuota {
    <#
    .FUNCTIONALITY
        Entrypoint
    .SYNOPSIS
        Alert on mailboxes genuinely near their quota, for managed clients only.
    .DESCRIPTION
        Differs from the built-in Get-CIPPAlertQuotaUsed in four ways that exist because
        of what real tenant data and real ticket history did to the naive version:

        1. MANAGED CLIENTS ONLY. Membership syncs daily from ConnectWise, so scope follows
           the agreement rather than a list somebody has to remember to update. An
           unmanaged client generates no alert and no ticket.

        2. BANDED NOTIFICATION. Findings are notified once and then held until they cross a
           band (85 -> 90 -> 95) or the re-notify window elapses (Select-CIPPStorageAlertToNotify).
           The AlertLifecycle added in CIPP 11.0 cannot express bands or reminders, so it does
           not decide notifications here. It is still reconciled silently every run with the
           full at-risk set (keyed on UserPrincipalName), so the alert-management page shows
           the true state, and a snooze set there suppresses this alert's notifications too.

        3. CONFIRMED LIVE. The usage report lags by days and does not show a cleanup, which raised
           the same false ticket for 3E NDT three times (CW #58755, #59128, #59853). Anything about
           to notify is re-read with Get-MailboxStatistics first. A mailbox now under the threshold
           is dropped; one still over it reports the live figure. If the live read fails, the report
           figure stands, because a duplicate ticket is recoverable and a missed full mailbox is not.

        4. JUDGED ON THE HARD QUOTA. issueWarningQuota is not always rescaled when a
           mailbox moves to a larger plan - on 3E NDT it sits at 45 GB on a 100 GB mailbox -
           so alerting on it raises capacity tickets for mailboxes with 30 GB free.

    .PARAMETER InputValue
        Optional settings: StorageQuotaPercent (default 85), StorageReNotifyDays (14).
    .PARAMETER TenantFilter
        Tenant to check.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $false)]
        [Alias('input')]
        $InputValue,
        [Parameter(Mandatory)]
        $TenantFilter,
        # Wait between usage-report attempts; tests pass 0.
        [int]$RetryDelaySeconds = 15
    )

    $Threshold = if ($InputValue.StorageQuotaPercent) { [int]$InputValue.StorageQuotaPercent } else { 85 }
    $ReNotifyDays = if ($InputValue.StorageReNotifyDays) { [int]$InputValue.StorageReNotifyDays } else { 14 }

    # ---- managed gate ----------------------------------------------------------------
    $CmdletName = [string]$MyInvocation.MyCommand
    $Managed = Test-CIPPTenantManaged -TenantFilter $TenantFilter
    if (-not $Managed.IsManaged) {
        # Silent. A log line per unmanaged tenant per run is its own kind of noise, and the
        # scope decision is already visible in the tenant group. Out of scope is a real
        # "clear", so anything left open from when it was managed resolves.
        $null = Write-AlertTrace -cmdletName $CmdletName -tenantFilter $TenantFilter -data @()
        return
    }

    # The usage report sometimes fails with Graph's generic "The request could not be completed" (12/26, aspendora.com
    # and imtecservices.com together). Up to 3 attempts; a read that still fails for a transient reason is logged at
    # Warning, so it does not email, until it has failed 3 runs in a row (CippStorageAlertState, RowKey ReadFailures).
    $FailTable = Get-CIPPTable -TableName 'CippStorageAlertState'
    $Mailboxes = $null
    $ReadError = $null
    for ($Attempt = 1; $Attempt -le 3; $Attempt++) {
        try {
            $Mailboxes = New-GraphGetRequest -tenantid $TenantFilter -AsApp $true `
                -uri "https://graph.microsoft.com/beta/reports/getMailboxUsageDetail(period='D7')?`$format=application/json&`$top=999"
            $ReadError = $null
            break
        } catch {
            $ReadError = Get-CippException -Exception $_
            if ($Attempt -ge 3 -or -not (Test-CIPPTransientReadError -ErrorText "$($ReadError.NormalizedError) $_")) { break }
            if ($RetryDelaySeconds -gt 0) { Start-Sleep -Seconds $RetryDelaySeconds }
        }
    }
    if ($ReadError) {
        $Streak = 1
        try {
            $FailRow = Get-CIPPAzDataTableEntity @FailTable -Filter "PartitionKey eq '$TenantFilter' and RowKey eq 'ReadFailures'" | Select-Object -First 1
            if ($FailRow -and $FailRow.Count) { $Streak = [int]$FailRow.Count + 1 }
            $null = Add-CIPPAzDataTableEntity @FailTable -Force -Entity @{ PartitionKey = [string]$TenantFilter; RowKey = 'ReadFailures'; Count = [int]$Streak; LastError = [string]$ReadError.NormalizedError }
        } catch { }
        $Sev = Get-CIPPAlertFailureSeverity -ErrorText "$($ReadError.NormalizedError)"
        if ($Sev -eq 'Error' -and $Streak -lt 3 -and (Test-CIPPTransientReadError -ErrorText "$($ReadError.NormalizedError)")) { $Sev = 'Warning' }
        Write-LogMessage -API 'Alerts' -tenant $TenantFilter -sev $Sev -LogData $ReadError `
            -message "Storage quota alert: could not read mailbox usage ($Streak run(s) in a row): $($ReadError.NormalizedError)"
        return
    }
    try {
        $FailRow = Get-CIPPAzDataTableEntity @FailTable -Filter "PartitionKey eq '$TenantFilter' and RowKey eq 'ReadFailures'" | Select-Object -First 1
        if ($FailRow) { $null = Remove-CIPPAzDataTableEntity @FailTable -Entity $FailRow -Force }
    } catch { }

    $Risk = Get-CIPPMailboxQuotaRisk -Mailboxes $Mailboxes -RiskPercent $Threshold

    # Bands, not percentages: a mailbox drifting 91% -> 92% must not re-alert.
    $BuildFindings = {
        param($AtRisk)
        @(foreach ($M in @($AtRisk)) {
                $Band = if ($M.PercentUsed -ge 95) { 95 } elseif ($M.PercentUsed -ge 90) { 90 } else { $Threshold }
                @{
                    Key     = "Mailbox:$($M.Upn)"
                    Band    = $Band
                    Message = "$($M.Upn) is $($M.PercentUsed)% full ($([math]::Round($M.UsedBytes / 1GB, 2)) GB of $([math]::Round($M.HardBytes / 1GB, 2)) GB). Remaining: $([math]::Round(($M.HardBytes - $M.UsedBytes) / 1GB, 2)) GB."
                }
            })
    }
    $Findings = & $BuildFindings $Risk.AtRisk

    # ---- suppression state --------------------------------------------------------------
    $Table = Get-CIPPTable -TableName 'CippStorageAlertState'
    $RowKey = 'MailboxQuota'
    $Prior = @{}
    $Entity = $null
    try {
        $Entity = Get-CIPPAzDataTableEntity @Table -Filter "PartitionKey eq '$TenantFilter' and RowKey eq '$RowKey'" | Select-Object -First 1
        if ($Entity -and $Entity.State) {
            $Parsed = $Entity.State | ConvertFrom-Json -ErrorAction Stop
            foreach ($Property in $Parsed.PSObject.Properties) {
                $Prior[$Property.Name] = @{ Band = $Property.Value.Band; LastNotified = $Property.Value.LastNotified }
            }
        }
    } catch {
        # Unreadable state means we cannot prove anything was already sent. Fall through
        # with an empty prior: better a duplicate ticket than a silently swallowed 95%.
        $Prior = @{}
    }

    $Now = (Get-Date).ToUniversalTime()
    $Decision = Select-CIPPStorageAlertToNotify -Findings $Findings -Prior $Prior -Now $Now -ReNotifyDays $ReNotifyDays

    # ---- tracked ConnectWise ticket (Vikunja MSP-3) --------------------------------------------
    # One ticket per tenant, closed here once nothing is at risk (Close-ConnectWiseAlertTicket). While one
    # is open, every at-risk mailbox is confirmed live, not just the ones about to notify: a held mailbox
    # that only the lagging report still shows as full would otherwise keep the ticket open for ever.
    $TrackKey = Get-CIPPAlertTicketTrackKey -CmdletName $CmdletName -TenantFilter $TenantFilter
    $TrackedTicket = $null
    if ($TrackKey) {
        try { $TrackedTicket = Get-ConnectWiseAlertTicket -TrackKey $TrackKey } catch {
            Write-LogMessage -API 'Alerts' -tenant $TenantFilter -sev Warning -message "Storage quota alert: could not read the tracked ConnectWise ticket, so it is not checked for closing this run. $($_.Exception.Message)"
        }
    }

    $ReadLiveBytes = {
        param($Upn)
        $Stats = New-ExoRequest -tenantid $TenantFilter -cmdlet 'Get-MailboxStatistics' -cmdParams @{ Identity = $Upn } | Select-Object -First 1
        if (-not $Stats -or -not $Stats.TotalItemSize) { throw 'no statistics returned' }
        $LiveUsed = [long](Get-ExoOnlineStringBytes -SizeString ([string]$Stats.TotalItemSize))
        if ($Stats.TotalDeletedItemSize) { $LiveUsed += [long](Get-ExoOnlineStringBytes -SizeString ([string]$Stats.TotalDeletedItemSize)) }
        $LiveUsed
    }

    # ---- live confirmation ---------------------------------------------------------------
    # Only what would notify (plus everything at risk while a tracked ticket is open), so a held mailbox
    # usually costs no Exchange call. This runs before the state is saved: a false finding recorded as
    # notified would hold back the real alert when it later fills.
    if (@($Decision.Notify).Count -gt 0 -or ($TrackedTicket -and @($Risk.AtRisk).Count -gt 0)) {
        $Confirmed = foreach ($M in @($Risk.AtRisk)) {
            if (-not $TrackedTicket -and "Mailbox:$($M.Upn)" -notin @($Decision.Notify.Key)) { $M; continue }
            try {
                $LiveUsed = & $ReadLiveBytes $M.Upn
                $M.UsedBytes = $LiveUsed
                $M.PercentUsed = [math]::Round(($LiveUsed / [double]$M.HardBytes) * 100, 1)
                if ($M.PercentUsed -ge $Threshold) { $M }
            } catch {
                Write-LogMessage -API 'Alerts' -tenant $TenantFilter -sev Warning -message "Storage quota alert: could not confirm $($M.Upn) live, using the usage report figure. $($_.Exception.Message)"
                $M
            }
        }
        $Risk.AtRisk = @($Confirmed)
        $Findings = & $BuildFindings $Risk.AtRisk
        $Decision = Select-CIPPStorageAlertToNotify -Findings $Findings -Prior $Prior -Now $Now -ReNotifyDays $ReNotifyDays
    }

    try {
        $null = Add-CIPPAzDataTableEntity @Table -Force -Entity @{
            PartitionKey = [string]$TenantFilter
            RowKey       = $RowKey
            State        = [string]($Decision.State | ConvertTo-Json -Depth 5 -Compress)
            UpdatedAt    = [string](Get-Date).ToUniversalTime().ToString('o')
        }
    } catch {
        Write-LogMessage -API 'Alerts' -tenant $TenantFilter -sev Warning `
            -message "Storage quota alert: could not persist suppression state; findings may repeat. $($_.Exception.Message)"
    }

    # Honest lifecycle state, reconciled silently: notifications are decided by the bands above.
    $CurrentItems = @(foreach ($M in @($Risk.AtRisk)) {
            [PSCustomObject]@{
                UserPrincipalName = $M.Upn
                PercentUsed       = $M.PercentUsed
                Message           = "$($M.Upn) is $($M.PercentUsed)% full."
            }
        })
    $null = Write-AlertTrace -cmdletName $CmdletName -tenantFilter $TenantFilter -data $CurrentItems

    # ---- close on clear (Vikunja MSP-3, todo-cipp-bugs #10 B) ---------------------------------
    # Nothing at risk after live confirmation: re-read every mailbox this tenant was alerted for, live,
    # and close the ticket only if all of them are under the threshold. A failed read keeps it open.
    if ($TrackedTicket -and @($Risk.AtRisk).Count -eq 0) {
        $Lines = [System.Collections.Generic.List[string]]::new()
        $StillFull = $false
        $ReportByUpn = @{}
        foreach ($Row in @($Mailboxes)) { if ($Row.userPrincipalName) { $ReportByUpn[[string]$Row.userPrincipalName] = $Row } }
        foreach ($Key in @($Prior.Keys | Sort-Object)) {
            $Upn = ([string]$Key) -replace '^Mailbox:', ''
            $Hard = 0L
            try { $Hard = [long]($ReportByUpn[$Upn].prohibitSendReceiveQuotaInBytes ?? 0) } catch {}
            try {
                $LiveUsed = & $ReadLiveBytes $Upn
                if ($Hard -gt 0) {
                    $Pct = [math]::Round(($LiveUsed / [double]$Hard) * 100, 1)
                    if ($Pct -ge $Threshold) { $StillFull = $true }
                    $Lines.Add("- $($Upn): now $Pct% full ($([math]::Round($LiveUsed / 1GB, 2)) GB of $([math]::Round($Hard / 1GB, 2)) GB)")
                } else {
                    $Lines.Add("- $($Upn): now $([math]::Round($LiveUsed / 1GB, 2)) GB used (quota not in the usage report)")
                }
            } catch {
                $StillFull = $true
                Write-LogMessage -API 'Alerts' -tenant $TenantFilter -sev Warning -message "Storage quota alert: could not re-check $Upn live, so ticket $($TrackedTicket.TicketID) stays open this run. $($_.Exception.Message)"
            }
        }
        if (-not $StillFull) {
            $Central = try { [System.TimeZoneInfo]::FindSystemTimeZoneById('America/Chicago') } catch { try { [System.TimeZoneInfo]::FindSystemTimeZoneById('Central Standard Time') } catch { $null } }
            $CheckedAt = if ($Central) { [System.TimeZoneInfo]::ConvertTime([datetimeoffset]::UtcNow, $Central).ToString('yyyy-MM-dd HH:mm') + ' US Central' } else { [datetimeoffset]::UtcNow.ToString('yyyy-MM-dd HH:mm') + ' UTC' }
            $NoteText = "Resolved: no mailbox in $TenantFilter is at or above $Threshold% of its quota any more (checked live $CheckedAt).`n$(if ($Lines.Count) { ($Lines -join "`n") + "`n" })Closed automatically by CIPP. If a mailbox fills again, a new ticket is opened."
            $Close = Close-ConnectWiseAlertTicket -TrackKey $TrackKey -Text $NoteText -TenantFilter $TenantFilter
            if (-not $Close.Success -and $Close.Action -ne 'NotConfigured') {
                Write-LogMessage -API 'Alerts' -tenant $TenantFilter -sev Warning -message "Storage quota alert: tracked ticket $($TrackedTicket.TicketID) not closed: $($Close.Message)"
            }
        }
    }

    if (@($Decision.Notify).Count -eq 0) { return }

    $Snoozes = @{}
    try { $Snoozes = Get-CIPPActiveAlertSnoozes -CmdletName $CmdletName -TenantFilter $TenantFilter } catch {}

    foreach ($N in $Decision.Notify) {
        $M = @($Risk.AtRisk) | Where-Object { "Mailbox:$($_.Upn)" -eq $N.Key } | Select-Object -First 1
        $Item = [PSCustomObject]@{
            Message            = $N.Message
            UserPrincipalName  = $M.Upn
            PercentUsed        = $M.PercentUsed
            StorageUsedInBytes = $M.UsedBytes
            QuotaInBytes       = $M.HardBytes
            RemainingBytes     = ($M.HardBytes - $M.UsedBytes)
            HasArchive         = $M.HasArchive
            RecipientType      = $M.RecipientType
            Notified           = $N.Reason
        }
        if ($Snoozes -and $Snoozes.ContainsKey((Get-AlertContentHash -AlertItem $Item).ContentHash)) { continue }
        $Item
    }
}
