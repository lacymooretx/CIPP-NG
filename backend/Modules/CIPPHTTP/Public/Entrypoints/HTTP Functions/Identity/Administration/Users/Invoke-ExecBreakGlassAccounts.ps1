function Invoke-ExecBreakGlassAccounts {
    <#
    .FUNCTIONALITY
        Entrypoint
    .ROLE
        Identity.User.ReadWrite
    .SYNOPSIS
        Register a tenant's break-glass (emergency access) accounts for the break-glass activity alert
    .DESCRIPTION
        Action=List    (default) registered accounts for tenantFilter (AllTenants lists every tenant).
        Action=Add     registers UserPrincipalName (or UserId) in tenantFilter, with an optional Note.
        Action=Remove  unregisters UserId (or UserPrincipalName).
        Action=Suggest proposes likely break-glass accounts: the user CIPP's CA analysis sees excluded most
                       often from All-users policies, plus accounts whose name looks like break-glass/emergency.
        Action=SetMaintenance  declares planned break-glass work (FIDO2 enrolment, test sign-in, method cleanup) so the
                       BreakGlassActivity alert documents it instead of ticketing it. Scope: UserPrincipalName/UserId of a
                       registered account, or the whole tenant when neither is given. Reason is required. Minutes
                       (default 120, max 480) from StartUtc (default now; no earlier than 30 minutes ago). AllowedIps:
                       comma-separated addresses or IPv4 CIDR ranges the person doing the work signs in from; sign-ins
                       from any other IP still alert (leave it empty to accept any IP). TicketId: ConnectWise ticket that
                       receives a note listing the planned activity. Returns the WindowId.
        Action=EndMaintenance  closes WindowId now (or every open window in the tenant when no WindowId is given).
        Action=ListMaintenance windows for tenantFilter (AllTenants for every tenant) that are open or ended within 30 days.
        Registered accounts are watched by the BreakGlassActivity alert. Aspendora fork addition (Vikunja CIPP-3).
    #>
    [CmdletBinding()]
    param($Request, $TriggerMetadata)

    $Headers = $Request.Headers
    $TenantFilter = [string]($Request.Body.tenantFilter ?? $Request.Query.tenantFilter)
    $Action = [string]($Request.Body.Action ?? $Request.Query.Action ?? 'List')
    $Upn = [string]($Request.Body.UserPrincipalName ?? $Request.Query.UserPrincipalName)
    $UserId = [string]($Request.Body.UserId ?? $Request.Query.UserId)
    $Note = [string]($Request.Body.Note ?? $Request.Query.Note)
    # SetMaintenance / EndMaintenance fields.
    $Reason = [string]($Request.Body.Reason ?? $Request.Query.Reason)
    $Minutes = ($Request.Body.Minutes ?? $Request.Query.Minutes) -as [int]
    $StartUtc = [string]($Request.Body.StartUtc ?? $Request.Query.StartUtc)
    $AllowedIps = [string]($Request.Body.AllowedIps ?? $Request.Query.AllowedIps)
    $TicketId = [string]($Request.Body.TicketId ?? $Request.Query.TicketId)
    $WindowId = [string]($Request.Body.WindowId ?? $Request.Query.WindowId)
    $Table = Get-CIPPTable -tablename 'BreakGlassAccounts'

    $Respond = { param($Code, $Body) [HttpResponseContext]@{ StatusCode = $Code; Body = $Body } }
    if (-not $TenantFilter) { return (& $Respond ([HttpStatusCode]::BadRequest) @{ Results = 'tenantFilter is required.' }) }

    try {
        if ($Action -eq 'List') {
            $Rows = if ($TenantFilter -eq 'AllTenants') { Get-CIPPBreakGlassAccounts } else { Get-CIPPBreakGlassAccounts -TenantFilter $TenantFilter }
            $Names = @{}
            foreach ($T in @(Get-Tenants -IncludeAll)) { $Names[[string]$T.customerId] = $T.defaultDomainName }
            $Results = @($Rows | ForEach-Object {
                    [pscustomobject]@{ Tenant = $Names[[string]$_.PartitionKey] ?? $_.PartitionKey; TenantId = $_.PartitionKey; UserId = $_.RowKey; UserPrincipalName = $_.UserPrincipalName; DisplayName = $_.DisplayName; Note = $_.Note; AddedBy = $_.AddedBy; AddedUtc = $_.AddedUtc; KeeperRecordUid = $_.KeeperRecordUid; KeysPending = $_.KeysPending }
                })
            return (& $Respond ([HttpStatusCode]::OK) @{ Results = $Results })
        }
        if ($Action -eq 'ListMaintenance') {
            $Rows = if ($TenantFilter -eq 'AllTenants') { Get-CIPPBreakGlassMaintenance } else { Get-CIPPBreakGlassMaintenance -TenantFilter $TenantFilter }
            $Names = @{}
            foreach ($T in @(Get-Tenants -IncludeAll)) { $Names[[string]$T.customerId] = $T.defaultDomainName }
            $Now = (Get-Date).ToUniversalTime()
            $Results = @($Rows | Sort-Object StartUtc -Descending | ForEach-Object {
                    [pscustomobject]@{ WindowId = $_.RowKey; Tenant = $Names[[string]$_.PartitionKey] ?? $_.PartitionKey; Account = if ($_.UserId -eq '*') { 'All break-glass accounts' } else { $_.UserPrincipalName }; StartUtc = $_.StartUtc; EndUtc = $_.EndUtc; Open = (([datetimeoffset]$_.StartUtc).UtcDateTime -le $Now -and $Now -le ([datetimeoffset]$_.EndUtc).UtcDateTime); AllowedIps = $_.AllowedIps; Reason = $_.Reason; TicketId = $_.TicketId; CreatedBy = $_.CreatedBy }
                })
            return (& $Respond ([HttpStatusCode]::OK) @{ Results = $Results })
        }

        if ($TenantFilter -eq 'AllTenants') { return (& $Respond ([HttpStatusCode]::BadRequest) @{ Results = "$Action needs a single tenant." }) }
        $Tenant = Get-Tenants -TenantFilter $TenantFilter
        if (-not $Tenant.customerId) { return (& $Respond ([HttpStatusCode]::NotFound) @{ Results = "Tenant $TenantFilter not found." }) }
        $TenantId = ([string]$Tenant.customerId).ToLower()

        switch ($Action) {
            'Add' {
                $Lookup = if ($UserId) { $UserId } elseif ($Upn) { $Upn } else { return (& $Respond ([HttpStatusCode]::BadRequest) @{ Results = 'UserPrincipalName or UserId is required.' }) }
                $User = New-GraphGetRequest -uri "https://graph.microsoft.com/v1.0/users/$($Lookup)?`$select=id,userPrincipalName,displayName" -tenantid $TenantFilter -ErrorAction Stop
                $Actor = try { ([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($Headers.'x-ms-client-principal')) | ConvertFrom-Json).userDetails } catch { 'API client' }
                Add-CIPPAzDataTableEntity @Table -Entity @{
                    PartitionKey      = $TenantId
                    RowKey            = [string]$User.id
                    UserPrincipalName = [string]$User.userPrincipalName
                    DisplayName       = [string]$User.displayName
                    Note              = $Note
                    AddedBy           = [string]($Actor ?? 'unknown')
                    AddedUtc          = (Get-Date).ToUniversalTime().ToString('o')
                } -Force
                Write-LogMessage -headers $Headers -API 'BreakGlass' -tenant $TenantFilter -message "Registered break-glass account $($User.userPrincipalName) ($($User.id))" -Sev 'Info'
                $Results = "Registered $($User.userPrincipalName) as a break-glass account. Any sign-in or change to it now raises a High alert (when the Break-glass activity alert is scheduled for this tenant)."
            }
            'Remove' {
                $Rows = @(Get-CIPPAzDataTableEntity @Table -Filter "PartitionKey eq '$TenantId'" | Where-Object { ($UserId -and $_.RowKey -eq $UserId) -or ($Upn -and $_.UserPrincipalName -eq $Upn) })
                if ($Rows.Count -eq 0) { return (& $Respond ([HttpStatusCode]::NotFound) @{ Results = 'That account is not registered for this tenant.' }) }
                Remove-AzDataTableEntity @Table -Entity $Rows -Force
                Write-LogMessage -headers $Headers -API 'BreakGlass' -tenant $TenantFilter -message "Unregistered break-glass account $($Rows[0].UserPrincipalName) ($($Rows[0].RowKey))" -Sev 'Warning'
                $Results = "Unregistered $($Rows[0].UserPrincipalName). It is no longer watched."
            }
            'Suggest' {
                $Registered = @(Get-CIPPAzDataTableEntity @Table -Filter "PartitionKey eq '$TenantId'" | ForEach-Object RowKey)
                $Suggestions = [System.Collections.Generic.List[object]]::new()
                $Policies = @(New-GraphGetRequest -uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' -tenantid $TenantFilter -ErrorAction SilentlyContinue)
                $Candidate = if ($Policies) { Get-CIPPCABreakGlassCandidate -Policies $Policies }
                if ($Candidate -and $Candidate.type -eq 'user') {
                    $Suggestions.Add([pscustomobject]@{ UserId = $Candidate.id; Reason = "Excluded from $($Candidate.count) All-users Conditional Access policies" })
                }
                $Named = @(New-GraphGetRequest -uri "https://graph.microsoft.com/v1.0/users?`$select=id,userPrincipalName,displayName&`$top=999" -tenantid $TenantFilter -ErrorAction SilentlyContinue | Where-Object { "$($_.userPrincipalName) $($_.displayName)" -match 'break\W?glass|breaky|emergency|bglass' })
                foreach ($U in $Named) { if ($U.id -notin $Suggestions.UserId) { $Suggestions.Add([pscustomobject]@{ UserId = $U.id; Reason = 'Name looks like an emergency-access account' }) } }
                $Results = @(foreach ($S in $Suggestions) {
                        $U = $Named | Where-Object id -EQ $S.UserId | Select-Object -First 1
                        if (-not $U) { $U = try { New-GraphGetRequest -uri "https://graph.microsoft.com/v1.0/users/$($S.UserId)?`$select=id,userPrincipalName,displayName" -tenantid $TenantFilter -ErrorAction Stop } catch { $null } }
                        if ($U) { [pscustomobject]@{ UserId = $U.id; UserPrincipalName = $U.userPrincipalName; DisplayName = $U.displayName; Reason = $S.Reason; Registered = ($U.id -in $Registered) } }
                    })
            }
            'SetMaintenance' {
                if (-not $Reason) { return (& $Respond ([HttpStatusCode]::BadRequest) @{ Results = 'Reason is required: say what planned work this window covers.' }) }
                if (-not $Minutes) { $Minutes = 120 }
                if ($Minutes -lt 5 -or $Minutes -gt 480) { return (& $Respond ([HttpStatusCode]::BadRequest) @{ Results = 'Minutes must be between 5 and 480.' }) }
                $Now = (Get-Date).ToUniversalTime()
                $Start = $Now
                if ($StartUtc) {
                    try { $Start = ([datetimeoffset]::Parse($StartUtc, [cultureinfo]::InvariantCulture)).UtcDateTime } catch { return (& $Respond ([HttpStatusCode]::BadRequest) @{ Results = "StartUtc '$StartUtc' is not a valid date/time." }) }
                    if ($Start -lt $Now.AddMinutes(-30)) { return (& $Respond ([HttpStatusCode]::BadRequest) @{ Results = 'StartUtc cannot be more than 30 minutes in the past: a window cannot excuse activity after the fact.' }) }
                    if ($Start -gt $Now.AddDays(14)) { return (& $Respond ([HttpStatusCode]::BadRequest) @{ Results = 'StartUtc must be within the next 14 days.' }) }
                }
                $Ips = @($AllowedIps -split '[,;\s]+' | Where-Object { $_ })
                foreach ($Ip in $Ips) {
                    if ($Ip -notmatch '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$' -and -not [System.Net.IPAddress]::TryParse($Ip, [ref]$null)) { return (& $Respond ([HttpStatusCode]::BadRequest) @{ Results = "AllowedIps entry '$Ip' is not an IP address or IPv4 CIDR range." }) }
                }
                if ($TicketId -and $TicketId -notmatch '^\d+$') { return (& $Respond ([HttpStatusCode]::BadRequest) @{ Results = 'TicketId must be a ConnectWise ticket number.' }) }
                $Registered = @(Get-CIPPAzDataTableEntity @Table -Filter "PartitionKey eq '$TenantId'")
                if ($Registered.Count -eq 0) { return (& $Respond ([HttpStatusCode]::NotFound) @{ Results = "No break-glass accounts are registered for $TenantFilter." }) }
                $Scope = '*'; $ScopeUpn = ''
                if ($UserId -or $Upn) {
                    $Match = @($Registered | Where-Object { ($UserId -and $_.RowKey -eq $UserId) -or ($Upn -and $_.UserPrincipalName -eq $Upn) })
                    if ($Match.Count -eq 0) { return (& $Respond ([HttpStatusCode]::NotFound) @{ Results = 'That account is not a registered break-glass account for this tenant.' }) }
                    $Scope = [string]$Match[0].RowKey; $ScopeUpn = [string]$Match[0].UserPrincipalName
                }
                $Actor = try { ([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($Headers.'x-ms-client-principal')) | ConvertFrom-Json).userDetails } catch { 'API client' }
                $Id = [guid]::NewGuid().ToString()
                $End = $Start.AddMinutes($Minutes)
                $MaintTable = Get-CIPPTable -tablename 'BreakGlassMaintenance'
                Add-CIPPAzDataTableEntity @MaintTable -Entity @{
                    PartitionKey      = $TenantId
                    RowKey            = $Id
                    UserId            = $Scope
                    UserPrincipalName = $ScopeUpn
                    StartUtc          = $Start.ToString('o')
                    EndUtc            = $End.ToString('o')
                    AllowedIps        = ($Ips -join ',')
                    Reason            = $Reason
                    TicketId          = $TicketId
                    CreatedBy         = [string]($Actor ?? 'unknown')
                    CreatedUtc        = $Now.ToString('o')
                } -Force
                $Who = if ($Scope -eq '*') { 'all break-glass accounts' } else { $ScopeUpn }
                Write-LogMessage -headers $Headers -API 'BreakGlass' -tenant $TenantFilter -message "Break-glass maintenance window $Id set for $Who, $($Start.ToString('u')) to $($End.ToString('u')), IPs: $(if ($Ips) { $Ips -join ', ' } else { 'any' }). Reason: $Reason$(if ($TicketId) { " (ticket $TicketId)" })" -Sev 'Info'
                $Results = [pscustomobject]@{ WindowId = $Id; Account = $Who; StartUtc = $Start.ToString('o'); EndUtc = $End.ToString('o'); AllowedIps = ($Ips -join ','); TicketId = $TicketId; Message = "Maintenance window set. Sign-ins to the security-info pages$(if ($Ips) { " from $($Ips -join ', ')" }) and sign-in method changes on $Who are documented instead of ticketed until $($End.ToString('u')). Anything else still alerts." }
            }
            'EndMaintenance' {
                $MaintTable = Get-CIPPTable -tablename 'BreakGlassMaintenance'
                $Now = (Get-Date).ToUniversalTime()
                $Open = @(Get-CIPPAzDataTableEntity @MaintTable -Filter "PartitionKey eq '$TenantId'" | Where-Object { (-not $WindowId -or $_.RowKey -eq $WindowId) -and ([datetimeoffset]$_.EndUtc).UtcDateTime -gt $Now })
                if ($Open.Count -eq 0) { return (& $Respond ([HttpStatusCode]::NotFound) @{ Results = $(if ($WindowId) { "No open window $WindowId in this tenant." } else { 'No open maintenance windows in this tenant.' }) }) }
                foreach ($W in $Open) {
                    # A window that has not started yet collapses to zero length.
                    $W.EndUtc = if (([datetimeoffset]$W.StartUtc).UtcDateTime -gt $Now) { $W.StartUtc } else { $Now.ToString('o') }
                    Add-CIPPAzDataTableEntity @MaintTable -Entity $W -Force
                }
                Write-LogMessage -headers $Headers -API 'BreakGlass' -tenant $TenantFilter -message "Ended break-glass maintenance window(s): $(@($Open.RowKey) -join ', ')" -Sev 'Info'
                $Results = "Ended $($Open.Count) maintenance window(s). Break-glass activity from now on alerts as normal; once the alert next runs it re-checks the accounts' sign-in methods."
            }
            default { return (& $Respond ([HttpStatusCode]::BadRequest) @{ Results = "Unknown Action '$Action'. Use List, Add, Remove, Suggest, SetMaintenance, EndMaintenance or ListMaintenance." }) }
        }
        return (& $Respond ([HttpStatusCode]::OK) @{ Results = $Results })
    } catch {
        return (& $Respond ([HttpStatusCode]::InternalServerError) @{ Results = "Failed: $((Get-CippException -Exception $_).NormalizedError)" })
    }
}
