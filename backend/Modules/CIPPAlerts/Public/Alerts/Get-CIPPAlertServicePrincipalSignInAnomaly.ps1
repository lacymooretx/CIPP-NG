function Get-CIPPAlertServicePrincipalSignInAnomaly {
    <#
    .SYNOPSIS
        Alert on service principal sign-ins from new IP ranges, bursts of bad-secret failures and known-bad IPs
    .DESCRIPTION
        Catches an attacker signing in as a legitimate app with a stolen client secret. There is no user, so user
        Conditional Access does not apply; the IP the app signs in from is the signal.

        Each run reads the tenant's service principal sign-ins since the previous run (never more than 1 day: longer
        queries hit Graph's 100 s timeout) and raises:

          NewIP        - a successful sign-in for an app from an IPv4 /24 or IPv6 /64 the app has not signed in from
                         before. The range is then learned, so each new range alerts once.
          NewCountry   - replaces NewIP for apps whose IP range carries no signal: apps owned by a tenant outside CIPP
                         (vendor and Microsoft apps such as Avanan) and apps that have already signed in from
                         RoamingPrefixes (8) or more ranges (cloud-hosted apps on rotating AWS/Azure egress, such as
                         backup workers). These alert only on a successful sign-in from a country the app has not
                         signed in from before; a new range alone is learned silently. Countries are learned per app;
                         an app with no learned countries yet learns them silently.
          FailureBurst - at least FailureThreshold (default 5) failures for one app with errorCode 7000215 (invalid
                         client secret) or 7000222 (expired client secret) from ranges outside the app's baseline.
                         One alert per app per UTC day.
          IoC          - any sign-in, successful or not, from an IP on the indicator list (built-in campaign IPs plus
                         the IoC input). These alert on every run that sees them, including the first, once per app,
                         IP and UTC day, and are never learned.

        Learned ranges live in table SPSignInBaseline (PartitionKey = tenant customerId, RowKey = appId; Prefixes and
        Countries are JSON arrays, OwnerTenantId is the app's home tenant). A '_seeded' row marks the tenant as initialised and holds the last run time. The first run only
        records the ranges it sees and raises nothing but IoC hits. Ranges are recorded after the alert lifecycle
        write, so a failed run re-raises next time. Apps listed in the ignore input are skipped entirely.

        Sign-in logs need Entra ID P1; a tenant without it is logged as a warning and skipped. Report only: nothing in
        the tenant is changed. Aspendora fork addition (Vikunja CIPP-60, phase 3).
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

    try {
        $Threshold = 0
        if (-not [int]::TryParse([string]$InputValue.SPSignInFailureThreshold, [ref]$Threshold) -or $Threshold -lt 1) { $Threshold = 5 }
        $Ignore = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($Value in (([string]$InputValue.SPSignInIgnoreAppIds) -split '[,;\s]+')) { if ($Value) { $null = $Ignore.Add($Value) } }
        $Ioc = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($Value in @('199.19.77.84', '199.19.77.18', '65.87.223.26') + (([string]$InputValue.SPSignInIocIps) -split '[,;\s]+')) { if ($Value) { $null = $Ioc.Add($Value) } }

        $RoamingPrefixes = 8
        $Keys = Get-CIPPTenantPartitionKey -TenantFilter $TenantFilter
        # Apps owned by our partner tenant or any tenant CIPP manages are watched by range; anything else is a vendor's.
        $OwnTenants = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($Value in @($env:TenantID) + @($Keys.All)) { if ($Value) { $null = $OwnTenants.Add([string]$Value) } }
        try {
            foreach ($Tenant in @(Get-Tenants -IncludeAll)) { if ($Tenant.customerId) { $null = $OwnTenants.Add([string]$Tenant.customerId) } }
        } catch {
            Write-Information "Service principal sign-in anomaly: tenant list unavailable, treating only this tenant and the partner tenant as owners: $($_.Exception.Message)"
        }
        $Table = Get-CIPPTable -tablename 'SPSignInBaseline'
        $Marker = $null
        $Baseline = @{}
        $KnownRows = @{}
        $Countries = @{}
        foreach ($Key in $Keys.All) {
            $SafeKey = ConvertTo-CIPPODataFilterValue -Value $Key -Type String
            foreach ($Row in @(Get-CIPPAzDataTableEntity @Table -Filter "PartitionKey eq '$SafeKey'")) {
                if ($null -eq $Row) { continue }
                $RowKey = ([string]$Row.RowKey).ToLowerInvariant()
                if ($RowKey -eq '_seeded') {
                    if (-not $Marker) { $Marker = $Row }
                    continue
                }
                if ($KnownRows.ContainsKey($RowKey)) { continue }
                $KnownRows[$RowKey] = $Row
                $Set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                if ($Row.Prefixes) {
                    foreach ($Prefix in @(ConvertFrom-Json -InputObject ([string]$Row.Prefixes))) { if ($Prefix) { $null = $Set.Add([string]$Prefix) } }
                }
                $Baseline[$RowKey] = $Set
                if ($Row.Countries) {
                    $CountrySet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                    foreach ($Country in @(ConvertFrom-Json -InputObject ([string]$Row.Countries))) { if ($Country) { $null = $CountrySet.Add([string]$Country) } }
                    $Countries[$RowKey] = $CountrySet
                }
            }
        }
        $Seeded = $null -ne $Marker

        $Now = [datetime]::UtcNow
        $Start = $Now.AddDays(-1)
        $LastRun = [datetime]::MinValue
        if ($Marker -and [datetime]::TryParse([string]$Marker.LastRunUtc, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$LastRun)) {
            # Sign-ins reach the log late; re-reading a short overlap is harmless because every result is de-duplicated.
            $FromLastRun = $LastRun.AddMinutes(-30)
            if ($FromLastRun -gt $Start) { $Start = $FromLastRun }
        }
        $StartIso = $Start.ToString('yyyy-MM-ddTHH:mm:ssZ')

        $Success = @{}
        $CountryHits = @{}
        $Owners = @{}
        $Failure = @{}
        $IocHits = @{}
        # No $select: with it, Graph answers the second page of service principal sign-ins with 'Unsupported Query'.
        $Uri = "https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=createdDateTime ge $StartIso and signInEventTypes/any(t: t eq 'servicePrincipal')&`$top=999"
        try {
            New-GraphGetRequest -uri $Uri -tenantid $TenantFilter -Stream -ErrorAction Stop | & { process {
                    $SignIn = $_
                    if ($null -eq $SignIn) { return }
                    $AppId = ([string]$SignIn.appId).ToLowerInvariant()
                    if (-not $AppId -or $Ignore.Contains($AppId)) { return }
                    $Ip = [string]$SignIn.ipAddress
                    if (-not $Ip) { return }
                    $Code = if ($null -ne $SignIn.status) { [int]$SignIn.status.errorCode } else { -1 }

                    # Graph JSON may already arrive as DateTime (ConvertFrom-Json); an unzoned value is UTC.
                    $Raw = $SignIn.createdDateTime
                    $When = if ($Raw -is [datetimeoffset]) {
                        $Raw.UtcDateTime
                    } elseif ($Raw -is [datetime]) {
                        if ($Raw.Kind -eq [System.DateTimeKind]::Local) { $Raw.ToUniversalTime() } else { [datetime]::SpecifyKind($Raw, [System.DateTimeKind]::Utc) }
                    } else {
                        [datetimeoffset]::Parse([string]$Raw, [cultureinfo]::InvariantCulture).UtcDateTime
                    }
                    $City = [string]$SignIn.location.city
                    $Country = [string]$SignIn.location.countryOrRegion
                    $Place = if ($City -and $Country) { "$City, $Country" } elseif ($City) { $City } else { $Country }

                    if ($Ioc.Contains($Ip)) {
                        $GroupKey = "$AppId|$Ip|$($When.ToString('yyyy-MM-dd'))"
                        $Group = $IocHits[$GroupKey]
                        if (-not $Group) {
                            $Group = @{ AppId = $AppId; Name = [string]$SignIn.appDisplayName; Ip = $Ip; Day = $When.ToString('yyyy-MM-dd'); Hits = 0; Succeeded = 0; First = $When; Last = $When; Places = [System.Collections.Generic.HashSet[string]]::new() }
                            $IocHits[$GroupKey] = $Group
                        }
                        $Group['Hits']++
                        if ($Code -eq 0) { $Group['Succeeded']++ }
                        if ($When -lt $Group['First']) { $Group['First'] = $When }
                        if ($When -gt $Group['Last']) { $Group['Last'] = $When }
                        if ($Place) { $null = $Group.Places.Add($Place) }
                        return
                    }
                    if ($Code -ne 0 -and $Code -ne 7000215 -and $Code -ne 7000222) { return }

                    $Prefix = $Ip
                    $Address = $null
                    if ([System.Net.IPAddress]::TryParse($Ip, [ref]$Address)) {
                        if ($Address.IsIPv4MappedToIPv6) { $Address = $Address.MapToIPv4() }
                        $Bytes = $Address.GetAddressBytes()
                        $Prefix = if ($Bytes.Length -eq 4) {
                            '{0}.{1}.{2}.0/24' -f $Bytes[0], $Bytes[1], $Bytes[2]
                        } else {
                            '{0:x}:{1:x}:{2:x}:{3:x}::/64' -f (([int]$Bytes[0] -shl 8) -bor $Bytes[1]), (([int]$Bytes[2] -shl 8) -bor $Bytes[3]), (([int]$Bytes[4] -shl 8) -bor $Bytes[5]), (([int]$Bytes[6] -shl 8) -bor $Bytes[7])
                        }
                    }

                    if ($Code -eq 0) {
                        if ($SignIn.appOwnerTenantId -and -not $Owners.ContainsKey($AppId)) { $Owners[$AppId] = ([string]$SignIn.appOwnerTenantId).ToLowerInvariant() }
                        if ($Country) {
                            $CountryKey = "$AppId|$Country"
                            $Hit = $CountryHits[$CountryKey]
                            if (-not $Hit) {
                                $Hit = @{ AppId = $AppId; Name = [string]$SignIn.appDisplayName; Country = $Country; Hits = 0; First = $When; Last = $When; Ips = [System.Collections.Generic.HashSet[string]]::new(); Places = [System.Collections.Generic.HashSet[string]]::new() }
                                $CountryHits[$CountryKey] = $Hit
                            }
                            $Hit['Hits']++
                            if ($When -lt $Hit['First']) { $Hit['First'] = $When }
                            if ($When -gt $Hit['Last']) { $Hit['Last'] = $When }
                            $null = $Hit.Ips.Add($Ip)
                            if ($Place) { $null = $Hit.Places.Add($Place) }
                        }
                        $GroupKey = "$AppId|$Prefix"
                        $Group = $Success[$GroupKey]
                        if (-not $Group) {
                            $Group = @{ AppId = $AppId; Name = [string]$SignIn.appDisplayName; Prefix = $Prefix; Hits = 0; First = $When; Last = $When; Ips = [System.Collections.Generic.HashSet[string]]::new(); Places = [System.Collections.Generic.HashSet[string]]::new() }
                            $Success[$GroupKey] = $Group
                        }
                    } else {
                        $Known = $Baseline[$AppId]
                        if ($null -ne $Known -and $Known.Contains($Prefix)) { return }
                        $Group = $Failure[$AppId]
                        if (-not $Group) {
                            $Group = @{ AppId = $AppId; Name = [string]$SignIn.appDisplayName; Hits = 0; First = $When; Last = $When; Ips = [System.Collections.Generic.HashSet[string]]::new(); Places = [System.Collections.Generic.HashSet[string]]::new(); Codes = [System.Collections.Generic.HashSet[int]]::new() }
                            $Failure[$AppId] = $Group
                        }
                        $null = $Group.Codes.Add($Code)
                    }
                    $Group['Hits']++
                    if (-not $Group['Name'] -and $SignIn.appDisplayName) { $Group['Name'] = [string]$SignIn.appDisplayName }
                    if ($When -lt $Group['First']) { $Group['First'] = $When }
                    if ($When -gt $Group['Last']) { $Group['Last'] = $When }
                    $null = $Group.Ips.Add($Ip)
                    if ($Place) { $null = $Group.Places.Add($Place) }
                } }
        } catch {
            $Err = (Get-CippException -Exception $_).NormalizedError
            if ((Get-CIPPAlertFailureSeverity -ErrorText $Err) -eq 'Info' -or $Err -match 'NonPremiumTenant|premium') {
                Write-LogMessage -API 'Alerts' -tenant $TenantFilter -message 'Service principal sign-in anomaly: sign-in logs need Entra ID P1; this tenant was skipped.' -sev Warning
            } else {
                Write-LogMessage -API 'Alerts' -tenant $TenantFilter -message "Service principal sign-in anomaly: could not read sign-ins: $Err" -sev (Get-CIPPAlertFailureSeverity -ErrorText $Err)
            }
            return
        }

        $Rows = [System.Collections.Generic.List[object]]::new()
        foreach ($Group in $IocHits.Values) {
            $Name = if ($Group.Name) { $Group.Name } elseif ($KnownRows[$Group.AppId]) { [string]$KnownRows[$Group.AppId].AppDisplayName } else { $Group.AppId }
            $Rows.Add([pscustomobject]@{
                    Id             = "IoC|$($Group.AppId)|$($Group.Ip)|$($Group.Day)"
                    Reason         = 'IoC'
                    AppDisplayName = $Name
                    AppId          = $Group.AppId
                    IPs            = $Group.Ip
                    Count          = $Group.Hits
                    FirstSeen      = $Group.First.ToString('yyyy-MM-ddTHH:mm:ssZ')
                    LastSeen       = $Group.Last.ToString('yyyy-MM-ddTHH:mm:ssZ')
                    Location       = @($Group.Places) -join '; '
                    Tenant         = $TenantFilter
                    Message        = "App '$Name' ($($Group.AppId)) had $($Group.Hits) sign-in(s), $($Group.Succeeded) successful, from $($Group.Ip), an IP on the indicator-of-compromise list. If any succeeded, treat the app's client secrets and certificates as stolen: rotate them and review what the app did."
                })
        }

        # Apps whose IP range is no signal: vendor-owned, or already seen on RoamingPrefixes or more ranges.
        $Roaming = @{}
        foreach ($AppId in @($Success.Values | ForEach-Object { $_.AppId } | Select-Object -Unique)) {
            $Owner = if ($Owners[$AppId]) { $Owners[$AppId] } elseif ($KnownRows[$AppId]) { [string]$KnownRows[$AppId].OwnerTenantId } else { '' }
            $Known = $Baseline[$AppId]
            $Roaming[$AppId] = ($Owner -and -not $OwnTenants.Contains($Owner)) -or ($null -ne $Known -and $Known.Count -ge $RoamingPrefixes)
        }

        $Learned = @{}
        if ($Seeded) {
            foreach ($Hit in $CountryHits.Values) {
                if (-not $Roaming[$Hit.AppId]) { continue }
                $KnownCountries = $Countries[$Hit.AppId]
                if ($null -eq $KnownCountries -or $KnownCountries.Contains($Hit.Country)) { continue }
                $Name = if ($Hit.Name) { $Hit.Name } elseif ($KnownRows[$Hit.AppId]) { [string]$KnownRows[$Hit.AppId].AppDisplayName } else { $Hit.AppId }
                $Ips = [string[]]@($Hit.Ips)
                [Array]::Sort($Ips)
                $Seen = [string[]]@($KnownCountries)
                [Array]::Sort($Seen)
                $Rows.Add([pscustomobject]@{
                        Id             = "NewCountry|$($Hit.AppId)|$($Hit.Country)"
                        Reason         = 'NewCountry'
                        AppDisplayName = $Name
                        AppId          = $Hit.AppId
                        IPs            = $Ips -join ', '
                        Count          = $Hit.Hits
                        FirstSeen      = $Hit.First.ToString('yyyy-MM-ddTHH:mm:ssZ')
                        LastSeen       = $Hit.Last.ToString('yyyy-MM-ddTHH:mm:ssZ')
                        Location       = @($Hit.Places) -join '; '
                        Tenant         = $TenantFilter
                        Message        = "App '$Name' ($($Hit.AppId)) signed in successfully $($Hit.Hits) time(s) from $($Hit.Country), a country it has not signed in from before (known: $($Seen -join ', ')), from $($Ips -join ', '). This app signs in from changing cloud IP ranges, so only a new country is reported. If its owner does not expect this, its client secret or certificate may be stolen: rotate the app's credentials and review its activity."
                    })
            }
            foreach ($Group in $Success.Values) {
                if ($Roaming[$Group.AppId]) { continue }
                $Known = $Baseline[$Group.AppId]
                if ($null -ne $Known -and $Known.Contains($Group.Prefix)) { continue }
                $Name = if ($Group.Name) { $Group.Name } elseif ($KnownRows[$Group.AppId]) { [string]$KnownRows[$Group.AppId].AppDisplayName } else { $Group.AppId }
                $Ips = [string[]]@($Group.Ips)
                [Array]::Sort($Ips)
                $Where = @($Group.Places) -join '; '
                $Rows.Add([pscustomobject]@{
                        Id             = "NewIP|$($Group.AppId)|$($Group.Prefix)"
                        Reason         = 'NewIP'
                        AppDisplayName = $Name
                        AppId          = $Group.AppId
                        IPs            = $Ips -join ', '
                        Count          = $Group.Hits
                        FirstSeen      = $Group.First.ToString('yyyy-MM-ddTHH:mm:ssZ')
                        LastSeen       = $Group.Last.ToString('yyyy-MM-ddTHH:mm:ssZ')
                        Location       = $Where
                        Tenant         = $TenantFilter
                        Message        = "App '$Name' ($($Group.AppId)) signed in successfully $($Group.Hits) time(s) from $($Ips -join ', ')$(if ($Where) { " ($Where)" }), in range $($Group.Prefix) $(if ($null -ne $Known) { 'that this app has not signed in from before' } else { 'on its first sign-in since monitoring began' }). If the app's owner does not expect this, its client secret or certificate may be stolen: rotate the app's credentials and review its activity."
                    })
            }
            foreach ($Group in $Failure.Values) {
                if ($Group.Hits -lt $Threshold) { continue }
                $Name = if ($Group.Name) { $Group.Name } elseif ($KnownRows[$Group.AppId]) { [string]$KnownRows[$Group.AppId].AppDisplayName } else { $Group.AppId }
                $Ips = [string[]]@($Group.Ips)
                [Array]::Sort($Ips)
                $Codes = [int[]]@($Group.Codes)
                [Array]::Sort($Codes)
                $Rows.Add([pscustomobject]@{
                        Id             = "FailureBurst|$($Group.AppId)|$($Group.First.ToString('yyyy-MM-dd'))"
                        Reason         = 'FailureBurst'
                        AppDisplayName = $Name
                        AppId          = $Group.AppId
                        IPs            = $Ips -join ', '
                        Count          = $Group.Hits
                        FirstSeen      = $Group.First.ToString('yyyy-MM-ddTHH:mm:ssZ')
                        LastSeen       = $Group.Last.ToString('yyyy-MM-ddTHH:mm:ssZ')
                        Location       = @($Group.Places) -join '; '
                        Tenant         = $TenantFilter
                        Message        = "$($Group.Hits) sign-ins as app '$Name' ($($Group.AppId)) failed with an invalid or expired client secret (error $($Codes -join ', ')) from $($Ips.Count) IP(s) outside its known ranges: $($Ips -join ', '). Someone may be guessing or replaying a secret for this app: check where its secrets are stored and rotate them."
                    })
            }
        }

        $CmdletName = [string]$MyInvocation.MyCommand
        $Notify = @(Write-AlertTrace -cmdletName $CmdletName -tenantFilter $TenantFilter -data @($Rows) -Append | Where-Object { $_ })

        # Recorded after the lifecycle write, so a failure above re-raises next run (the lifecycle de-duplicates).
        $NowIso = $Now.ToString('o')
        $Entities = [System.Collections.Generic.List[hashtable]]::new()
        foreach ($Group in $Success.Values) {
            $Set = $Baseline[$Group.AppId]
            if ($null -eq $Set) {
                $Set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                $Baseline[$Group.AppId] = $Set
            }
            # A roaming app's ranges only filter its failures; cap them so the row stays under the 64 KB property limit.
            if (-not $Roaming[$Group.AppId] -or $Set.Count -lt 500) { $null = $Set.Add($Group.Prefix) }
            $Entry = $Learned[$Group.AppId]
            if (-not $Entry) {
                $Entry = @{ Name = $Group.Name; Last = $Group.Last }
                $Learned[$Group.AppId] = $Entry
            }
            if ($Group.Last -gt $Entry.Last) { $Entry.Last = $Group.Last }
            if (-not $Entry.Name -and $Group.Name) { $Entry.Name = $Group.Name }
        }
        foreach ($Hit in $CountryHits.Values) {
            $CountrySet = $Countries[$Hit.AppId]
            if ($null -eq $CountrySet) {
                $CountrySet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                $Countries[$Hit.AppId] = $CountrySet
            }
            $null = $CountrySet.Add($Hit.Country)
        }
        foreach ($AppId in $Learned.Keys) {
            $Old = $KnownRows[$AppId]
            $Prefixes = [string[]]@($Baseline[$AppId])
            [Array]::Sort($Prefixes)
            $AppCountries = [string[]]@($Countries[$AppId] | Where-Object { $_ })
            [Array]::Sort($AppCountries)
            $Entities.Add(@{
                    PartitionKey   = $Keys.Primary
                    RowKey         = $AppId
                    AppDisplayName = if ($Learned[$AppId].Name) { [string]$Learned[$AppId].Name } else { [string]$Old.AppDisplayName }
                    Prefixes       = [string](ConvertTo-Json -InputObject @($Prefixes) -Compress)
                    Countries      = [string](ConvertTo-Json -InputObject @($AppCountries) -Compress)
                    OwnerTenantId  = if ($Owners[$AppId]) { [string]$Owners[$AppId] } else { [string]$Old.OwnerTenantId }
                    FirstSeen      = if ($Old.FirstSeen) { [string]$Old.FirstSeen } else { $NowIso }
                    LastSeen       = $Learned[$AppId].Last.ToString('o')
                    Seeded         = if ($Old) { [bool]$Old.Seeded } else { -not $Seeded }
                })
        }
        $Entities.Add(@{
                PartitionKey = $Keys.Primary
                RowKey       = '_seeded'
                SeededUtc    = if ($Marker.SeededUtc) { [string]$Marker.SeededUtc } else { $NowIso }
                LastRunUtc   = $NowIso
            })
        Add-CIPPAzDataTableEntity @Table -Force -Entity $Entities.ToArray() | Out-Null

        if (-not $Seeded) {
            Write-LogMessage -API 'Alerts' -tenant $TenantFilter -message "Service principal sign-in anomaly: first run, learned $($Learned.PSBase.Count) app(s) silently." -sev Info
        }
        $Notify
    } catch {
        $ErrorData = Get-CippException -Exception $_
        Write-LogMessage -API 'Alerts' -tenant $TenantFilter -message "Service principal sign-in anomaly check failed: $($ErrorData.NormalizedError)" -sev (Get-CIPPAlertFailureSeverity -ErrorText "$($ErrorData.NormalizedError) $_") -LogData $ErrorData
    }
}
