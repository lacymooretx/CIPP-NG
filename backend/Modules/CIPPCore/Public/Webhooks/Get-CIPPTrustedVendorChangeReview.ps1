function Get-CIPPTrustedVendorChangeReview {
    <#
    .SYNOPSIS
        Decides whether an email-security change made by a trusted vendor's application is routine.
    .DESCRIPTION
        Aspendora fork addition (Vikunja CIPP-32). A trusted vendor (Get-CIPPAuditActorClass TrustedVendor, e.g.
        Avanan) keeps its own entries in the tenant up to date. Only these changes are routine:
          - Set-HostedConnectionFilterPolicy that sets only IPAllowList, where the new list still holds every entry the
            ConnectionFilterIPAllowListAdd standard adds (SMTP2GO) and holds nothing outside that standard's
            IPAllowListAdd and ApprovedEntries;
          - New/Set-TenantAllowBlockListSpoofItems that blocks, or allows only sending infrastructure in the vendor's
            SenderDomains;
          - New-TenantAllowBlockListItems that blocks, or allows only senders or URLs in the vendor's SenderDomains.
        Anything else, or anything that cannot be read, is not routine and still alerts. Reasons say why.
    .PARAMETER Operation
        The audit record's Operation (the cmdlet).
    .PARAMETER Parameters
        The audit record's Parameters (Name / Value pairs).
    .PARAMETER Vendor
        The vendor definition: Name and SenderDomains.
    .PARAMETER TenantFilter
        The tenant, to find the ConnectionFilterIPAllowListAdd standard that applies.
    .PARAMETER Settings
        That standard's settings, when already known.
    .FUNCTIONALITY
        Internal
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Operation,
        $Parameters,
        [Parameter(Mandatory = $true)]$Vendor,
        [string]$TenantFilter,
        $Settings
    )

    $Reasons = [System.Collections.Generic.List[string]]::new()
    $Noise = @('Confirm', 'Force', 'ErrorAction', 'WarningAction', 'Verbose', 'Debug')
    $Params = @{}
    foreach ($Param in @($Parameters)) {
        if ($Param -and $Param.Name -and $Param.Name -notin $Noise) { $Params[[string]$Param.Name] = [string]$Param.Value }
    }
    $Domains = @(foreach ($Domain in @($Vendor.SenderDomains)) { if ($Domain) { ([string]$Domain).Trim().TrimStart('.').ToLowerInvariant() } })
    $Split = { param($Value) @(foreach ($Item in ([string]$Value -split '[;,]')) { if ($Item.Trim()) { $Item.Trim() } }) }
    $IsVendorHost = {
        param($HostName)
        $HostName = ([string]$HostName).Trim().TrimStart('*').TrimStart('.').ToLowerInvariant()
        if (-not $HostName) { return $false }
        foreach ($Domain in $Domains) { if ($HostName -eq $Domain -or $HostName.EndsWith(".$Domain")) { return $true } }
        $false
    }
    $Unexpected = { param([string[]]$Allowed) @(foreach ($Key in $Params.Keys) { if ($Key -notin $Allowed) { $Key } }) }
    $IsTrue = { param($Value) [string]$Value -in @('True', '1', '$true') }

    switch -Regex ($Operation) {
        '^Set-HostedConnectionFilterPolicy$' {
            $Extra = & $Unexpected @('Identity', 'IPAllowList')
            if ($Extra) { $Reasons.Add("it also changed $($Extra -join ', ')") }
            if (-not $Params.ContainsKey('IPAllowList')) { $Reasons.Add('it did not set IPAllowList'); break }
            $Raw = $Params['IPAllowList']
            if ($Raw -match '[=@{}]') { $Reasons.Add("the IPAllowList change could not be read ($Raw)"); break }
            if (-not $PSBoundParameters.ContainsKey('Settings')) {
                $Settings = @(Get-CIPPStandards -TenantFilter $TenantFilter | Where-Object { $_.Standard -eq 'ConnectionFilterIPAllowListAdd' }).Settings
            }
            if (@($Settings | Where-Object { $_ }).Count -eq 0) { $Reasons.Add('no connection filter allow list standard applies to this tenant, so the list cannot be checked'); break }
            $NewList = & $Split $Raw
            $NewSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($Entry in $NewList) { $null = $NewSet.Add(($Entry -replace '/32$', '')) }
            $Removed = @(foreach ($Setting in @($Settings)) {
                    foreach ($Item in @($Setting.IPAllowListAdd)) {
                        $Value = "$($Item.value ?? $Item)".Trim() -replace '/32$', ''
                        if ($Value -and -not $NewSet.Contains($Value)) { $Value }
                    }
                })
            if ($Removed) { $Reasons.Add("it removed standard (SMTP2GO) entries: $(@($Removed | Select-Object -Unique) -join ', ')") }
            $Review = Get-CIPPConnectionFilterAllowListReview -TenantFilter $TenantFilter -Entries $NewList -Settings $Settings
            if (@($Review.Unexpected).Count -gt 0) { $Reasons.Add("the list holds entries the standard does not approve: $(@($Review.Unexpected) -join ', ')") }
        }
        '^(New|Set)-TenantAllowBlockListSpoofItems$' {
            $Extra = & $Unexpected @('Identity', 'Ids', 'SpoofType', 'SpoofedUser', 'SendingInfrastructure', 'Action')
            if ($Extra) { $Reasons.Add("it also set $($Extra -join ', ')") }
            if ($Params['Action'] -eq 'Block') { break }
            if ($Params['Action'] -ne 'Allow') { $Reasons.Add("the action is '$($Params['Action'])', not Block or Allow"); break }
            $Infrastructure = & $Split $Params['SendingInfrastructure']
            if (-not $Infrastructure) { $Reasons.Add('it allows a spoofed sender without naming the sending infrastructure'); break }
            $Foreign = @(foreach ($Item in $Infrastructure) { if (-not (& $IsVendorHost $Item)) { $Item } })
            if ($Foreign) { $Reasons.Add("it allows spoofing from infrastructure that is not $($Vendor.Name)'s: $($Foreign -join ', ')") }
        }
        '^New-TenantAllowBlockListItems$' {
            $Extra = & $Unexpected @('ListType', 'ListSubType', 'Entries', 'Allow', 'Block', 'ExpirationDate', 'NoExpiration', 'RemoveAfter', 'Notes')
            if ($Extra) { $Reasons.Add("it also set $($Extra -join ', ')") }
            if ((& $IsTrue $Params['Block']) -and -not (& $IsTrue $Params['Allow'])) { break }
            if (-not (& $IsTrue $Params['Allow'])) { $Reasons.Add('it neither blocks nor allows'); break }
            if ($Params['ListType'] -notin @('Sender', 'Url')) { $Reasons.Add("it allows $($Params['ListType']) entries, which cannot be matched to $($Vendor.Name)"); break }
            $Entries = & $Split $Params['Entries']
            if (-not $Entries) { $Reasons.Add('it allows entries the audit record does not list'); break }
            $Foreign = @(foreach ($Entry in $Entries) {
                    $HostName = if ($Params['ListType'] -eq 'Sender') { ($Entry -split '@')[-1] } else { (($Entry -replace '^[a-z]+://', '') -split '[/:?]')[0] }
                    if (-not (& $IsVendorHost $HostName)) { $Entry }
                })
            if ($Foreign) { $Reasons.Add("it allows entries that are not $($Vendor.Name)'s: $($Foreign -join ', ')") }
        }
        default {
            $Reasons.Add("$Operation is not one of the routine $($Vendor.Name) changes")
        }
    }

    [pscustomobject]@{
        Routine = ($Reasons.Count -eq 0)
        Reasons = @($Reasons)
    }
}
