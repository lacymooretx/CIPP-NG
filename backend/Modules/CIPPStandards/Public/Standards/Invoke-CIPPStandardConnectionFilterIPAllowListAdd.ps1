function Invoke-CIPPStandardConnectionFilterIPAllowListAdd {
    <#
    .FUNCTIONALITY
        Internal
    .COMPONENT
        (APIName) ConnectionFilterIPAllowListAdd
    .SYNOPSIS
        (Label) Add entries to the connection filter IP allow list
    .DESCRIPTION
        (Helptext) Adds IP addresses or CIDR ranges to the connection filter IP allow list and keeps every existing entry. Approved entries are accepted exceptions for CIS 2.1.12 and ORCA114; any other entry is reported. Mail from these addresses skips spam filtering. Do not combine with 'Ensure connection filter IP allow list is empty'.
        (DocsDescription) Adds the listed IPv4 addresses or CIDR ranges (/24 to /32) to the IP allow list of the Default hosted connection filter policy. Only missing entries are added; existing entries are never removed. Approved entries are accepted exceptions for CIS 2.1.12 and ORCA114; any other entry is reported. Mail from listed addresses skips spam filtering but is still scanned for malware and high confidence phishing. CIS recommends an empty list, so only add senders the organization accepts that exposure for. Do not combine with the 'Ensure connection filter IP allow list is empty' standard, which clears the list.
    .NOTES
        CAT
            Defender Standards
        TAG
        EXECUTIVETEXT
            Keeps approved mail relay addresses on the Exchange Online connection filter allow list so their mail is not treated as spam. Existing allow list entries are preserved. Mail from these addresses bypasses spam filtering, so the list should stay limited to senders the organization relies on.
        ADDEDCOMPONENT
            {"type":"autoComplete","multiple":true,"creatable":true,"required":true,"label":"IPv4 addresses or CIDR ranges to add (/24 to /32)","name":"standards.ConnectionFilterIPAllowListAdd.IPAllowListAdd"}
            {"type":"autoComplete","multiple":true,"creatable":true,"required":false,"label":"Other approved entries (not added, but accepted when found)","name":"standards.ConnectionFilterIPAllowListAdd.ApprovedEntries"}
        IMPACT
            Medium Impact
        ADDEDDATE
            2026-12-02
        POWERSHELLEQUIVALENT
            Set-HostedConnectionFilterPolicy -Identity Default -IPAllowList @{Add='192.0.2.0/24'}
        RECOMMENDEDBY
        REQUIREDCAPABILITIES
            "EXCHANGE_S_STANDARD"
            "EXCHANGE_S_ENTERPRISE"
            "EXCHANGE_S_STANDARD_GOV"
            "EXCHANGE_S_ENTERPRISE_GOV"
            "EXCHANGE_LITE"
        UPDATECOMMENTBLOCK
            Run the Tools\Update-StandardsComments.ps1 script to update this comment block
    .LINK
        https://docs.cipp.app/user-documentation/tenant/standards/alignment/templates/available-standards
    #>

    param($Tenant, $Settings)

    $TestResult = Test-CIPPStandardLicense -StandardName 'ConnectionFilterIPAllowListAdd' -TenantFilter $Tenant -Preset Exchange
    if ($TestResult -eq $false) { return $true }

    $Wanted = @(foreach ($Item in @($Settings.IPAllowListAdd)) {
            $Entry = "$($Item.value ?? $Item)".Trim()
            if ($Entry) { $Entry }
        }) | Select-Object -Unique
    $Wanted = @($Wanted)
    if ($Wanted.Count -eq 0) {
        Write-LogMessage -API 'Standards' -tenant $Tenant -message 'ConnectionFilterIPAllowListAdd: no IP addresses are configured.' -sev Error
        return
    }

    # Exchange only accepts single IPv4 addresses and /24 to /32 ranges here. Refuse the whole run
    # on a bad entry rather than widening the allow list by guesswork.
    $Invalid = @($Wanted | Where-Object {
            $Address, $Mask = $_ -split '/', 2
            $Parsed = $null
            $Address -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or
            -not [System.Net.IPAddress]::TryParse($Address, [ref]$Parsed) -or
            ($null -ne $Mask -and $Mask -notmatch '^(2[4-9]|3[0-2])$')
        })
    if ($Invalid.Count -gt 0) {
        Write-LogMessage -API 'Standards' -tenant $Tenant -message "ConnectionFilterIPAllowListAdd: entries must be IPv4 addresses or /24 to /32 ranges. Invalid: $($Invalid -join ', ')" -sev Error
        return
    }

    try {
        $CurrentState = New-ExoRequest -tenantid $Tenant -cmdlet 'Get-HostedConnectionFilterPolicy' -cmdParams @{ Identity = 'Default' }
        if (-not $CurrentState) { throw 'The Default connection filter policy was not returned.' }
    } catch {
        $ErrorMessage = Get-CippException -Exception $_
        Write-LogMessage -API 'Standards' -tenant $Tenant -message "ConnectionFilterIPAllowListAdd: Failed to get connection filter policy. Error: $($ErrorMessage.NormalizedError)" -sev Error -LogData $ErrorMessage
        return
    }

    # Exchange stores a single address with or without /32, so compare without it.
    $Existing = @($CurrentState.IPAllowList | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { "$_".Trim() -replace '/32$', '' })
    $Missing = @($Wanted | Where-Object { ($_ -replace '/32$', '') -notin $Existing })

    if ($Settings.remediate -eq $true) {
        if ($Missing.Count -eq 0) {
            Write-LogMessage -API 'Standards' -tenant $Tenant -message 'Connection filter IP allow list already contains all configured entries.' -sev Info
        } else {
            try {
                $null = New-ExoRequest -tenantid $Tenant -cmdlet 'Set-HostedConnectionFilterPolicy' -cmdParams @{
                    Identity    = 'Default'
                    IPAllowList = @{ '@odata.type' = '#Exchange.GenericHashTable'; Add = $Missing }
                }
                Write-LogMessage -API 'Standards' -tenant $Tenant -message "Added to the connection filter IP allow list: $($Missing -join ', ')" -sev Info
                $Missing = @()
            } catch {
                $ErrorMessage = Get-CippException -Exception $_
                Write-LogMessage -API 'Standards' -tenant $Tenant -message "Failed to add to the connection filter IP allow list. Error: $($ErrorMessage.NormalizedError)" -sev Error -LogData $ErrorMessage
            }
        }
    }

    if ($Settings.alert -eq $true) {
        if ($Missing.Count -eq 0) {
            Write-LogMessage -API 'Standards' -tenant $Tenant -message 'Connection filter IP allow list contains all configured entries.' -sev Info
        } else {
            Write-StandardsAlert -message "Connection filter IP allow list is missing: $($Missing -join ', ')" -object @{ Missing = $Missing } -tenant $Tenant -standardName 'ConnectionFilterIPAllowListAdd' -standardId $Settings.standardId
        }
    }

    if ($Settings.report -eq $true) {
        $Review = Get-CIPPConnectionFilterAllowListReview -TenantFilter $Tenant -Entries $CurrentState.IPAllowList -Settings $Settings
        $CurrentValue = [PSCustomObject]@{ MissingEntries = ($Missing -join ', '); UnexpectedEntries = ($Review.Unexpected -join ', ') }
        $ExpectedValue = [PSCustomObject]@{ MissingEntries = ''; UnexpectedEntries = '' }
        Set-CIPPStandardsCompareField -FieldName 'standards.ConnectionFilterIPAllowListAdd' -CurrentValue $CurrentValue -ExpectedValue $ExpectedValue -TenantFilter $Tenant
    }
}
