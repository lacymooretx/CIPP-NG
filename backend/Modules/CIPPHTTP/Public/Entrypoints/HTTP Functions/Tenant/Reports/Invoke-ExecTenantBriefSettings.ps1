function Invoke-ExecTenantBriefSettings {
    <#
    .FUNCTIONALITY
        Entrypoint,AnyTenant
    .ROLE
        CIPP.AppSettings.ReadWrite
    .SYNOPSIS
        Save the daily AI brief settings, or write today's brief for one tenant now
    .DESCRIPTION
        Action Save stores Enabled (the daily job runs for Managed Clients), EmailEnabled (email each brief with changes;
        off by default), Recipient (blank uses the CIPP notification email) and Model (a Claude model id). Action RunNow
        writes today's brief for tenantFilter now, replacing any brief already written today, and returns it. Neither
        action changes anything in a tenant. Aspendora fork addition (Vikunja CIPP-58, stage 2).
    #>
    [CmdletBinding()]
    param($Request, $TriggerMetadata)

    $APIName = $Request.Params.CIPPEndpoint
    $Headers = $Request.Headers
    # Save or RunNow.
    $Action = [string]$Request.Body.Action
    # RunNow only: the tenant to write a brief for.
    $TenantFilter = $Request.Body.tenantFilter
    # Save only: email address for briefs. Blank uses the CIPP notification email.
    $Recipient = ([string]$Request.Body.Recipient).Trim()
    # Save only: Claude model id. Blank keeps the default (claude-opus-5-6).
    $Model = ([string]$Request.Body.Model).Trim()

    if ($Action -notin 'Save', 'RunNow') {
        return ([HttpResponseContext]@{ StatusCode = [HttpStatusCode]::BadRequest; Body = @{ Results = 'Action must be Save or RunNow.' } })
    }
    if ($Action -eq 'RunNow' -and ([string]::IsNullOrWhiteSpace($TenantFilter) -or $TenantFilter -eq 'AllTenants')) {
        return ([HttpResponseContext]@{ StatusCode = [HttpStatusCode]::BadRequest; Body = @{ Results = 'Select a single tenant to write a brief for.' } })
    }
    if ($Action -eq 'Save' -and $Recipient -and $Recipient -notmatch '^[^@\s;,]+@[^@\s;,]+\.[^@\s;,]+$') {
        return ([HttpResponseContext]@{ StatusCode = [HttpStatusCode]::BadRequest; Body = @{ Results = 'Recipient must be one email address, or blank.' } })
    }
    if ($Action -eq 'Save' -and $Model -and $Model -notmatch '^claude-[a-z0-9-]+$') {
        return ([HttpResponseContext]@{ StatusCode = [HttpStatusCode]::BadRequest; Body = @{ Results = 'Model must be a Claude model id such as claude-opus-5-6, or blank.' } })
    }

    try {
        if ($Action -eq 'Save') {
            $Table = Get-CIPPTable -TableName 'CippTenantBrief'
            $Entity = @{
                PartitionKey = 'Settings'
                RowKey       = 'Config'
                # Run the daily brief for Managed Clients.
                Enabled      = $Request.Body.Enabled -eq $true
                # Email each brief that has changes.
                EmailEnabled = $Request.Body.EmailEnabled -eq $true
                Recipient    = $Recipient
                Model        = $Model
            }
            Add-CIPPAzDataTableEntity @Table -Entity $Entity -Force | Out-Null
            $Result = "Daily brief settings saved: daily brief $(if ($Entity.Enabled) { 'on' } else { 'off' }), email $(if ($Entity.EmailEnabled) { 'on' } else { 'off' })."
            Write-LogMessage -headers $Headers -API $APIName -tenant 'Global' -message $Result -Sev 'Info'
        } else {
            $Brief = New-CIPPTenantBrief -TenantFilter $TenantFilter -Force
            if ($Brief.Status -ne 'Written') { throw "The brief could not be written: $($Brief.Reason)" }
            $Result = "Brief written for $($Brief.Tenant) ($($Brief.Day))."
            Write-LogMessage -headers $Headers -API $APIName -tenant $Brief.Tenant -message $Result -Sev 'Info'
        }
        $StatusCode = [HttpStatusCode]::OK
    } catch {
        $ErrorMessage = Get-CippException -Exception $_
        $Result = "Daily brief $Action failed: $($ErrorMessage.NormalizedError)"
        $StatusCode = Get-CippErrorStatusCode -ErrorRecord $_
        Write-LogMessage -headers $Headers -API $APIName -tenant $(if ($Action -eq 'RunNow') { $TenantFilter } else { 'Global' }) -message $Result -Sev $(if ([int]$StatusCode -lt 500) { 'Warning' } else { 'Error' }) -LogData $ErrorMessage
    }

    return ([HttpResponseContext]@{
            StatusCode = $StatusCode
            Body       = @{ Results = $Result }
        })
}
