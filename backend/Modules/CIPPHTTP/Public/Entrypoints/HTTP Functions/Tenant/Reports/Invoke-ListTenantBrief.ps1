function Invoke-ListTenantBrief {
    <#
    .FUNCTIONALITY
        Entrypoint
    .ROLE
        Tenant.Reports.Read
    .SYNOPSIS
        The AI-worded daily brief of what changed in one tenant, with the last 14 days of brief status
    .DESCRIPTION
        Read only. Returns the stored briefs written by the daily brief job (New-CIPPTenantBrief): Latest (the newest
        brief: Day, Status, Text, Reason, Verdict, Writer, GeneratedAt, EmailedTo), History (up to 14 days of Day,
        Status, Verdict and Writer) and Settings (Enabled, EmailEnabled, Recipient, Model). Latest is null when no
        brief has been written yet. Status is Written or AIUnavailable (Reason says why). Aspendora fork addition
        (Vikunja CIPP-58, stage 2).
    #>
    [CmdletBinding()]
    param($Request, $TriggerMetadata)

    $APIName = $Request.Params.CIPPEndpoint
    $Headers = $Request.Headers
    # The tenant to read briefs for. A single tenant is required.
    $TenantFilter = $Request.Query.tenantFilter

    if ([string]::IsNullOrWhiteSpace($TenantFilter) -or $TenantFilter -eq 'AllTenants') {
        return ([HttpResponseContext]@{
                StatusCode = [HttpStatusCode]::BadRequest
                Body       = @{ Results = 'Select a single tenant. Briefs are per tenant.' }
            })
    }

    try {
        $Keys = Get-CIPPTenantPartitionKey -TenantFilter $TenantFilter
        $Table = Get-CIPPTable -TableName 'CippTenantBrief'
        $Rows = foreach ($Key in $Keys.All) { Get-CIPPAzDataTableEntity @Table -Filter "PartitionKey eq '$Key'" }
        $Rows = @($Rows | Where-Object { $_.RowKey } | Sort-Object -Property RowKey -Descending)
        $Latest = if ($Rows.Count) {
            $Row = $Rows[0]
            [pscustomobject]@{
                Day         = [string]$Row.Day
                Status      = [string]$Row.Status
                Text        = [string]$Row.Text
                Reason      = [string]$Row.Reason
                Verdict     = [string]$Row.Verdict
                Writer      = [string]$Row.Writer
                GeneratedAt = Format-CIPPCentralTime -Value $Row.GeneratedAt
                EmailedTo   = [string]$Row.EmailedTo
            }
        } else { $null }
        $History = @(foreach ($Row in $Rows[0..([Math]::Min(13, $Rows.Count - 1))]) {
                if ($null -eq $Row) { continue }
                [pscustomobject]@{ Day = [string]$Row.Day; Status = [string]$Row.Status; Verdict = [string]$Row.Verdict; Writer = [string]$Row.Writer }
            })
        $Body = [pscustomobject]@{
            Latest   = $Latest
            History  = $History
            Settings = Get-CIPPTenantBriefSettings
        }
        $StatusCode = [HttpStatusCode]::OK
    } catch {
        $ErrorMessage = Get-CippException -Exception $_
        Write-LogMessage -headers $Headers -API $APIName -tenant $TenantFilter -message "Failed to read the daily brief: $($ErrorMessage.NormalizedError)" -Sev 'Error' -LogData $ErrorMessage
        $StatusCode = Get-CippErrorStatusCode -ErrorRecord $_
        $Body = @{ Results = "Failed to read the daily brief: $($ErrorMessage.NormalizedError)" }
    }

    return ([HttpResponseContext]@{
            StatusCode = $StatusCode
            Body       = $Body
        })
}
