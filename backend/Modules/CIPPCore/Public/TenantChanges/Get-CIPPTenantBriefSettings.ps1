function Get-CIPPTenantBriefSettings {
    <#
    .SYNOPSIS
        Settings for the daily AI tenant brief, with defaults for anything not saved.
    .DESCRIPTION
        One row in the CippTenantBrief table (PartitionKey Settings, RowKey Config). Enabled defaults to true, so the
        daily job writes briefs for every Managed Client once the Anthropic key is in the Key Vault. EmailEnabled
        defaults to false. Aspendora fork addition (Vikunja CIPP-58, stage 2).
    .FUNCTIONALITY
        Internal
    #>
    [CmdletBinding()]
    param()

    $Table = Get-CIPPTable -TableName 'CippTenantBrief'
    $Row = try { Get-CIPPAzDataTableEntity @Table -Filter "PartitionKey eq 'Settings' and RowKey eq 'Config'" } catch { $null }
    [pscustomobject]@{
        Enabled      = -not ($Row -and $Row.Enabled -eq $false)
        EmailEnabled = [bool]($Row -and $Row.EmailEnabled -eq $true)
        Recipient    = [string]$Row.Recipient
        Model        = $(if ($Row.Model) { [string]$Row.Model } else { 'claude-opus-5-6' })
    }
}
