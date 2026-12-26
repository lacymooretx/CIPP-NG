function Push-TenantBriefGenerate {
    <#
    .FUNCTIONALITY
        Entrypoint
    .SYNOPSIS
        One tenant's daily brief, queued by Start-TenantBriefTimer (Aspendora fork, CIPP-58).
    .DESCRIPTION
        Activity wrapper: the orchestrator hands an $Item, New-CIPPTenantBrief takes -TenantFilter and logs its own
        outcome. Errors are logged per tenant so one failing client does not hide the others.
    #>
    param($Item)
    try {
        New-CIPPTenantBrief -TenantFilter $Item.TenantFilter | Out-Null
    } catch {
        Write-LogMessage -API 'TenantBrief' -tenant $Item.TenantFilter -message "Daily brief failed: $($_.Exception.Message)" -Sev 'Error' -LogData (Get-CippException -Exception $_)
    }
}
