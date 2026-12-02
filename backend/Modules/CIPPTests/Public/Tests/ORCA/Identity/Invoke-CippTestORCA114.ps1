function Invoke-CippTestORCA114 {
    <#
    .SYNOPSIS
    No IP Allow Lists have been configured
    #>
    param($Tenant)

    $Common = @{ TenantFilter = $Tenant; TestId = 'ORCA114'; TestType = 'Identity'; Risk = 'High'; Name = 'No IP Allow Lists have been configured'; UserImpact = 'High'; ImplementationEffort = 'Low'; Category = 'Anti-Spam' }

    try {
        $Policies = @(Get-CIPPTestData -TenantFilter $Tenant -Type 'ExoHostedConnectionFilterPolicy').Where({ $null -ne $_ })

        if ($Policies.Count -eq 0) {
            Add-CippTestResult @Common -Status 'Skipped' -ResultMarkdown 'ExoHostedConnectionFilterPolicy cache not found. Please refresh the cache for this tenant.'
            return
        }

        # Entries approved in the ConnectionFilterIPAllowListAdd standard are accepted exceptions; anything else fails.
        $Review = Get-CIPPConnectionFilterAllowListReview -TenantFilter $Tenant -Entries @($Policies.IPAllowList)

        if ($Review.Unexpected.Count -gt 0) {
            $Status = 'Failed'
            $Result = "$($Review.Unexpected.Count) connection filter IP allow list entries are not approved:`n`n- $($Review.Unexpected -join "`n- ")`n`nRemove each one, or approve it in the 'Add entries to the connection filter IP allow list' standard."
        } elseif ($Review.Approved.Count -gt 0) {
            $Status = 'Passed'
            $Result = 'Passed with approved exceptions: every connection filter IP allow list entry is approved.'
        } else {
            $Status = 'Passed'
            $Result = 'The connection filter IP allow list is empty.'
        }
        if ($Review.Approved.Count -gt 0) {
            $Result += "`n`n**Approved exceptions ($($Review.Approved.Count)):** $($Review.Approved -join ', ')"
        }

        Add-CippTestResult @Common -Status $Status -ResultMarkdown $Result
    } catch {
        $ErrorMessage = Get-CippException -Exception $_
        Write-LogMessage -API 'Tests' -tenant $Tenant -message "Failed to run test: $($ErrorMessage.NormalizedError)" -sev Error -LogData $ErrorMessage
        Add-CippTestResult @Common -Status 'Failed' -ResultMarkdown "Test failed: $($ErrorMessage.NormalizedError)"
    }
}
