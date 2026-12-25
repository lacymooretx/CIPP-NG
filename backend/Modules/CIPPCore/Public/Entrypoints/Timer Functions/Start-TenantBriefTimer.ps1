function Start-TenantBriefTimer {
    <#
    .SYNOPSIS
    Daily AI-worded "what changed" brief for each Managed Client tenant (Aspendora fork, CIPP-58)
    .DESCRIPTION
    Queues one TenantBriefGenerate activity per Managed Client tenant (Test-CIPPTenantManaged, fails closed). Turned
    off by Enabled = false in the brief settings. Read only toward tenants.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    if ($PSCmdlet.ShouldProcess('Start-TenantBriefTimer', 'Queue daily briefs for managed tenants')) {
        $PlaceholderPattern = '^(LongApplicationId|AppSecret|RefreshToken|tenantId)$'
        if (-not $env:ApplicationID -or $env:ApplicationID -match $PlaceholderPattern) { return }
        try {
            if (-not (Get-CIPPTenantBriefSettings).Enabled) { return }
            $Batch = foreach ($Tenant in @(Get-Tenants)) {
                if (-not (Test-CIPPTenantManaged -TenantFilter $Tenant.defaultDomainName).IsManaged) { continue }
                @{ FunctionName = 'TenantBriefGenerate'; TenantFilter = $Tenant.defaultDomainName }
            }
            if (-not @($Batch).Count) {
                Write-LogMessage -API 'TenantBrief' -tenant 'Global' -message 'Daily brief: no managed tenants found (managed group empty or unreadable)' -Sev 'Warning'
                return
            }
            Start-CIPPOrchestrator -InputObject @{
                Batch            = @($Batch)
                OrchestratorName = 'TenantBrief'
                AllowCollision   = $false
                Priority         = 9
                SkipLog          = $true
            } | Out-Null
            Write-Information "Daily brief queued for $(@($Batch).Count) managed tenant(s)"
        } catch {
            Write-LogMessage -API 'TenantBrief' -tenant 'Global' -message "Daily brief timer failed: $($_.Exception.Message)" -Sev 'Error' -LogData (Get-CippException -Exception $_)
        }
    }
}
