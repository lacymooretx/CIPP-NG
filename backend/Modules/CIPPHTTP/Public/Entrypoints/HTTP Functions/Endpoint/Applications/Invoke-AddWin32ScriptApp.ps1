function Invoke-AddWin32ScriptApp {
    <#
    .FUNCTIONALITY
        Entrypoint,AnyTenant
    .ROLE
        Endpoint.Application.ReadWrite
    #>
    [CmdletBinding()]
    param($Request, $TriggerMetadata)

    $APIName = $Request.Params.CIPPEndpoint
    $Headers = $Request.Headers

    $Win32ScriptApp = $Request.Body
    $AssignTo = $Win32ScriptApp.AssignTo -eq 'customGroup' ? $Win32ScriptApp.CustomGroup : $Win32ScriptApp.AssignTo
    $ExcludeGroup = $Win32ScriptApp.excludeGroup
    # Group ids from the deploy drawer's single-tenant picker. CustomGroup/excludeGroup still
    # carry the display names for logging and as a fallback if the ids are ever dropped.
    $GroupIds = @($Request.Body.GroupIds | Where-Object { $_ })
    $ExcludeGroupIds = @($Request.Body.ExcludeGroupIds | Where-Object { $_ })

    # Validate required fields
    if ([string]::IsNullOrEmpty($Win32ScriptApp.ApplicationName) -and [string]::IsNullOrEmpty($Win32ScriptApp.applicationName)) {
        return ([HttpResponseContext]@{
                StatusCode = [HttpStatusCode]::BadRequest
                Body       = @{ Results = @('Application name is required') }
            })
    }

    if ([string]::IsNullOrEmpty($Win32ScriptApp.installScript)) {
        return ([HttpResponseContext]@{
                StatusCode = [HttpStatusCode]::BadRequest
                Body       = @{ Results = @('Install script is required') }
            })
    }

    # Use whichever case was provided
    $AppName = if ($Win32ScriptApp.ApplicationName) { $Win32ScriptApp.ApplicationName } else { $Win32ScriptApp.applicationName }

    # Upstream's Resolve-CippBulkSelectedTenant validates the UI's selectedTenants. Aspendora fork: also
    # honor the single-tenant TenantFilter used by the API / MCP, and fail loudly instead of the old
    # silent 200 { Results: null } when no tenant resolves.
    if ($Request.Body.selectedTenants) {
        $Tenants = (Resolve-CippBulkSelectedTenant -Request $Request -SelectedTenants $Request.Body.selectedTenants).defaultDomainName
    } else {
        $AllowedTenants = Test-CIPPAccess -Request $Request -TenantList
        $TenantFilter = $Request.Body.tenantFilter ?? $Request.Query.tenantFilter ?? $Request.Query.TenantFilter
        if ($TenantFilter) {
            $ResolvedTenant = Get-Tenants -IncludeErrors | Where-Object { $_.defaultDomainName -eq $TenantFilter -or $_.customerId -eq $TenantFilter }
            if ($ResolvedTenant -and ($AllowedTenants -contains 'AllTenants' -or $AllowedTenants -contains $ResolvedTenant.customerId)) {
                $Tenants = @($ResolvedTenant.defaultDomainName)
            }
        }
    }

    if (-not $Tenants) {
        return ([HttpResponseContext]@{
                StatusCode = [HttpStatusCode]::BadRequest
                Body       = @{ Results = @('No target tenant resolved. Provide `selectedTenants` (array of {customerId, defaultDomainName}) or a `TenantFilter`, and ensure you have access to it.') }
            })
    }

    $Failed = 0
    $Results = foreach ($Tenant in $Tenants) {
        try {
            $CompleteObject = [PSCustomObject]@{
                tenant                = $Tenant
                Applicationname       = $AppName
                assignTo              = $AssignTo
                excludeGroup          = $ExcludeGroup
                GroupIds              = $GroupIds
                ExcludeGroupIds       = $ExcludeGroupIds
                InstallationIntent    = $Win32ScriptApp.InstallationIntent
                AlsoAvailable         = $Win32ScriptApp.AlsoAvailable
                type                  = 'Win32ScriptApp'
                description           = $Win32ScriptApp.description
                publisher             = $Win32ScriptApp.publisher
                installScript         = $Win32ScriptApp.installScript
                uninstallScript       = $Win32ScriptApp.uninstallScript
                detectionPath         = $Win32ScriptApp.detectionPath
                detectionFile         = $Win32ScriptApp.detectionFile
                detectionScript       = $Win32ScriptApp.detectionScript
                runAsAccount          = if ($Win32ScriptApp.InstallAsSystem) { 'system' } else { 'user' }
                deviceRestartBehavior = if ($Win32ScriptApp.DisableRestart) { 'suppress' } else { 'allow' }
                runAs32Bit            = [bool]$Win32ScriptApp.runAs32Bit
                enforceSignatureCheck = [bool]$Win32ScriptApp.enforceSignatureCheck
            } | ConvertTo-Json -Depth 15

            $Table = Get-CippTable -tablename 'apps'
            $Table.Force = $true
            Add-CIPPAzDataTableEntity @Table -Entity @{
                JSON         = "$CompleteObject"
                RowKey       = "$((New-Guid).GUID)"
                PartitionKey = 'apps'
                status       = 'Not Deployed yet'
            }
            "Successfully added Win32 Script App for $($Tenant) to queue."
            Write-LogMessage -headers $Headers -API $APIName -tenant $Tenant -message "Successfully added Win32 Script App $AppName to queue" -Sev 'Info'
        } catch {
            $Failed++
            Write-LogMessage -headers $Headers -API $APIName -tenant $Tenant -message "Failed to add Win32 Script App $AppName to queue. Error: $($_.Exception.Message)" -Sev 'Error'
            "Failed to add Win32 Script App for $($Tenant) to queue: $($_.Exception.Message)"
        }
    }

    $body = [PSCustomObject]@{ 'Results' = $Results }

    return ([HttpResponseContext]@{
            StatusCode = Get-CippBulkStatusCode -Total @($Tenants).Count -Failed $Failed
            Body       = $body
        })
}
