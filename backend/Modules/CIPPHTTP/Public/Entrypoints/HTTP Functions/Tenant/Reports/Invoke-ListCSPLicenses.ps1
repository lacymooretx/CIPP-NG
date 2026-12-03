function Invoke-ListCSPLicenses {
    <#
    .FUNCTIONALITY
        Entrypoint
    .ROLE
        Tenant.Directory.Read
    .DESCRIPTION
        Lists CSP (Cloud Solution Provider) license subscriptions for a tenant via the enabled CSP integration (Sherweb or External CSP).
    #>
    [CmdletBinding()]
    param($Request, $TriggerMetadata)
    $TenantFilter = $Request.Query.tenantFilter

    $Provider = try { Get-CIPPCSPProvider } catch { 'Sherweb' }
    try {
        # Upstream's External CSP integration serves every tenant when enabled; otherwise the Aspendora fork picks
        # Pax8 or Sherweb from the tenant's mapping.
        if ($Provider -ne 'ExternalCSP') { $Provider = Get-CIPPTenantCSPProvider -TenantFilter $TenantFilter }
        switch ($Provider) {
            'ExternalCSP' { $Result = Invoke-ExternalCSPRequest -Action Subscriptions -TenantFilter $TenantFilter }
            'Pax8' { $Result = Get-Pax8Subscriptions -TenantFilter $TenantFilter }
            'Sherweb' { $Result = Get-SherwebCurrentSubscription -TenantFilter $TenantFilter }
            default {
                $Result = 'No CSP mapping found for this tenant. Map it to Pax8 or Sherweb in Settings > Integrations.'
                $StatusCode = [HttpStatusCode]::BadRequest
            }
        }
        if (-not $StatusCode) { $StatusCode = [HttpStatusCode]::OK }
    } catch {
        $Reason = $_.Exception.Message
        $Result = if ($Provider -eq 'ExternalCSP') {
            "Could not load CSP licenses. $Reason"
        } elseif ($Reason -eq 'No Sherweb mapping found') {
            'This tenant is not mapped to a Sherweb customer. Map it under Integrations > Sherweb > Tenant Mapping.'
        } else {
            "Could not load CSP licenses from $(if ($Provider) { $Provider } else { 'the CSP' }). Check that the integration is enabled and its credentials are valid. $Reason"
        }
        $StatusCode = Get-CippErrorStatusCode -ErrorRecord $_
    }

    return [HttpResponseContext]@{
        StatusCode = $StatusCode
        Body       = @($Result)
    }
}
