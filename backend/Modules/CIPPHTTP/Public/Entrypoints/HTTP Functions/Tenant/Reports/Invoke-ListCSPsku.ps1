function Invoke-ListCSPsku {
    <#
    .FUNCTIONALITY
        Entrypoint
    .ROLE
        Tenant.Directory.Read
    .DESCRIPTION
        Lists available CSP SKUs and current subscriptions for a tenant via the enabled CSP integration (Sherweb or External CSP).
    #>
    [CmdletBinding()]
    param($Request, $TriggerMetadata)
    $TenantFilter = $Request.Query.tenantFilter
    $CurrentSkuOnly = $Request.Query.currentSkuOnly

    try {
        # Upstream's External CSP integration serves every tenant when enabled; otherwise the Aspendora fork picks
        # Pax8 or Sherweb from the tenant's mapping.
        $Provider = if ((Get-CIPPCSPProvider) -eq 'ExternalCSP') { 'ExternalCSP' } else { Get-CIPPTenantCSPProvider -TenantFilter $TenantFilter }
        switch ($Provider) {
            'ExternalCSP' {
                $ExternalAction = if ($CurrentSkuOnly) { 'Subscriptions' } else { 'Catalog' }
                $GraphRequest = Invoke-ExternalCSPRequest -Action $ExternalAction -TenantFilter $TenantFilter
            }
            'Pax8' {
                if ($CurrentSkuOnly) {
                    $GraphRequest = Get-Pax8Subscriptions -TenantFilter $TenantFilter
                } else {
                    $GraphRequest = Get-Pax8Catalog -TenantFilter $TenantFilter
                }
            }
            'Sherweb' {
                if ($CurrentSkuOnly) {
                    $GraphRequest = Get-SherwebCurrentSubscription -TenantFilter $TenantFilter
                } else {
                    $GraphRequest = Get-SherwebCatalog -TenantFilter $TenantFilter
                }
            }
            default {
                $GraphRequest = @()
            }
        }
        $StatusCode = [HttpStatusCode]::OK
    } catch {
        if ($_.Exception.Message -in @('No Sherweb mapping found', 'No Pax8 mapping found')) {
            $GraphRequest = @()
            $StatusCode = [HttpStatusCode]::OK
        } else {
            $GraphRequest = [PSCustomObject]@{
                name = @(@{value = 'Error getting catalog' })
                sku  = $_.Exception.Message
            }
            $StatusCode = [HttpStatusCode]::InternalServerError
        }
    }

    return [HttpResponseContext]@{
        StatusCode = $StatusCode
        Body       = @($GraphRequest)
    }
}
