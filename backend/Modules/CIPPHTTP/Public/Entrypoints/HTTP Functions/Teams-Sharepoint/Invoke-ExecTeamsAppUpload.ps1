function Invoke-ExecTeamsAppUpload {
    <#
    .FUNCTIONALITY
        Entrypoint
    .ROLE
        Teams.Config.ReadWrite
    .SYNOPSIS
        Upload a custom Teams app package to a tenant's org app catalog
    .DESCRIPTION
        Publishes a Teams app package (.zip with manifest.json) to the tenant's org app catalog. An app already in the
        catalog with the same manifest id gets the package as a new version. Microsoft only accepts this with a delegated
        token (AppCatalog.ReadWrite.All and the Teams Administrator role). Pinning the app is done separately in the
        Teams app setup policy.
    #>
    [CmdletBinding()]
    param($Request, $TriggerMetadata)
    $APIName = $Request.Params.CIPPEndpoint
    $Headers = $Request.Headers
    $TenantFilter = $Request.Body.tenantFilter
    # The app package (.zip) as a base64 string
    $AppPackage = $Request.Body.AppPackage

    if (-not $TenantFilter) {
        return ([HttpResponseContext]@{ StatusCode = [HttpStatusCode]::BadRequest; Body = @{ Results = 'tenantFilter is required' } })
    }
    if (-not $AppPackage) {
        return ([HttpResponseContext]@{ StatusCode = [HttpStatusCode]::BadRequest; Body = @{ Results = 'AppPackage is required: the app .zip as a base64 string' } })
    }

    try {
        try {
            $Bytes = [System.Convert]::FromBase64String([string]$AppPackage)
        } catch {
            throw [System.ArgumentException]::new('AppPackage is not valid base64.')
        }
        if ($Bytes.Length -gt 10MB) {
            throw [System.ArgumentException]::new('The app package is larger than 10 MB.')
        }

        $Manifest = $null
        $Stream = [System.IO.MemoryStream]::new($Bytes)
        try {
            $Zip = [System.IO.Compression.ZipArchive]::new($Stream, [System.IO.Compression.ZipArchiveMode]::Read)
            $Entry = $Zip.GetEntry('manifest.json')
            if ($Entry) {
                $Reader = [System.IO.StreamReader]::new($Entry.Open())
                try { $Manifest = $Reader.ReadToEnd() | ConvertFrom-Json } finally { $Reader.Dispose() }
            }
            $Zip.Dispose()
        } catch [System.IO.InvalidDataException] {
            throw [System.ArgumentException]::new('AppPackage is not a .zip file.')
        } catch [System.ArgumentException] {
            throw [System.ArgumentException]::new('The package manifest.json is not valid JSON.')
        } finally {
            $Stream.Dispose()
        }
        if (-not $Manifest.id) {
            throw [System.ArgumentException]::new('The package has no manifest.json with an app id at its root.')
        }
        $AppName = if ($Manifest.name.short) { $Manifest.name.short } else { $Manifest.id }

        $Existing = New-GraphGetRequest -uri "https://graph.microsoft.com/v1.0/appCatalogs/teamsApps?`$filter=externalId eq '$($Manifest.id)'" -tenantid $TenantFilter
        $ExistingApp = @($Existing)[0]
        $Uri = if ($ExistingApp.id) {
            "https://graph.microsoft.com/v1.0/appCatalogs/teamsApps/$($ExistingApp.id)/appDefinitions"
        } else {
            'https://graph.microsoft.com/v1.0/appCatalogs/teamsApps'
        }

        $GraphHeaders = Get-GraphToken -tenantid $TenantFilter
        $GraphHeaders['User-Agent'] = Get-CippUserAgent
        $Published = Invoke-CIPPRestMethod -Uri $Uri -Method POST -Body $Bytes -ContentType 'application/zip' -Headers $GraphHeaders

        $CatalogId = if ($ExistingApp.id) { $ExistingApp.id } elseif ($Published.id) { $Published.id } else { $Published.teamsAppId }
        $Action = if ($ExistingApp.id) { 'Updated' } else { 'Uploaded' }
        $Result = "$Action '$AppName' $($Manifest.version) in the Teams app catalog (catalog id $CatalogId)."
        Write-LogMessage -headers $Headers -API $APIName -tenant $TenantFilter -message $Result -sev Info
        $StatusCode = [HttpStatusCode]::OK
    } catch {
        $ErrorMessage = Get-CippException -Exception $_
        $Reason = if ($_.ErrorDetails.Message) { Get-NormalizedError -Message $_.ErrorDetails.Message } else { $ErrorMessage.NormalizedError }
        $Result = "Failed to upload the Teams app: $Reason"
        $Sev = if ($_.Exception -is [System.ArgumentException]) { 'Warning' } else { 'Error' }
        Write-LogMessage -headers $Headers -API $APIName -tenant $TenantFilter -message $Result -sev $Sev -LogData $ErrorMessage
        $StatusCode = Get-CippErrorStatusCode -ErrorRecord $_
    }

    return ([HttpResponseContext]@{
            StatusCode = $StatusCode
            Body       = @{ Results = $Result }
        })
}
