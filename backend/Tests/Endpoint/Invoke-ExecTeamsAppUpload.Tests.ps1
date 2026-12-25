# Pester tests for Invoke-ExecTeamsAppUpload

BeforeAll {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $FunctionPath = Get-ChildItem -Path (Join-Path $RepoRoot 'Modules') -Recurse -Filter 'Invoke-ExecTeamsAppUpload.ps1' -File |
        Select-Object -First 1 -ExpandProperty FullName

    class HttpResponseContext {
        [object]$StatusCode
        [object]$Body
    }
    $Accelerators = [psobject].Assembly.GetType('System.Management.Automation.TypeAccelerators')
    if (-not $Accelerators::Get.ContainsKey('HttpStatusCode')) {
        $Accelerators::Add('HttpStatusCode', [System.Net.HttpStatusCode])
    }

    function New-GraphGetRequest { param($uri, $tenantid) }
    function Get-GraphToken { param($tenantid) }
    function Get-CippUserAgent { }
    function Invoke-CIPPRestMethod { param($Uri, $Method, $Body, $ContentType, $Headers) }
    function Write-LogMessage { param($headers, $API, $tenant, $message, $sev, $LogData) }
    function Get-NormalizedError { param($Message) $Message }
    function Get-CippException { param($Exception) @{ NormalizedError = $Exception.Exception.Message } }
    . (Join-Path $RepoRoot 'Modules/CIPPCore/Public/Get-CippErrorStatusCode.ps1')
    . $FunctionPath

    function New-AppZip {
        param($ManifestJson = '{"id":"7a799f2e-319a-4446-b049-2d620dadf054","version":"1.0.0","name":{"short":"Aspendora Support"}}', [switch]$NoManifest)
        $Stream = [System.IO.MemoryStream]::new()
        $Zip = [System.IO.Compression.ZipArchive]::new($Stream, [System.IO.Compression.ZipArchiveMode]::Create, $true)
        $Name = if ($NoManifest) { 'color.png' } else { 'manifest.json' }
        $Writer = [System.IO.StreamWriter]::new($Zip.CreateEntry($Name).Open())
        $Writer.Write($ManifestJson)
        $Writer.Dispose()
        $Zip.Dispose()
        [System.Convert]::ToBase64String($Stream.ToArray())
    }

    function New-UploadRequest {
        param($AppPackage, $TenantFilter = 'aspendora.com')
        [pscustomobject]@{
            Params  = @{ CIPPEndpoint = 'ExecTeamsAppUpload' }
            Headers = @{}
            Body    = [pscustomobject]@{ tenantFilter = $TenantFilter; AppPackage = $AppPackage }
        }
    }
}

Describe 'Invoke-ExecTeamsAppUpload' {
    BeforeEach {
        Mock Get-GraphToken { @{ Authorization = 'Bearer x' } }
        Mock Write-LogMessage { }
    }

    It 'requires a tenant' {
        $Response = Invoke-ExecTeamsAppUpload -Request (New-UploadRequest -AppPackage (New-AppZip) -TenantFilter $null)
        $Response.StatusCode | Should -Be ([System.Net.HttpStatusCode]::BadRequest)
    }

    It 'requires a package' {
        $Response = Invoke-ExecTeamsAppUpload -Request (New-UploadRequest -AppPackage $null)
        $Response.StatusCode | Should -Be ([System.Net.HttpStatusCode]::BadRequest)
    }

    It 'rejects a package that is not base64' {
        Mock Invoke-CIPPRestMethod { }
        $Response = Invoke-ExecTeamsAppUpload -Request (New-UploadRequest -AppPackage 'not base64 !!')
        $Response.StatusCode | Should -Be ([System.Net.HttpStatusCode]::BadRequest)
        Should -Invoke Invoke-CIPPRestMethod -Times 0
    }

    It 'rejects a file that is not a zip' {
        Mock Invoke-CIPPRestMethod { }
        $Response = Invoke-ExecTeamsAppUpload -Request (New-UploadRequest -AppPackage ([System.Convert]::ToBase64String([byte[]](1..64))))
        $Response.StatusCode | Should -Be ([System.Net.HttpStatusCode]::BadRequest)
        $Response.Body.Results | Should -Match 'not a .zip'
        Should -Invoke Invoke-CIPPRestMethod -Times 0
    }

    It 'rejects a zip without manifest.json' {
        Mock Invoke-CIPPRestMethod { }
        $Response = Invoke-ExecTeamsAppUpload -Request (New-UploadRequest -AppPackage (New-AppZip -NoManifest))
        $Response.StatusCode | Should -Be ([System.Net.HttpStatusCode]::BadRequest)
        Should -Invoke Invoke-CIPPRestMethod -Times 0
    }

    It 'rejects a manifest that is not JSON' {
        Mock Invoke-CIPPRestMethod { }
        $Response = Invoke-ExecTeamsAppUpload -Request (New-UploadRequest -AppPackage (New-AppZip -ManifestJson '{not json'))
        $Response.StatusCode | Should -Be ([System.Net.HttpStatusCode]::BadRequest)
    }

    It 'publishes a new app as the zip bytes' {
        Mock New-GraphGetRequest { @() }
        Mock Invoke-CIPPRestMethod { [pscustomobject]@{ id = 'catalog-1' } }
        $Package = New-AppZip
        $Response = Invoke-ExecTeamsAppUpload -Request (New-UploadRequest -AppPackage $Package)
        $Response.StatusCode | Should -Be ([System.Net.HttpStatusCode]::OK)
        $Response.Body.Results | Should -Match "Uploaded 'Aspendora Support' 1.0.0"
        $Response.Body.Results | Should -Match 'catalog-1'
        Should -Invoke Invoke-CIPPRestMethod -Times 1 -ParameterFilter {
            $Uri -eq 'https://graph.microsoft.com/v1.0/appCatalogs/teamsApps' -and $Method -eq 'POST' -and
            $ContentType -eq 'application/zip' -and $Body -is [byte[]] -and
            [System.Convert]::ToBase64String($Body) -eq $Package
        }
    }

    It 'adds a new version when the app is already in the catalog' {
        Mock New-GraphGetRequest { @([pscustomobject]@{ id = 'existing-1'; externalId = '7a799f2e-319a-4446-b049-2d620dadf054' }) }
        Mock Invoke-CIPPRestMethod { [pscustomobject]@{ id = 'definition-2'; teamsAppId = 'existing-1' } }
        $Response = Invoke-ExecTeamsAppUpload -Request (New-UploadRequest -AppPackage (New-AppZip))
        $Response.StatusCode | Should -Be ([System.Net.HttpStatusCode]::OK)
        $Response.Body.Results | Should -Match "Updated 'Aspendora Support'"
        $Response.Body.Results | Should -Match 'existing-1'
        Should -Invoke New-GraphGetRequest -Times 1 -ParameterFilter { $uri -match "externalId eq '7a799f2e-319a-4446-b049-2d620dadf054'" }
        Should -Invoke Invoke-CIPPRestMethod -Times 1 -ParameterFilter { $Uri -eq 'https://graph.microsoft.com/v1.0/appCatalogs/teamsApps/existing-1/appDefinitions' }
    }

    It 'returns 500 and logs an error when Graph refuses' {
        Mock New-GraphGetRequest { @() }
        Mock Invoke-CIPPRestMethod { throw 'Requested API is not supported' }
        $Response = Invoke-ExecTeamsAppUpload -Request (New-UploadRequest -AppPackage (New-AppZip))
        $Response.StatusCode | Should -Be ([System.Net.HttpStatusCode]::InternalServerError)
        $Response.Body.Results | Should -Match 'Failed to upload the Teams app'
        Should -Invoke Write-LogMessage -Times 1 -ParameterFilter { $sev -eq 'Error' }
    }
}
