# Aspendora fork (Vikunja CIPP-58, stage 2): the AI-worded daily brief. The Anthropic call is mocked throughout.
# Rules under test: only minimised change metadata leaves CIPP, quiet and unreadable days make no AI call, and any
# failure is stored as AIUnavailable rather than as a brief.

BeforeAll {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $Core = Join-Path $RepoRoot 'Modules/CIPPCore/Public'
    . (Join-Path $Core 'TenantChanges/Get-CIPPTenantBriefSettings.ps1')
    . (Join-Path $Core 'TenantChanges/New-CIPPTenantBrief.ps1')
    . (Join-Path $Core 'Entrypoints/Timer Functions/Start-TenantBriefTimer.ps1')
    . (Join-Path $Core 'IntuneOps/Format-CIPPCentralTime.ps1')
    . (Get-ChildItem -Path $Core -Recurse -Filter 'Get-CippErrorStatusCode.ps1').FullName
    . (Join-Path $RepoRoot 'Modules/CIPPActivityTriggers/Public/Entrypoints/Activity Triggers/Push-TenantBriefGenerate.ps1')

    class HttpResponseContext {
        [object]$StatusCode
        [object]$Body
    }
    $Accelerators = [psobject].Assembly.GetType('System.Management.Automation.TypeAccelerators')
    if (-not $Accelerators::Get.ContainsKey('HttpStatusCode')) {
        $Accelerators::Add('HttpStatusCode', [System.Net.HttpStatusCode])
    }
    $Http = Join-Path $RepoRoot 'Modules/CIPPHTTP/Public/Entrypoints/HTTP Functions/Tenant/Reports'
    . (Join-Path $Http 'Invoke-ListTenantBrief.ps1')
    . (Join-Path $Http 'Invoke-ExecTenantBriefSettings.ps1')

    function Get-Tenants { param($TenantFilter, [switch]$IncludeErrors) }
    function Get-CIPPTenantPartitionKey { param($TenantFilter, $Lookup) }
    function Get-CIPPTable { param($TableName) @{ TableName = $TableName } }
    function Get-CIPPAzDataTableEntity { [CmdletBinding()] param($TableName, $Filter, $Property) }
    function Add-CIPPAzDataTableEntity { [CmdletBinding()] param($TableName, $Entity, [switch]$Force) }
    function Remove-AzDataTableEntity { [CmdletBinding()] param($TableName, $Entity, [switch]$Force) }
    function Get-CIPPTenantChanges { param($TenantFilter, $Days, $Now) }
    function Get-ExtensionAPIKey { param($Extension, [switch]$Force, $Address) }
    function Send-CIPPAlert { param($Type, $Title, $HTMLContent, $altEmail, $TenantFilter, $APIName) }
    function Get-CIPPDefaultReportRecipient { 'alerts@msp.example' }
    function Test-CIPPTenantManaged { param($TenantFilter) }
    function Start-CIPPOrchestrator { param($InputObject) }
    function Get-CippException { param($Exception) @{ NormalizedError = "$($Exception.Exception.Message)" } }
    function Write-LogMessage { param($headers, $API, $tenant, $message, $Sev, $LogData) }

    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-25T18:00:00', [System.DateTimeKind]::Utc)

    function New-ChangeRecord {
        param($Verdict = 'Changes', $Changes = @(), $Sources = @())
        $DefaultSources = @(
            [pscustomobject]@{ Name = 'Alerts'; Label = 'Alerts'; Status = 'OK'; StatusText = 'Read'; Detail = '3 tracked alert items read.' }
            [pscustomobject]@{ Name = 'Tests'; Label = 'Test results'; Status = 'CouldNotRead'; StatusText = 'Could not read'; Detail = 'No test run stored.' }
            [pscustomobject]@{ Name = 'Health'; Label = 'Data age'; Status = 'OK'; StatusText = 'Read'; Detail = 'All caches fresh.' }
        )
        [pscustomobject]@{
            Tenant  = 'contoso.onmicrosoft.com'
            Verdict = $Verdict
            Summary = [pscustomobject]@{ TotalChanges = @($Changes).Count; NewAlerts = 1; SourcesFailed = 1; SourcesTotal = 5 }
            Sources = $(if ($Sources) { $Sources } else { $DefaultSources })
            Changes = @($Changes)
        }
    }

    function New-ChangeRow {
        param($Title = 'Mailbox Forwarding', $Detail = 'jane.doe@contoso.com forwards to outside@gmail.com from 203.0.113.7')
        [pscustomobject]@{ Source = 'Alerts'; Change = 'New'; Risk = ''; Title = $Title; Detail = $Detail; When = '2026-12-25 09:00 CST (15:00 UTC)'; WhenUtc = '2026-12-25T15:00:00Z'; Link = 'https://admin.microsoft.com/secret-link' }
    }

    function New-ModelResponse {
        param($Text = 'One new alert. - Check forwarding for [person-1] to [person-2] from [ip-1].', $StopReason = 'end_turn')
        [pscustomobject]@{
            model       = 'claude-opus-5-6'
            stop_reason = $StopReason
            content     = @([pscustomobject]@{ type = 'text'; text = $Text })
            usage       = [pscustomobject]@{ input_tokens = 900; output_tokens = 80 }
        }
    }
}

Describe 'New-CIPPTenantBrief' {
    BeforeEach {
        Mock Get-Tenants { [pscustomobject]@{ defaultDomainName = 'contoso.onmicrosoft.com'; customerId = 'cid-1' } }
        Mock Get-CIPPTenantPartitionKey { [pscustomobject]@{ Primary = 'cid-1'; All = @('cid-1', 'contoso.onmicrosoft.com') } }
        Mock Get-CIPPAzDataTableEntity { $null }
        Mock Add-CIPPAzDataTableEntity { }
        Mock Remove-AzDataTableEntity { }
        Mock Get-ExtensionAPIKey { 'sk-test-key' }
        Mock Send-CIPPAlert { }
        Mock Invoke-RestMethod { New-ModelResponse }
        Mock Get-CIPPTenantChanges { New-ChangeRecord -Changes @(New-ChangeRow) }
    }

    It 'writes a quiet day in code without calling the model' {
        Mock Get-CIPPTenantChanges { New-ChangeRecord -Verdict 'Quiet' }
        $Brief = New-CIPPTenantBrief -TenantFilter 'contoso.onmicrosoft.com' -Now $script:Now
        $Brief.Status | Should -Be 'Written'
        $Brief.Writer | Should -Be 'Code'
        $Brief.Text | Should -Match 'Nothing changed'
        Should -Invoke Invoke-RestMethod -Times 0 -Exactly
    }

    It 'writes an unreadable day in code and never calls it quiet' {
        Mock Get-CIPPTenantChanges { New-ChangeRecord -Verdict 'Unreadable' }
        $Brief = New-CIPPTenantBrief -TenantFilter 'contoso.onmicrosoft.com' -Now $script:Now
        $Brief.Text | Should -Match 'nothing was checked'
        Should -Invoke Invoke-RestMethod -Times 0 -Exactly
    }

    It 'names the unchecked sources when nothing changed but a source failed, without calling the model' {
        Mock Get-CIPPTenantChanges { New-ChangeRecord -Verdict 'Incomplete' }
        $Brief = New-CIPPTenantBrief -TenantFilter 'contoso.onmicrosoft.com' -Now $script:Now
        $Brief.Text | Should -Match 'Test results \(could not read\)'
        $Brief.Text | Should -Not -Match 'Data age'
        Should -Invoke Invoke-RestMethod -Times 0 -Exactly
    }

    It 'sends only minimised change metadata, with people and IPs replaced by placeholders' {
        $script:Sent = $null
        Mock Invoke-RestMethod { $script:Sent = @{ Uri = $Uri; Headers = $Headers; Body = $Body }; New-ModelResponse }
        New-CIPPTenantBrief -TenantFilter 'contoso.onmicrosoft.com' -Now $script:Now | Out-Null

        $script:Sent.Uri | Should -Be 'https://api.anthropic.com/v1/messages'
        $script:Sent.Headers['x-api-key'] | Should -Be 'sk-test-key'
        $script:Sent.Headers['anthropic-version'] | Should -Be '2026-10-21'
        $Request = $script:Sent.Body | ConvertFrom-Json
        $Request.model | Should -Be 'claude-opus-5-6'
        $Request.PSObject.Properties.Name | Should -Not -Contain 'tools'
        $script:Sent.Body | Should -Not -Match 'jane\.doe@contoso\.com'
        $script:Sent.Body | Should -Not -Match 'outside@gmail\.com'
        $script:Sent.Body | Should -Not -Match '203\.0\.113\.7'
        $script:Sent.Body | Should -Not -Match 'contoso\.onmicrosoft\.com'
        $script:Sent.Body | Should -Not -Match 'secret-link'
        $script:Sent.Body | Should -Match '\[person-1\] forwards to \[person-2\] from \[ip-1\]'
    }

    It 'puts the real values back in the stored text' {
        $Brief = New-CIPPTenantBrief -TenantFilter 'contoso.onmicrosoft.com' -Now $script:Now
        $Brief.Status | Should -Be 'Written'
        $Brief.Writer | Should -Be 'claude-opus-5-6'
        $Brief.Text | Should -Be 'One new alert. - Check forwarding for jane.doe@contoso.com to outside@gmail.com from 203.0.113.7.'
        $Brief.PartitionKey | Should -Be 'cid-1'
        $Brief.RowKey | Should -Be '2026-12-25'
        $Brief.InputTokens | Should -Be 900
        Should -Invoke Add-CIPPAzDataTableEntity -Times 1 -Exactly
    }

    It 'cuts long details and sends at most 60 change rows' {
        $script:Rows = foreach ($I in 1..75) { New-ChangeRow -Title "Alert $I" -Detail ('x' * 500) }
        Mock Get-CIPPTenantChanges { New-ChangeRecord -Changes $script:Rows }
        $script:Sent = $null
        Mock Invoke-RestMethod { $script:Sent = $Body; New-ModelResponse -Text 'Many alerts.' }
        New-CIPPTenantBrief -TenantFilter 'contoso.onmicrosoft.com' -Now $script:Now | Out-Null
        $Record = (($script:Sent | ConvertFrom-Json).messages[0].content -replace '^Change record:\s*') | ConvertFrom-Json
        @($Record.Changes).Count | Should -Be 60
        $Record.ChangesNotSent | Should -Be 15
        $Record.Changes[0].Detail.Length | Should -Be 303
    }

    It 'stores AIUnavailable and makes no call when no key is stored' {
        Mock Get-ExtensionAPIKey { $null }
        $Brief = New-CIPPTenantBrief -TenantFilter 'contoso.onmicrosoft.com' -Now $script:Now
        $Brief.Status | Should -Be 'AIUnavailable'
        $Brief.Reason | Should -Match 'No Anthropic API key'
        $Brief.Text | Should -BeNullOrEmpty
        Should -Invoke Invoke-RestMethod -Times 0 -Exactly
    }

    It 'stores AIUnavailable when the model refuses' {
        Mock Invoke-RestMethod { New-ModelResponse -Text '' -StopReason 'refusal' }
        $Brief = New-CIPPTenantBrief -TenantFilter 'contoso.onmicrosoft.com' -Now $script:Now
        $Brief.Status | Should -Be 'AIUnavailable'
        $Brief.Reason | Should -Match 'refusal'
    }

    It 'stores AIUnavailable when the call fails, without the key in the reason' {
        Mock Invoke-RestMethod { throw 'connection reset' }
        $Brief = New-CIPPTenantBrief -TenantFilter 'contoso.onmicrosoft.com' -Now $script:Now
        $Brief.Status | Should -Be 'AIUnavailable'
        $Brief.Reason | Should -Match 'connection reset'
        $Brief.Reason | Should -Not -Match 'sk-test-key'
    }

    It 'returns a brief already written today without reading changes again' {
        Mock Get-CIPPAzDataTableEntity { [pscustomobject]@{ PartitionKey = 'cid-1'; RowKey = '2026-12-25'; Status = 'Written'; Text = 'Earlier' } } -ParameterFilter { $Filter -eq "PartitionKey eq 'cid-1' and RowKey eq '2026-12-25'" }
        $Brief = New-CIPPTenantBrief -TenantFilter 'contoso.onmicrosoft.com' -Now $script:Now
        $Brief.Text | Should -Be 'Earlier'
        Should -Invoke Get-CIPPTenantChanges -Times 0 -Exactly
    }

    It 'does not email by default' {
        New-CIPPTenantBrief -TenantFilter 'contoso.onmicrosoft.com' -Now $script:Now | Out-Null
        Should -Invoke Send-CIPPAlert -Times 0 -Exactly
    }

    It 'emails a brief with changes when email is turned on' {
        Mock Get-CIPPAzDataTableEntity { [pscustomobject]@{ PartitionKey = 'Settings'; RowKey = 'Config'; Enabled = $true; EmailEnabled = $true; Recipient = '' } } -ParameterFilter { $Filter -like "*'Settings'*" }
        $Brief = New-CIPPTenantBrief -TenantFilter 'contoso.onmicrosoft.com' -Now $script:Now
        $Brief.EmailedTo | Should -Be 'alerts@msp.example'
        Should -Invoke Send-CIPPAlert -Times 1 -Exactly -ParameterFilter { $altEmail -eq 'alerts@msp.example' -and $TenantFilter -eq 'contoso.onmicrosoft.com' }
    }

    It 'deletes briefs older than 30 days from every partition key' {
        Mock Get-CIPPAzDataTableEntity { @([pscustomobject]@{ PartitionKey = 'cid-1'; RowKey = '2026-11-01' }) } -ParameterFilter { $Filter -like '*RowKey lt*' }
        New-CIPPTenantBrief -TenantFilter 'contoso.onmicrosoft.com' -Now $script:Now | Out-Null
        Should -Invoke Get-CIPPAzDataTableEntity -Times 2 -Exactly -ParameterFilter { $Filter -like "*RowKey lt '2026-11-25'" }
        Should -Invoke Remove-AzDataTableEntity -Times 2 -Exactly
    }

    It 'throws not-found for an unknown tenant' {
        Mock Get-Tenants { $null }
        { New-CIPPTenantBrief -TenantFilter 'nope.example' -Now $script:Now } | Should -Throw -ExceptionType ([System.Management.Automation.ItemNotFoundException])
    }
}

Describe 'Start-TenantBriefTimer' {
    BeforeEach {
        $env:ApplicationID = '11111111-1111-1111-1111-111111111111'
        Mock Get-CIPPAzDataTableEntity { $null }
        Mock Get-Tenants { @([pscustomobject]@{ defaultDomainName = 'a.example' }, [pscustomobject]@{ defaultDomainName = 'b.example' }) }
        Mock Test-CIPPTenantManaged { [pscustomobject]@{ IsManaged = $TenantFilter -eq 'a.example' } }
        Mock Start-CIPPOrchestrator { }
    }
    AfterEach { Remove-Item env:ApplicationID -ErrorAction SilentlyContinue }

    It 'queues only Managed Client tenants' {
        Start-TenantBriefTimer
        Should -Invoke Start-CIPPOrchestrator -Times 1 -Exactly -ParameterFilter {
            @($InputObject.Batch).Count -eq 1 -and $InputObject.Batch[0].TenantFilter -eq 'a.example' -and $InputObject.Batch[0].FunctionName -eq 'TenantBriefGenerate'
        }
    }

    It 'queues nothing when the brief is turned off' {
        Mock Get-CIPPAzDataTableEntity { [pscustomobject]@{ Enabled = $false } }
        Start-TenantBriefTimer
        Should -Invoke Start-CIPPOrchestrator -Times 0 -Exactly
    }
}

Describe 'Brief endpoints' {
    BeforeEach {
        Mock Get-CIPPTenantPartitionKey { [pscustomobject]@{ Primary = 'cid-1'; All = @('cid-1') } }
        Mock Get-CIPPAzDataTableEntity { $null }
        Mock Add-CIPPAzDataTableEntity { }
    }

    It 'ListTenantBrief refuses AllTenants' {
        $Response = Invoke-ListTenantBrief -Request @{ Query = @{ tenantFilter = 'AllTenants' }; Params = @{ CIPPEndpoint = 'ListTenantBrief' } }
        $Response.StatusCode | Should -Be ([HttpStatusCode]::BadRequest)
    }

    It 'ListTenantBrief returns a null Latest and default settings before any brief exists' {
        $Response = Invoke-ListTenantBrief -Request @{ Query = @{ tenantFilter = 'contoso.onmicrosoft.com' }; Params = @{ CIPPEndpoint = 'ListTenantBrief' } }
        $Response.StatusCode | Should -Be ([HttpStatusCode]::OK)
        $Response.Body.Latest | Should -BeNullOrEmpty
        $Response.Body.Settings.Enabled | Should -BeTrue
        $Response.Body.Settings.EmailEnabled | Should -BeFalse
    }

    It 'ListTenantBrief returns the newest brief first' {
        Mock Get-CIPPAzDataTableEntity {
            @(
                [pscustomobject]@{ PartitionKey = 'cid-1'; RowKey = '2026-12-24'; Day = '2026-12-24'; Status = 'Written'; Text = 'old' }
                [pscustomobject]@{ PartitionKey = 'cid-1'; RowKey = '2026-12-25'; Day = '2026-12-25'; Status = 'Written'; Text = 'new' }
            )
        } -ParameterFilter { $Filter -eq "PartitionKey eq 'cid-1'" }
        $Response = Invoke-ListTenantBrief -Request @{ Query = @{ tenantFilter = 'contoso.onmicrosoft.com' }; Params = @{ CIPPEndpoint = 'ListTenantBrief' } }
        $Response.Body.Latest.Text | Should -Be 'new'
        @($Response.Body.History).Count | Should -Be 2
    }

    It 'ExecTenantBriefSettings rejects an unknown action' {
        $Response = Invoke-ExecTenantBriefSettings -Request @{ Body = @{ Action = 'Delete' }; Params = @{ CIPPEndpoint = 'ExecTenantBriefSettings' } }
        $Response.StatusCode | Should -Be ([HttpStatusCode]::BadRequest)
    }

    It 'ExecTenantBriefSettings rejects a bad recipient' {
        $Response = Invoke-ExecTenantBriefSettings -Request @{ Body = @{ Action = 'Save'; Recipient = 'a@b.com; c@d.com' }; Params = @{ CIPPEndpoint = 'ExecTenantBriefSettings' } }
        $Response.StatusCode | Should -Be ([HttpStatusCode]::BadRequest)
    }

    It 'ExecTenantBriefSettings saves email off unless it is sent as true' {
        $Response = Invoke-ExecTenantBriefSettings -Request @{ Body = @{ Action = 'Save'; Enabled = $true; EmailEnabled = 'yes' }; Params = @{ CIPPEndpoint = 'ExecTenantBriefSettings' } }
        $Response.StatusCode | Should -Be ([HttpStatusCode]::OK)
        Should -Invoke Add-CIPPAzDataTableEntity -Times 1 -Exactly -ParameterFilter { $Entity.Enabled -eq $true -and $Entity.EmailEnabled -eq $false -and $Entity.RowKey -eq 'Config' }
    }

    It 'ExecTenantBriefSettings RunNow returns 500 with the reason when the brief could not be written' {
        Mock New-CIPPTenantBrief { [pscustomobject]@{ Tenant = 'contoso.onmicrosoft.com'; Day = '2026-12-25'; Status = 'AIUnavailable'; Reason = 'No Anthropic API key is stored.' } }
        $Response = Invoke-ExecTenantBriefSettings -Request @{ Body = @{ Action = 'RunNow'; tenantFilter = 'contoso.onmicrosoft.com' }; Params = @{ CIPPEndpoint = 'ExecTenantBriefSettings' } }
        $Response.StatusCode | Should -Be ([HttpStatusCode]::InternalServerError)
        $Response.Body.Results | Should -Match 'No Anthropic API key'
    }

    It 'ExecTenantBriefSettings RunNow forces a fresh brief' {
        Mock New-CIPPTenantBrief { [pscustomobject]@{ Tenant = 'contoso.onmicrosoft.com'; Day = '2026-12-25'; Status = 'Written' } }
        $Response = Invoke-ExecTenantBriefSettings -Request @{ Body = @{ Action = 'RunNow'; tenantFilter = 'contoso.onmicrosoft.com' }; Params = @{ CIPPEndpoint = 'ExecTenantBriefSettings' } }
        $Response.StatusCode | Should -Be ([HttpStatusCode]::OK)
        Should -Invoke New-CIPPTenantBrief -Times 1 -Exactly -ParameterFilter { $Force -eq $true }
    }
}

Describe 'Push-TenantBriefGenerate' {
    It 'logs a failure for the tenant instead of throwing' {
        Mock New-CIPPTenantBrief { throw 'boom' }
        Mock Write-LogMessage { }
        { Push-TenantBriefGenerate -Item @{ TenantFilter = 'a.example' } } | Should -Not -Throw
        Should -Invoke Write-LogMessage -Times 1 -Exactly -ParameterFilter { $Sev -eq 'Error' -and $tenant -eq 'a.example' }
    }
}
