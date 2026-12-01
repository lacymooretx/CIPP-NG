# Aspendora fork (Vikunja MSP-3): closing a tracked alert ticket when its condition clears.
BeforeAll {
    $BackendRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $BackendRoot 'Modules/CippExtensions/Public/ConnectWise/Close-ConnectWiseAlertTicket.ps1')
    . (Join-Path $BackendRoot 'Modules/CippExtensions/Public/ConnectWise/Get-ConnectWiseAlertTicket.ps1')
    . (Join-Path $BackendRoot 'Modules/CIPPCore/Public/Alerts/Get-CIPPAlertTicketTrackKey.ps1')
    function Get-CIPPTable { param([string]$TableName) @{ TableName = $TableName } }
    function Get-CIPPAzDataTableEntity { param($TableName, $Filter) $script:Rows | Where-Object { $Filter -like "*'$($_.RowKey)'*" } }
    function Add-CIPPAzDataTableEntity { param($TableName, $Entity, [switch]$Force) $script:Saved.Add($Entity) }
    function Get-ConnectWiseHeaders { param($Configuration) @{ Authorization = 'Basic x' } }
    function Add-ConnectWiseTicketNote { param($TicketId, $Text, $ExpectedCompanyId, [switch]$RequireOpen, $Configuration) }
    function Write-LogMessage { param($API, $tenant, $message, $sev, $LogData) }
    $script:Config = [pscustomobject]@{ BaseURL = 'https://cw.example.com'; Enabled = $true }
    $script:Key = 'get-cippalertstoragequota|contoso.com'
}

Describe 'Get-CIPPAlertTicketTrackKey' {
    It 'tracks the storage quota alert, lower case' {
        Get-CIPPAlertTicketTrackKey -CmdletName 'Get-CIPPAlertStorageQuota' -TenantFilter 'Contoso.com' | Should -Be 'get-cippalertstoragequota|contoso.com'
    }
    It 'does not track other alerts' {
        Get-CIPPAlertTicketTrackKey -CmdletName 'Get-CIPPAlertNewRole' -TenantFilter 'contoso.com' | Should -BeNullOrEmpty
        Get-CIPPAlertTicketTrackKey -CmdletName '' -TenantFilter 'contoso.com' | Should -BeNullOrEmpty
    }
    It 'replaces characters an Azure Table RowKey refuses' {
        Get-CIPPAlertTicketTrackKey -CmdletName 'Get-CIPPAlertStorageQuota' -TenantFilter 'a/b#c?d' | Should -Be 'get-cippalertstoragequota|a_b_c_d'
    }
}

Describe 'Close-ConnectWiseAlertTicket' {
    BeforeEach {
        $script:Rows = @([pscustomobject]@{ PartitionKey = 'ConnectWiseAlertTicket'; RowKey = $script:Key; TicketID = '60500'; CompanyId = '250'; OpenedUtc = '2026-11-01T00:00:00Z' })
        $script:Saved = [System.Collections.Generic.List[object]]::new()
        $script:Patched = $null
        Mock Add-ConnectWiseTicketNote { [pscustomobject]@{ Success = $true; Message = 'ok' } }
        Mock Write-LogMessage { }
        Mock Invoke-RestMethod -ParameterFilter { $Method -eq 'GET' -and $Uri -like '*/service/tickets/*' } { [pscustomobject]@{ id = 60500; summary = 'Storage'; closedFlag = $false; company = [pscustomobject]@{ id = 250 }; board = [pscustomobject]@{ id = 26 } } }
        Mock Invoke-RestMethod -ParameterFilter { $Method -eq 'GET' -and $Uri -like '*/service/boards/26/statuses*' } { @([pscustomobject]@{ id = 510; name = '>Closed' }, [pscustomobject]@{ id = 513; name = '>Closed - No Email' }) }
        Mock Invoke-RestMethod -ParameterFilter { $Method -eq 'PATCH' } { $script:Patched = @{ Uri = $Uri; Body = $Body } }
    }

    It 'posts the note, closes with the no-email status of the ticket''s board and marks the row closed' {
        $R = Close-ConnectWiseAlertTicket -TrackKey $script:Key -Text 'Resolved: now 40%' -Configuration $script:Config

        $R.Success | Should -BeTrue
        $R.Action | Should -Be 'Closed'
        Should -Invoke Add-ConnectWiseTicketNote -Times 1 -Exactly -ParameterFilter { $TicketId -eq 60500 -and $Text -eq 'Resolved: now 40%' -and $ExpectedCompanyId -eq 250 -and $RequireOpen }
        $script:Patched.Uri | Should -Be 'https://cw.example.com/v4_6_release/apis/3.0/service/tickets/60500'
        $Body = $script:Patched.Body | ConvertFrom-Json
        @($Body)[0].path | Should -Be 'status'
        @($Body)[0].value.id | Should -Be 513
        ($script:Saved | Select-Object -Last 1).CloseReason | Should -Be 'Cleared'
        ($script:Saved | Select-Object -Last 1).ClosedUtc | Should -Not -BeNullOrEmpty
    }

    It 'prefers a configured close status' {
        $Config = [pscustomobject]@{ BaseURL = 'https://cw.example.com'; Enabled = $true; AlertCloseStatus = '>Closed' }
        $null = Close-ConnectWiseAlertTicket -TrackKey $script:Key -Text 'x' -Configuration $Config
        (@($script:Patched.Body | ConvertFrom-Json)[0]).value.id | Should -Be 510
    }

    It 'falls back to the board''s first closed status' {
        Mock Invoke-RestMethod -ParameterFilter { $Method -eq 'GET' -and $Uri -like '*/service/boards/26/statuses*' } { @([pscustomobject]@{ id = 700; name = 'Resolved' }) }
        $null = Close-ConnectWiseAlertTicket -TrackKey $script:Key -Text 'x' -Configuration $script:Config
        (@($script:Patched.Body | ConvertFrom-Json)[0]).value.id | Should -Be 700
    }

    It 'posts nothing and marks the row when the ticket was already closed in ConnectWise' {
        Mock Invoke-RestMethod -ParameterFilter { $Method -eq 'GET' -and $Uri -like '*/service/tickets/*' } { [pscustomobject]@{ id = 60500; closedFlag = $true; company = [pscustomobject]@{ id = 250 }; board = [pscustomobject]@{ id = 26 } } }
        $R = Close-ConnectWiseAlertTicket -TrackKey $script:Key -Text 'x' -Configuration $script:Config

        $R.Action | Should -Be 'AlreadyClosed'
        Should -Invoke Add-ConnectWiseTicketNote -Times 0 -Exactly
        Should -Invoke Invoke-RestMethod -ParameterFilter { $Method -eq 'PATCH' } -Times 0 -Exactly
        ($script:Saved | Select-Object -Last 1).CloseReason | Should -Be 'ClosedInConnectWise'
    }

    It 'does nothing when there is no open tracked ticket' {
        $script:Rows = @([pscustomobject]@{ PartitionKey = 'ConnectWiseAlertTicket'; RowKey = $script:Key; TicketID = '60500'; ClosedUtc = '2026-11-02T00:00:00Z' })
        $R = Close-ConnectWiseAlertTicket -TrackKey $script:Key -Text 'x' -Configuration $script:Config
        $R.Action | Should -Be 'None'
        Should -Invoke Invoke-RestMethod -Times 0 -Exactly
    }

    It 'leaves a ticket that now belongs to another company alone' {
        Mock Invoke-RestMethod -ParameterFilter { $Method -eq 'GET' -and $Uri -like '*/service/tickets/*' } { [pscustomobject]@{ id = 60500; closedFlag = $false; company = [pscustomobject]@{ id = 999 }; board = [pscustomobject]@{ id = 26 } } }
        $R = Close-ConnectWiseAlertTicket -TrackKey $script:Key -Text 'x' -Configuration $script:Config
        $R.Success | Should -BeFalse
        $R.Action | Should -Be 'CompanyMismatch'
        Should -Invoke Add-ConnectWiseTicketNote -Times 0 -Exactly
        Should -Invoke Invoke-RestMethod -ParameterFilter { $Method -eq 'PATCH' } -Times 0 -Exactly
    }

    It 'does not post the note twice when the close is retried' {
        Mock Invoke-RestMethod -ParameterFilter { $Method -eq 'PATCH' } { throw 'CW 500' }
        $First = Close-ConnectWiseAlertTicket -TrackKey $script:Key -Text 'x' -Configuration $script:Config
        $First.Success | Should -BeFalse
        # The row now carries NotedUtc, as the table would after the first attempt.
        $script:Rows = @($script:Saved | Select-Object -Last 1 | ForEach-Object { [pscustomobject]$_ })
        Mock Invoke-RestMethod -ParameterFilter { $Method -eq 'PATCH' } { $script:Patched = @{ Uri = $Uri; Body = $Body } }

        $Second = Close-ConnectWiseAlertTicket -TrackKey $script:Key -Text 'x' -Configuration $script:Config
        $Second.Action | Should -Be 'Closed'
        Should -Invoke Add-ConnectWiseTicketNote -Times 1 -Exactly
    }

    It 'keeps the row open when the note cannot be posted' {
        Mock Add-ConnectWiseTicketNote { [pscustomobject]@{ Success = $false; Message = 'nope' } }
        $R = Close-ConnectWiseAlertTicket -TrackKey $script:Key -Text 'x' -Configuration $script:Config
        $R.Action | Should -Be 'NoteFailed'
        Should -Invoke Invoke-RestMethod -ParameterFilter { $Method -eq 'PATCH' } -Times 0 -Exactly
        $script:Saved.Count | Should -Be 0
    }

    It 'reports a disabled integration without calling ConnectWise' {
        $R = Close-ConnectWiseAlertTicket -TrackKey $script:Key -Text 'x' -Configuration ([pscustomobject]@{ Enabled = $false })
        $R.Action | Should -Be 'NotConfigured'
        Should -Invoke Invoke-RestMethod -Times 0 -Exactly
    }
}
