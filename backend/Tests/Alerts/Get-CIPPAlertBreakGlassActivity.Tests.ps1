# Aspendora fork (Vikunja CIPP-3): every sign-in by, or change to, a registered break-glass account is High.

BeforeAll {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $RepoRoot 'Modules/CIPPAlerts/Public/Alerts/Get-CIPPAlertBreakGlassActivity.ps1')
    . (Join-Path $RepoRoot 'Modules/CIPPCore/Public/BreakGlass/Get-CIPPBreakGlassPlannedReason.ps1')
    $script:OurApp = 'f50aaf23-93e5-4d8c-a274-d6236bf87806'
    $env:ApplicationID = $script:OurApp

    function Get-CIPPBreakGlassMaintenance { param($TenantFilter, $Days) $script:Windows }
    function Get-CIPPIPAllowBlockList { param($TenantFilter) @($script:Trusted | ForEach-Object { [pscustomobject]@{ Ip = $_ } }) }
    function Resolve-CIPPIPAllowBlockList { param($IPAddress, $Entries) @{ State = $(if ($script:Trusted -contains $IPAddress) { 'Trusted' } else { 'None' }) } }
    function Add-ConnectWiseTicketNote { param($TicketId, $Text, $ExpectedCompanyId) $script:Notes.Add([pscustomobject]@{ TicketId = $TicketId; Text = $Text; CompanyId = $ExpectedCompanyId }); [pscustomobject]@{ Success = $true } }
    function Get-CIPPTable { param($TableName) @{ TableName = $TableName } }
    function Get-Tenants { param($TenantFilter) [pscustomobject]@{ customerId = 't1' } }
    function Get-CIPPAzDataTableEntity { param($TableName, $Filter) [pscustomobject]@{ RowKey = 't1'; IntegrationId = '250' } }

    function Get-CIPPBreakGlassAccounts { param($TenantFilter) $script:Accounts }
    function Get-CippException { param($Exception) @{ NormalizedError = "$($Exception.Exception.Message)" } }
    function Write-LogMessage { param($API, $tenant, $message, $sev, $LogData) $script:Logs.Add($message) }
    function Write-AlertTrace { param($cmdletName, $tenantFilter, $data, [switch]$Append) $script:Traced[$cmdletName] = $data; $data }
    function New-GraphGetRequest {
        param($uri, $tenantid)
        $script:Uris.Add($uri)
        if ($uri -match '/authentication/methods') { return $script:Methods }
        if ($uri -match '/users/') {
            if ($script:UserMode -eq 'missing') { throw 'Request_ResourceNotFound: does not exist' }
            return [pscustomobject]@{ id = 'bg1'; userPrincipalName = 'bg@contoso.com'; accountEnabled = ($script:UserMode -ne 'disabled') }
        }
        if ($uri -match 'signIns') {
            if ($script:SignInMode -eq 'nop1') { throw 'Authentication_RequestFromNonPremiumTenantOrB2CTenant' }
            return $script:SignIns
        }
        if ($uri -match 'targetResources') { return $script:AuditsTarget }
        if ($uri -match 'initiatedBy') { return $script:AuditsBy }
    }
}

Describe 'Get-CIPPAlertBreakGlassActivity' {
    BeforeEach {
        $script:Accounts = @([pscustomobject]@{ PartitionKey = 't1'; RowKey = 'bg1'; UserPrincipalName = 'bg@contoso.com' })
        $script:Uris = [System.Collections.Generic.List[string]]::new()
        $script:Logs = [System.Collections.Generic.List[string]]::new()
        $script:UserMode = 'ok'; $script:SignInMode = 'ok'
        $script:SignIns = @(); $script:AuditsTarget = @(); $script:AuditsBy = @()
        $script:Traced = @{}
        $script:Windows = @(); $script:Trusted = @()
        $script:Notes = [System.Collections.Generic.List[object]]::new()
        $script:Methods = @([pscustomobject]@{ '@odata.type' = '#microsoft.graph.passwordAuthenticationMethod'; id = 'pw' }, [pscustomobject]@{ '@odata.type' = '#microsoft.graph.fido2AuthenticationMethod'; id = 'key1' })
    }

    It 'does nothing for a tenant with no registered accounts' {
        $script:Accounts = @()
        Get-CIPPAlertBreakGlassActivity -TenantFilter 'contoso.com' | Should -BeNullOrEmpty
        $script:Uris.Count | Should -Be 0
    }

    It 'stays quiet when the account is healthy and unused' {
        Get-CIPPAlertBreakGlassActivity -TenantFilter 'contoso.com' | Should -BeNullOrEmpty
    }

    It 'raises successful and failed sign-ins, interactive and non-interactive' {
        $script:SignIns = @(
            [pscustomobject]@{ id = 's1'; createdDateTime = '2026-10-31T17:00:00Z'; ipAddress = '1.2.3.4'; appDisplayName = 'Azure Portal'; location = @{ city = 'Houston'; countryOrRegion = 'US' }; status = @{ errorCode = 0 } }
            [pscustomobject]@{ id = 's2'; createdDateTime = '2026-10-31T17:05:00Z'; ipAddress = '5.6.7.8'; appDisplayName = 'Office'; location = @{}; status = @{ errorCode = 50126; failureReason = 'Invalid password' } }
        )
        $R = @(Get-CIPPAlertBreakGlassActivity -TenantFilter 'contoso.com')
        $R.Type | Should -Be @('SignIn', 'SignInFailed')
        $R.Severity | Should -Be @('High', 'High')
        $R[0].When | Should -Match '12:00 CDT \(17:00 UTC\)'
        ($script:Uris | Where-Object { $_ -match 'signIns' }) | Should -Match "nonInteractiveUser"
    }

    It 'raises directory changes to and by the account once each' {
        $Self = [pscustomobject]@{ id = 'a2'; activityDateTime = '2026-10-31T17:00:00Z'; activityDisplayName = 'Update user'; result = 'success'; initiatedBy = @{ user = @{ id = 'bg1'; userPrincipalName = 'bg@contoso.com' } } }
        $script:AuditsTarget = @(
            [pscustomobject]@{ id = 'a1'; activityDateTime = '2026-10-31T17:00:00Z'; activityDisplayName = 'Reset user password'; result = 'success'; initiatedBy = @{ user = @{ id = 'x'; userPrincipalName = 'admin@contoso.com' } } }
            $Self
        )
        $script:AuditsBy = @($Self)
        $R = @(Get-CIPPAlertBreakGlassActivity -TenantFilter 'contoso.com')
        $R.Id | Should -Be @('Audit|a1', 'Audit|a2')
        $R[0].Message | Should -Match 'admin@contoso.com'
        $R[1].Message | Should -Match 'performed'
    }

    It 'ignores no-op Substrate Management updates but keeps real changes by it' {
        $Noop = [pscustomobject]@{ id = 'n1'; activityDateTime = '2026-10-31T17:00:00Z'; activityDisplayName = 'Update user'; result = 'success'; initiatedBy = @{ app = @{ displayName = 'Microsoft Substrate Management' } }; targetResources = @(@{ id = 'bg1'; modifiedProperties = @(@{ displayName = 'Included Updated Properties' }, @{ displayName = 'TargetId.UserType' }) }) }
        $Real = [pscustomobject]@{ id = 'r1'; activityDateTime = '2026-10-31T17:00:00Z'; activityDisplayName = 'Update user'; result = 'success'; initiatedBy = @{ app = @{ displayName = 'Microsoft Substrate Management' } }; targetResources = @(@{ id = 'bg1'; modifiedProperties = @(@{ displayName = 'StrongAuthenticationMethod' }) }) }
        $script:AuditsTarget = @($Noop, $Real)
        (@(Get-CIPPAlertBreakGlassActivity -TenantFilter 'contoso.com')).Id | Should -Be @('Audit|r1')
    }

    It 'raises a disabled or deleted account' {
        $script:UserMode = 'disabled'
        (Get-CIPPAlertBreakGlassActivity -TenantFilter 'contoso.com').Type | Should -Be 'AccountDisabled'
        $script:UserMode = 'missing'
        $script:Uris.Clear()
        $R = @(Get-CIPPAlertBreakGlassActivity -TenantFilter 'contoso.com')
        $R.Type | Should -Be 'AccountMissing'
        ($script:Uris | Where-Object { $_ -match 'signIns' }) | Should -BeNullOrEmpty
    }

    It 'still checks directory changes when sign-in logs need P1' {
        $script:SignInMode = 'nop1'
        $script:AuditsTarget = @([pscustomobject]@{ id = 'a1'; activityDateTime = '2026-10-31T17:00:00Z'; activityDisplayName = 'Update user'; result = 'success'; initiatedBy = @{ app = @{ displayName = 'Some app' } } })
        $R = @(Get-CIPPAlertBreakGlassActivity -TenantFilter 'contoso.com')
        $R.Type | Should -Be 'DirectoryChange'
        $script:Logs | Should -Match 'Entra ID P1'
    }

    Context 'planned break-glass work (shapes from imtecservices.com, 2026-12-13)' {
        BeforeEach {
            $Ip = '76.247.107.61'
            function New-BgSignIn { param($Id, $AppId, $App, $Code = 0, $IpAddress = '76.247.107.61', $At = '2026-12-13T23:04:42Z')
                [pscustomobject]@{ id = $Id; createdDateTime = $At; appId = $AppId; appDisplayName = $App; ipAddress = $IpAddress; location = @{}; status = @{ errorCode = $Code } }
            }
            function New-BgAudit { param($Id, $Activity, $At = '2026-12-13T23:05:10Z', $Reason = '', $Details = @(), $Props = @(), [switch]$Self, [switch]$Us, $App, $Service = 'Authentication Methods')
                $By = if ($Self) { @{ user = @{ id = 'bg1'; userPrincipalName = 'bg@contoso.com'; ipAddress = '23.98.196.171' } } }
                elseif ($Us) { @{ user = @{ id = 'gdap'; userPrincipalName = 'user_142dd86295bf4d9dab321b7fb8993c24@aspendoracsp.com' } } }
                else { @{ app = @{ displayName = $App } } }
                if ($Us) { $Details = @($Details) + @(@{ key = 'InitiatedFrom'; value = "CIPP-SAM ($script:OurApp)" }) }
                [pscustomobject]@{ id = $Id; activityDateTime = $At; activityDisplayName = $Activity; loggedByService = $Service; result = 'success'; resultReason = $Reason
                    initiatedBy = $By; additionalDetails = @($Details); targetResources = @(@{ id = 'bg1'; type = 'User'; modifiedProperties = @($Props | ForEach-Object { @{ displayName = $_ } }) }) }
            }
            $script:SignIns = @(
                New-BgSignIn 's1' '4765445b-32c6-49b0-83e6-1d93765276ca' 'OfficeHome' 50140 -At '2026-12-13T23:01:48Z'
                New-BgSignIn 's2' '19db86c3-b2b9-44cc-b339-36da233a3be2' 'My Signins' 50072 -At '2026-12-13T23:02:29Z'
                New-BgSignIn 's3' '19db86c3-b2b9-44cc-b339-36da233a3be2' 'My Signins' 0
                New-BgSignIn 's4' '8c59ead7-d703-4a27-9e55-c96a0054c8d2' 'My Profile' 50126 -At '2026-12-13T23:09:44Z'
            )
            $script:AuditsBy = @(
                New-BgAudit 'a1' 'User registered security info' -At '2026-12-13T23:04:10Z' -Self -Reason 'User registered Mobile Phone SMS' -Details @(@{ key = 'AuthenticationMethodType'; value = 'MobilePhoneSMS' })
                New-BgAudit 'a2' 'User registered security info' -At '2026-12-13T23:05:10Z' -Self -Reason 'User registered Passkey' -Details @(@{ key = 'AuthenticationMethodType'; value = 'Passkey' })
                New-BgAudit 'a3' 'User registered security info' -At '2026-12-13T23:05:10Z' -Self -Reason 'User registered security info' -Details @(@{ key = 'InitiatedFrom'; value = 'My Signins (19db86c3-b2b9-44cc-b339-36da233a3be2)' })
            )
            $script:AuditsTarget = @(
                New-BgAudit 'p1' 'Update user' -App 'Device Registration Service' -Service 'Core Directory' -Props @('SearchableDeviceKey', 'Included Updated Properties', 'TargetId.UserType')
                New-BgAudit 'p2' 'Update user' -App 'Azure Credential Configuration Endpoint Service' -Service 'Core Directory' -Props @('StrongAuthenticationMethod', 'StrongAuthenticationUserDetails')
                New-BgAudit 'u1' 'Admin deleted security info' -At '2026-12-13T23:46:51Z' -Us -Reason 'Admin deleted phone method for user'
                New-BgAudit 'u2' 'Admin registered security info' -At '2026-12-13T23:47:10Z' -Us -Reason 'Admin registered phone method for user'
            )
            $script:Window = [pscustomobject]@{ RowKey = 'w1'; UserId = '*'; StartUtc = '2026-12-13T22:55:00Z'; EndUtc = '2026-12-13T23:55:00Z'; AllowedIps = $Ip; Reason = 'FIDO2 enrolment CW 61000'; TicketId = '61000' }
        }

        It 'documents the whole FIDO2 enrolment inside a window and tickets nothing' {
            $script:Windows = @($script:Window)
            Get-CIPPAlertBreakGlassActivity -TenantFilter 'contoso.com' | Should -BeNullOrEmpty
            @($script:Traced['Get-CIPPAlertBreakGlassActivityPlanned']).Count | Should -Be 11
            $script:Notes.Count | Should -Be 1
            $script:Notes[0].TicketId | Should -Be 61000
            $script:Notes[0].CompanyId | Should -Be 250
            ($script:Uris | Where-Object { $_ -match '/authentication/methods' }).Count | Should -Be 1
        }

        It 'without a window still pages the sign-ins and the SMS registration, but not our app or the passkey' {
            $R = @(Get-CIPPAlertBreakGlassActivity -TenantFilter 'contoso.com')
            ($R | Where-Object Type -Like 'SignIn*').Id | Should -Be @('SignIn|s1', 'SignIn|s2', 'SignIn|s3', 'SignIn|s4')
            ($R | Where-Object Type -EQ 'DirectoryChange').Id | Should -Be @('Audit|a1')
            @($script:Traced['Get-CIPPAlertBreakGlassActivityPlanned']).Id | Should -Contain 'Audit|u1'
            @($script:Traced['Get-CIPPAlertBreakGlassActivityPlanned']).Id | Should -Contain 'Audit|a3'
            $script:Notes.Count | Should -Be 0
        }

        It 'inside a window still pages another IP, another app, and a role change by our app' {
            $script:Windows = @($script:Window)
            $script:SignIns = @(
                New-BgSignIn 'x1' '19db86c3-b2b9-44cc-b339-36da233a3be2' 'My Signins' 0 -IpAddress '203.0.113.9'
                New-BgSignIn 'x2' 'c44b4083-3bb0-49c1-b47d-974e53cbdf3c' 'Azure Portal' 0
            )
            $script:AuditsBy = @()
            $script:AuditsTarget = @(New-BgAudit 'r1' 'Add member to role' -Us -Service 'Core Directory' -Props @('Role.DisplayName'))
            $R = @(Get-CIPPAlertBreakGlassActivity -TenantFilter 'contoso.com')
            @($R.Id | Sort-Object) | Should -Be @('Audit|r1', 'SignIn|x1', 'SignIn|x2')
        }

        It 'accepts a window IP given as a CIDR range' {
            $script:Window.AllowedIps = '10.1.1.1, 76.247.107.0/24'
            $script:Windows = @($script:Window)
            $script:AuditsBy = @(); $script:AuditsTarget = @()
            Get-CIPPAlertBreakGlassActivity -TenantFilter 'contoso.com' | Should -BeNullOrEmpty
            $script:Window.AllowedIps = '76.247.106.0/24'
            @(Get-CIPPAlertBreakGlassActivity -TenantFilter 'contoso.com').Count | Should -Be 4
        }

        It 'pages a method left behind once planned work is over' {
            $script:SignIns = @(); $script:AuditsBy = @()
            $script:AuditsTarget = @(New-BgAudit 'u2' 'Admin registered security info' -Us -Reason 'Admin registered phone method for user')
            $script:Methods = @($script:Methods) + @([pscustomobject]@{ '@odata.type' = '#microsoft.graph.phoneAuthenticationMethod'; id = 'ph1' })
            $R = @(Get-CIPPAlertBreakGlassActivity -TenantFilter 'contoso.com')
            $R.Id | Should -Be @('LeftoverMethod|bg1|ph1')
            $R[0].Type | Should -Be 'MethodLeftAfterPlannedWork'
        }

        It 'does not re-check methods while a window is still open' {
            $Now = (Get-Date).ToUniversalTime()
            $script:Windows = @([pscustomobject]@{ RowKey = 'w2'; UserId = 'bg1'; StartUtc = $Now.AddMinutes(-30).ToString('o'); EndUtc = $Now.AddMinutes(30).ToString('o'); AllowedIps = ''; Reason = 'test' })
            $script:SignIns = @(); $script:AuditsBy = @()
            $script:AuditsTarget = @(New-BgAudit 'u2' 'Admin registered security info' -Us -At $Now.AddMinutes(-5).ToString('o') -Reason 'Admin registered phone method for user')
            Get-CIPPAlertBreakGlassActivity -TenantFilter 'contoso.com' | Should -BeNullOrEmpty
            ($script:Uris | Where-Object { $_ -match '/authentication/methods' }) | Should -BeNullOrEmpty
        }

        It 'treats a security-info sign-in from a CIPP trusted IP as planned without a window, but not a wrong password' {
            $script:Trusted = @('76.247.107.61')
            $script:AuditsBy = @(); $script:AuditsTarget = @()
            $R = @(Get-CIPPAlertBreakGlassActivity -TenantFilter 'contoso.com')
            $R.Id | Should -Be @('SignIn|s4')
        }
    }
}
