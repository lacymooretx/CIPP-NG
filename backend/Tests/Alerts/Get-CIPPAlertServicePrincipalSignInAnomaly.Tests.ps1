# Aspendora fork (Vikunja CIPP-60 phase 3): service principal sign-ins from new IP ranges, bursts of bad-secret
# failures and known-bad IPs. The first run learns ranges silently (IoC hits still alert); each finding notifies once.
# Runs on the real AlertLifecycle.

BeforeAll {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $RepoRoot 'Tests/Alerts/AlertLifecycleHarness.ps1')
    . (Join-Path $RepoRoot 'Modules/CIPPAlerts/Public/Alerts/Get-CIPPAlertServicePrincipalSignInAnomaly.ps1')

    function New-GraphGetRequest {
        [CmdletBinding()] param($uri, $tenantid, [switch]$Stream)
        $script:Uris.Add($uri)
        if ($script:GraphError) { throw $script:GraphError }
        foreach ($SignIn in $script:SignIns) { $SignIn }
    }
    function Get-CIPPTenantPartitionKey {
        param($TenantFilter, $Lookup)
        [pscustomobject]@{ Primary = 'cust-1'; All = @('cust-1', 'contoso.com') }
    }
    function Get-Tenants {
        param([switch]$IncludeAll)
        if ($script:TenantsError) { throw $script:TenantsError }
        @([pscustomobject]@{ customerId = 'client-2'; defaultDomainName = 'fabrikam.com' })
    }
    function New-SignIn {
        param($AppId = 'app-1', $Ip, $Code = 0, $When = '2026-12-24T10:00:00Z', $Name = 'Backup App', $Owner = $null, $Country = 'US', $City = 'Dallas')
        [pscustomobject]@{
            createdDateTime     = $When
            appId               = $AppId
            appDisplayName      = $Name
            appOwnerTenantId    = $Owner
            servicePrincipalId  = "sp-$AppId"
            ipAddress           = $Ip
            status              = [pscustomobject]@{ errorCode = $Code }
            location            = [pscustomobject]@{ city = $City; countryOrRegion = $Country }
            resourceDisplayName = 'Microsoft Graph'
        }
    }
    function Invoke-Run { @(Get-CIPPAlertServicePrincipalSignInAnomaly -TenantFilter 'contoso.com' -InputValue $script:AlertInput | Where-Object { $_ }) }
    function Get-StoredPrefix {
        param($AppId)
        @(ConvertFrom-Json -InputObject ([string]$script:Store['SPSignInBaseline']["cust-1|$AppId"].Prefixes))
    }
    function Initialize-Tenant {
        $script:SignIns = @(New-SignIn -Ip '20.1.2.10')
        $null = Invoke-Run
    }
}

Describe 'Get-CIPPAlertServicePrincipalSignInAnomaly' {
    BeforeEach {
        Reset-AlertStore
        $script:Uris = [System.Collections.Generic.List[string]]::new()
        $script:GraphError = $null
        $script:AlertInput = $null
        $script:SignIns = @()
        $script:TenantsError = $null
        $env:TenantID = 'partner-1'
    }

    It 'seeds silently on the first run and reads at most one day' {
        $script:SignIns = @(
            (New-SignIn -Ip '20.1.2.10'),
            (New-SignIn -Ip '40.5.6.7' -Code 7000215), (New-SignIn -Ip '40.5.6.7' -Code 7000215), (New-SignIn -Ip '40.5.6.7' -Code 7000215),
            (New-SignIn -Ip '40.5.6.7' -Code 7000215), (New-SignIn -Ip '40.5.6.7' -Code 7000215), (New-SignIn -Ip '40.5.6.7' -Code 7000215)
        )
        Invoke-Run | Should -BeNullOrEmpty
        $Row = $script:Store['SPSignInBaseline']['cust-1|app-1']
        $Row | Should -Not -BeNullOrEmpty
        [bool]$Row.Seeded | Should -BeTrue
        Get-StoredPrefix 'app-1' | Should -Be @('20.1.2.0/24')
        $script:Store['SPSignInBaseline'].Keys | Should -Contain 'cust-1|_seeded'

        $script:Uris[0] | Should -Match "signInEventTypes/any\(t: t eq 'servicePrincipal'\)"
        $Start = [datetime]::Parse(([regex]::Match($script:Uris[0], 'createdDateTime ge (\S+)')).Groups[1].Value, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal)
        $Start | Should -BeGreaterOrEqual ([datetime]::UtcNow.AddDays(-1).AddMinutes(-5))
    }

    It 'does not use $select, which breaks paging of service principal sign-ins' {
        $null = Invoke-Run
        $script:Uris[0] | Should -Not -Match '\$select'
        $script:Uris[0] | Should -Match 'servicePrincipal'
    }

    It 'stays quiet for a sign-in from a known range' {
        Initialize-Tenant
        $script:SignIns = @((New-SignIn -Ip '20.1.2.99'), (New-SignIn -Ip '20.1.2.10'))
        Invoke-Run | Should -BeNullOrEmpty
    }

    It 'reads only since the last run on later runs' {
        Initialize-Tenant
        $null = Invoke-Run
        $Start = [datetime]::Parse(([regex]::Match($script:Uris[1], 'createdDateTime ge (\S+)')).Groups[1].Value, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal)
        $Start | Should -BeGreaterThan ([datetime]::UtcNow.AddHours(-1))
    }

    It 'alerts once on a successful sign-in from a new range and learns it' {
        Initialize-Tenant
        $script:SignIns = @((New-SignIn -Ip '51.9.8.7' -When '2026-12-24T11:00:00Z'), (New-SignIn -Ip '51.9.8.8' -When '2026-12-24T11:05:00Z'))
        $Out = @(Invoke-Run)
        $Out.Count | Should -Be 1
        $Out[0].Reason | Should -Be 'NewIP'
        $Out[0].Id | Should -Be 'NewIP|app-1|51.9.8.0/24'
        $Out[0].AppDisplayName | Should -Be 'Backup App'
        $Out[0].AppId | Should -Be 'app-1'
        $Out[0].IPs | Should -Be '51.9.8.7, 51.9.8.8'
        $Out[0].Count | Should -Be 2
        $Out[0].FirstSeen | Should -Be '2026-12-24T11:00:00Z'
        $Out[0].LastSeen | Should -Be '2026-12-24T11:05:00Z'
        $Out[0].Location | Should -Be 'Dallas, US'
        $Out[0].Tenant | Should -Be 'contoso.com'
        Get-StoredPrefix 'app-1' | Should -Be @('20.1.2.0/24', '51.9.8.0/24')
        [bool]$script:Store['SPSignInBaseline']['cust-1|app-1'].Seeded | Should -BeTrue

        Invoke-Run | Should -BeNullOrEmpty
    }

    It 'alerts on the first sign-in of an app it has never seen' {
        Initialize-Tenant
        $script:SignIns = @(New-SignIn -AppId 'app-2' -Ip '20.1.2.10' -Name 'New App')
        $Out = @(Invoke-Run)
        $Out.Id | Should -Be @('NewIP|app-2|20.1.2.0/24')
        $Out[0].Message | Should -Match 'first sign-in since monitoring began'
        [bool]$script:Store['SPSignInBaseline']['cust-1|app-2'].Seeded | Should -BeFalse
    }

    It 'groups IPv6 sign-ins by /64' {
        $script:SignIns = @(New-SignIn -Ip '2603:1030:20e:3::23c')
        $null = Invoke-Run
        Get-StoredPrefix 'app-1' | Should -Be @('2603:1030:20e:3::/64')
        $script:SignIns = @(New-SignIn -Ip '2603:1030:20e:3:abcd::1')
        Invoke-Run | Should -BeNullOrEmpty
    }

    It 'handles createdDateTime already converted to DateTime' {
        Initialize-Tenant
        $script:SignIns = @(New-SignIn -Ip '51.9.8.7' -When ([datetime]::SpecifyKind([datetime]'2026-12-24T11:00:00', [System.DateTimeKind]::Utc)))
        (Invoke-Run)[0].FirstSeen | Should -Be '2026-12-24T11:00:00Z'
    }

    It 'alerts on a burst of bad-secret failures at the threshold, once' {
        Initialize-Tenant
        $script:SignIns = @(
            (New-SignIn -Ip '40.5.6.7' -Code 7000215 -When '2026-12-24T12:00:00Z'), (New-SignIn -Ip '40.5.6.7' -Code 7000215 -When '2026-12-24T12:01:00Z'),
            (New-SignIn -Ip '41.5.6.7' -Code 7000222 -When '2026-12-24T12:02:00Z'), (New-SignIn -Ip '41.5.6.7' -Code 7000215 -When '2026-12-24T12:03:00Z'),
            (New-SignIn -Ip '41.5.6.7' -Code 7000215 -When '2026-12-24T12:04:00Z')
        )
        $Out = @(Invoke-Run)
        $Out.Count | Should -Be 1
        $Out[0].Reason | Should -Be 'FailureBurst'
        $Out[0].Id | Should -Be 'FailureBurst|app-1|2026-12-24'
        $Out[0].Count | Should -Be 5
        $Out[0].IPs | Should -Be '40.5.6.7, 41.5.6.7'
        $Out[0].FirstSeen | Should -Be '2026-12-24T12:00:00Z'
        $Out[0].LastSeen | Should -Be '2026-12-24T12:04:00Z'
        $Out[0].Message | Should -Match '7000215, 7000222'
        Get-StoredPrefix 'app-1' | Should -Be @('20.1.2.0/24')

        Invoke-Run | Should -BeNullOrEmpty
    }

    It 'stays quiet below the threshold and for failures from known ranges or other error codes' {
        Initialize-Tenant
        $script:SignIns = @(
            (New-SignIn -Ip '40.5.6.7' -Code 7000215), (New-SignIn -Ip '40.5.6.7' -Code 7000215),
            (New-SignIn -Ip '40.5.6.7' -Code 7000215), (New-SignIn -Ip '40.5.6.7' -Code 7000215),
            (New-SignIn -Ip '20.1.2.50' -Code 7000215), (New-SignIn -Ip '40.5.6.7' -Code 50126)
        )
        Invoke-Run | Should -BeNullOrEmpty
    }

    It 'uses the failure threshold input' {
        Initialize-Tenant
        $script:AlertInput = [pscustomobject]@{ SPSignInFailureThreshold = '3' }
        $script:SignIns = @((New-SignIn -Ip '40.5.6.7' -Code 7000215), (New-SignIn -Ip '40.5.6.7' -Code 7000215), (New-SignIn -Ip '40.5.6.7' -Code 7000215))
        (Invoke-Run).Reason | Should -Be @('FailureBurst')
    }

    It 'alerts on an IoC IP even on the seed run and never learns it' {
        $script:SignIns = @((New-SignIn -Ip '20.1.2.10'), (New-SignIn -Ip '199.19.77.84' -Code 7000215), (New-SignIn -Ip '199.19.77.84'))
        $Out = @(Invoke-Run)
        $Out.Count | Should -Be 1
        $Out[0].Reason | Should -Be 'IoC'
        $Out[0].IPs | Should -Be '199.19.77.84'
        $Out[0].Count | Should -Be 2
        $Out[0].Message | Should -Match '1 successful'
        Get-StoredPrefix 'app-1' | Should -Be @('20.1.2.0/24')
        Invoke-Run | Should -BeNullOrEmpty
    }

    It 'adds IoC IPs from the input to the built-in list' {
        Initialize-Tenant
        $script:AlertInput = [pscustomobject]@{ SPSignInIocIps = '203.0.113.5, 203.0.113.6' }
        $script:SignIns = @(New-SignIn -Ip '203.0.113.6' -Code 7000215)
        (Invoke-Run).Reason | Should -Be @('IoC')
    }

    It 'ignores app ids on the ignore list' {
        Initialize-Tenant
        $script:AlertInput = [pscustomobject]@{ SPSignInIgnoreAppIds = 'APP-1, app-9' }
        $script:SignIns = @(
            (New-SignIn -Ip '51.9.8.7'), (New-SignIn -Ip '199.19.77.18'),
            (New-SignIn -Ip '40.5.6.7' -Code 7000215), (New-SignIn -Ip '40.5.6.7' -Code 7000215), (New-SignIn -Ip '40.5.6.7' -Code 7000215),
            (New-SignIn -Ip '40.5.6.7' -Code 7000215), (New-SignIn -Ip '40.5.6.7' -Code 7000215)
        )
        Invoke-Run | Should -BeNullOrEmpty
        Get-StoredPrefix 'app-1' | Should -Be @('20.1.2.0/24')
    }

    It 'skips a tenant without Entra ID P1 with a warning and does not seed' {
        $script:GraphError = 'Authentication_RequestFromNonPremiumTenantOrB2CTenant: Tenant does not have a premium license'
        Invoke-Run | Should -BeNullOrEmpty
        $script:Store['SPSignInBaseline'] | Should -BeNullOrEmpty
        $script:Logs[-1].Sev | Should -Be 'Warning'
        $script:Logs[-1].Message | Should -Match 'Entra ID P1'
    }

    It 'logs other read failures and does not seed' {
        $script:GraphError = 'Gateway timeout'
        Invoke-Run | Should -BeNullOrEmpty
        $script:Store['SPSignInBaseline'] | Should -BeNullOrEmpty
        $script:Logs[-1].Message | Should -Match 'could not read sign-ins: Gateway timeout'
    }

    Context 'apps on rotating cloud IP ranges (Avanan, backup workers)' {
        BeforeAll {
            $script:Avanan = '751fc53b-87ee-461c-b1fb-4761da95acde'
            $script:AvananOwner = '5c37d5b5-54f7-46e7-bc09-2eaa1ef1b541'
            function New-Avanan { param($Ip, $Code = 0, $Country = 'US', $City = 'Ashburn') New-SignIn -AppId $script:Avanan -Name 'AVANAN Cloud Security Platform V2' -Owner $script:AvananOwner -Ip $Ip -Code $Code -Country $Country -City $City }
        }

        It 'stays quiet when a vendor app signs in from new AWS ranges (the 12/25 Avanan flood)' {
            $script:SignIns = @(New-Avanan -Ip '3.80.154.10')
            $null = Invoke-Run
            $script:SignIns = @('3.80.154.126', '75.101.177.3', '184.195.124.9', '54.224.57.20', '34.239.247.145', '100.48.220.7') | ForEach-Object { New-Avanan -Ip $_ }
            Invoke-Run | Should -BeNullOrEmpty
            (Get-StoredPrefix $script:Avanan).Count | Should -Be 6
            $Row = $script:Store['SPSignInBaseline']["cust-1|$script:Avanan"]
            $Row.OwnerTenantId | Should -Be $script:AvananOwner
            @(ConvertFrom-Json -InputObject ([string]$Row.Countries)) | Should -Be @('US')
        }

        It 'alerts once when a vendor app signs in from a new country' {
            $script:SignIns = @(New-Avanan -Ip '3.80.154.10')
            $null = Invoke-Run
            $script:SignIns = @((New-Avanan -Ip '3.80.155.10'), (New-Avanan -Ip '185.220.101.4' -Country 'NL' -City 'Amsterdam'))
            $Out = @(Invoke-Run)
            $Out.Count | Should -Be 1
            $Out[0].Reason | Should -Be 'NewCountry'
            $Out[0].Id | Should -Be "NewCountry|$script:Avanan|NL"
            $Out[0].IPs | Should -Be '185.220.101.4'
            $Out[0].Location | Should -Be 'Amsterdam, NL'
            $Out[0].Message | Should -Match 'known: US'
            $script:SignIns = @(New-Avanan -Ip '185.220.102.4' -Country 'NL')
            Invoke-Run | Should -BeNullOrEmpty
        }

        It 'learns countries silently for a row stored before countries were recorded' {
            $script:Store['SPSignInBaseline'] = @{
                'cust-1|_seeded'          = [pscustomobject]@{ PartitionKey = 'cust-1'; RowKey = '_seeded'; LastRunUtc = [datetime]::UtcNow.AddHours(-1).ToString('o') }
                "cust-1|$script:Avanan" = [pscustomobject]@{ PartitionKey = 'cust-1'; RowKey = $script:Avanan; Prefixes = '["3.80.154.0/24"]'; AppDisplayName = 'AVANAN' }
            }
            $script:SignIns = @((New-Avanan -Ip '52.1.1.1'), (New-Avanan -Ip '20.50.1.1' -Country 'IE'))
            Invoke-Run | Should -BeNullOrEmpty
            @(ConvertFrom-Json -InputObject ([string]$script:Store['SPSignInBaseline']["cust-1|$script:Avanan"].Countries)) | Should -Be @('IE', 'US')
        }

        It 'treats a tenant-owned app with 8 or more known ranges as roaming (the 3E backup worker)' {
            $script:SignIns = 1..8 | ForEach-Object { New-SignIn -AppId 'bkp' -Owner 'cust-1' -Ip "44.$_.1.1" }
            $null = Invoke-Run
            $script:SignIns = @(New-SignIn -AppId 'bkp' -Owner 'cust-1' -Ip '52.89.181.237')
            Invoke-Run | Should -BeNullOrEmpty
            $script:SignIns = @(New-SignIn -AppId 'bkp' -Owner 'cust-1' -Ip '45.1.1.1' -Country 'RU' -City 'Moscow')
            (Invoke-Run).Id | Should -Be @('NewCountry|bkp|RU')
        }

        It 'still alerts NewIP for apps owned by this tenant, a managed tenant or the partner tenant' {
            Initialize-Tenant
            $script:SignIns = @(
                (New-SignIn -AppId 'own' -Owner 'cust-1' -Ip '51.9.8.7'),
                (New-SignIn -AppId 'msp' -Owner 'partner-1' -Ip '51.9.8.7'),
                (New-SignIn -AppId 'cli' -Owner 'client-2' -Ip '51.9.8.7')
            )
            $Out = @(Invoke-Run)
            ($Out.Reason | Select-Object -Unique) | Should -Be 'NewIP'
            $Out.AppId | Sort-Object | Should -Be @('cli', 'msp', 'own')
        }

        It 'still alerts on a bad-secret burst and IoC hits for a vendor app' {
            $script:SignIns = @(New-Avanan -Ip '3.80.154.10')
            $null = Invoke-Run
            $script:SignIns = @((1..5 | ForEach-Object { New-Avanan -Ip '40.5.6.7' -Code 7000215 }) + @(New-Avanan -Ip '199.19.77.84'))
            (Invoke-Run).Reason | Sort-Object | Should -Be @('FailureBurst', 'IoC')
        }

        It 'works when the tenant list cannot be read' {
            $script:TenantsError = 'table unavailable'
            $script:SignIns = @(New-Avanan -Ip '3.80.154.10')
            $null = Invoke-Run
            $script:SignIns = @(New-Avanan -Ip '54.224.57.20')
            Invoke-Run | Should -BeNullOrEmpty
        }
    }
}
