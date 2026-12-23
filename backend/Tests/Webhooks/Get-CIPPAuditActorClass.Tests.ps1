# Aspendora fork (Vikunja CIPP-32): who performed an audit-logged change. Actor strings below follow the real records:
# the GDAP Exchange shape was seen in production on 2026-10-29 (customer domain, then the PARTNER tenant id and the
# partner user's object id), the NT SERVICE actor is Exchange re-applying its own config.

BeforeAll {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $RepoRoot 'Modules/CIPPCore/Public/Webhooks/Get-CIPPAuditActorClass.ps1')
    $script:Customer = 'e75dcc09-5152-44ca-8550-f8f22fa4cfa3'
    $script:Msp = '8d6a4ab1-ca4b-4899-b961-c13b1fe0323d'
    $script:Other = '11111111-2222-4333-8444-555555555555'
    $script:CippApp = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
    function New-Rec {
        param([string]$UserId, [string]$UserKey, $UserType = 2, [hashtable]$Extra = @{})
        $R = [ordered]@{ OrganizationId = $script:Customer; UserId = $UserId; UserKey = ($UserKey ? $UserKey : $UserId); UserType = $UserType; AppId = ''; ClientAppId = '' }
        foreach ($K in $Extra.Keys) { $R[$K] = $Extra[$K] }
        [pscustomobject]$R
    }
}

Describe 'Get-CIPPAuditActorClass' {
    It 'classifies a GDAP admin of the MSP partner tenant as MSP' {
        $R = Get-CIPPAuditActorClass -Record (New-Rec "contoso.onmicrosoft.com\tenant: $script:Msp, object: ca2a58ac-0202-49db-b889-193fd5ed0bad") -MappedUserId 'tech@fabrikampartner.com' -MspTenantIds @($script:Msp)
        $R.Class | Should -Be 'MSP'
        $R.IsMsp | Should -BeTrue
        $R.Detail | Should -Match 'tech@fabrikampartner.com'
    }

    It 'classifies a GDAP admin of a different partner tenant as OtherPartner, not MSP' {
        $R = Get-CIPPAuditActorClass -Record (New-Rec "contoso.onmicrosoft.com\tenant: $script:Other, object: ca2a58ac-0202-49db-b889-193fd5ed0bad") -MspTenantIds @($script:Msp)
        $R.Class | Should -Be 'OtherPartner'
        $R.IsMsp | Should -BeFalse
    }

    It 'treats any partner as the MSP when no MSP tenant id is configured' {
        (Get-CIPPAuditActorClass -Record (New-Rec "contoso.onmicrosoft.com\tenant: $script:Other, object: ca2a58ac-0202-49db-b889-193fd5ed0bad")).Class | Should -Be 'MSP'
    }

    It 'classifies a customer admin as Tenant' {
        $R = Get-CIPPAuditActorClass -Record (New-Rec 'admin@contoso.com' '10032000ABCDEF12') -MspTenantIds @($script:Msp)
        $R.Class | Should -Be 'Tenant'
        $R.IsMsp | Should -BeFalse
    }

    It 'classifies Exchange service actors as Microsoft' {
        (Get-CIPPAuditActorClass -Record (New-Rec 'NT SERVICE\MSExchangeAdminApiNetCore (Microsoft.Exchange.AdminApi.NetCore)')).Class | Should -Be 'Microsoft'
        (Get-CIPPAuditActorClass -Record (New-Rec 'NT AUTHORITY\SYSTEM (Microsoft.Exchange.ServiceHost)')).Class | Should -Be 'Microsoft'
        (Get-CIPPAuditActorClass -Record (New-Rec 'something' -UserType 4)).Class | Should -Be 'Microsoft'
    }

    It 'classifies the CIPP application acting app-only as CIPP' {
        $R = Get-CIPPAuditActorClass -Record (New-Rec 'ServicePrincipal_x' -UserType 5 -Extra @{ AppId = $script:CippApp }) -CippAppId $script:CippApp -MspTenantIds @($script:Msp)
        $R.Class | Should -Be 'CIPP'
        $R.IsMsp | Should -BeTrue
        $Mapped = [pscustomobject]@{ appId = $script:CippApp; displayName = 'CIPP-SAM' }
        (Get-CIPPAuditActorClass -Record (New-Rec 'ServicePrincipal_x' -UserType 5) -MappedUserId $Mapped -CippAppId $script:CippApp).Class | Should -Be 'CIPP'
    }

    It 'classifies any other service principal as App' {
        (Get-CIPPAuditActorClass -Record (New-Rec 'ServicePrincipal_6f1c2a4e-1b0e-4f6e-9a55-0d6a3f1e2b7c' -UserType 5) -CippAppId $script:CippApp -MspTenantIds @($script:Msp)).Class | Should -Be 'App'
    }

    It 'uses the Entra ActorContextId for a partner admin acting in Entra' {
        $Rec = New-Rec 'tech@fabrikampartner.com' -Extra @{ ActorContextId = $script:Msp }
        (Get-CIPPAuditActorClass -Record $Rec -MspTenantIds @($script:Msp)).Class | Should -Be 'MSP'
        $Own = New-Rec 'admin@contoso.com' -Extra @{ ActorContextId = $script:Customer }
        (Get-CIPPAuditActorClass -Record $Own -MspTenantIds @($script:Msp)).Class | Should -Be 'Tenant'
    }

    It 'recognises a legacy partner UPN only when the partner user is known' {
        $Rec = New-Rec 'user_ca2a58ac020249dbb889193fd5ed0bad@fabrikampartner.onmicrosoft.com'
        (Get-CIPPAuditActorClass -Record $Rec -MspTenantIds @($script:Msp) -PartnerUserLookup @{ 'ca2a58ac-0202-49db-b889-193fd5ed0bad' = @{} }).Class | Should -Be 'MSP'
        (Get-CIPPAuditActorClass -Record $Rec -MspTenantIds @($script:Msp) -PartnerUserLookup @{}).Class | Should -Be 'OtherPartner'
    }
}

Describe 'Get-CIPPAuditActorClass - service principal allowlist (Vikunja MSP-3)' {
    It 'classes an allowlisted service principal object id as AllowedApp, not MSP' {
        $R = Get-CIPPAuditActorClass -Record (New-Rec 'ServicePrincipal_6F1C2A4E-1b0e-4f6e-9a55-0d6a3f1e2b7c' -UserType 5) -MspTenantIds @($script:Msp) -AllowedAppIds @('6f1c2a4e-1b0e-4f6e-9a55-0d6a3f1e2b7c')
        $R.Class | Should -Be 'AllowedApp'
        $R.IsMsp | Should -BeFalse
    }

    It 'matches an allowlisted app id on the record or the mapped service principal' {
        $AppId = '01fc33a7-78ba-4d2f-a4b7-768e336e890e'
        (Get-CIPPAuditActorClass -Record (New-Rec 'ServicePrincipal_x' -UserType 5 -Extra @{ AppId = $AppId }) -AllowedAppIds @($AppId)).Class | Should -Be 'AllowedApp'
        $Mapped = [pscustomobject]@{ appId = $AppId; id = 'sp-object'; displayName = 'MS-PIM' }
        (Get-CIPPAuditActorClass -Record (New-Rec 'ServicePrincipal_x' -UserType 5) -MappedUserId $Mapped -AllowedAppIds @($AppId)).Class | Should -Be 'AllowedApp'
    }

    It 'leaves other service principals as App' {
        (Get-CIPPAuditActorClass -Record (New-Rec 'ServicePrincipal_6f1c2a4e-1b0e-4f6e-9a55-0d6a3f1e2b7c' -UserType 5) -AllowedAppIds @('00000000-0000-0000-0000-000000000001')).Class | Should -Be 'App'
    }

    It 'never lets the allowlist turn a tenant user or a partner admin into AllowedApp' {
        (Get-CIPPAuditActorClass -Record (New-Rec 'user@contoso.com' -UserType 0) -AllowedAppIds @('user@contoso.com')).Class | Should -Be 'Tenant'
    }

    It 'still classes the CIPP app as CIPP when it is also on the allowlist' {
        (Get-CIPPAuditActorClass -Record (New-Rec 'ServicePrincipal_x' -UserType 5 -Extra @{ AppId = $script:CippApp }) -CippAppId $script:CippApp -AllowedAppIds @($script:CippApp)).Class | Should -Be 'CIPP'
    }

    Context 'Exchange app-only actors and trusted vendors' {
        BeforeAll {
            $script:Avanan = '5f1e63f8-2f48-4458-aec8-9d2dee8e4f01'
            $script:Vendors = @{ $script:Avanan = @{ Name = 'Avanan'; SenderDomains = @('cloud-sec-av.com') } }
        }

        It 'classes an Exchange ORG backslash app-id actor as App, not Tenant' {
            (Get-CIPPAuditActorClass -Record (New-Rec '3ENDT.onmicrosoft.com\6f1c2a4e-1b0e-4f6e-9a55-0d6a3f1e2b7c') -MspTenantIds @($script:Msp)).Class | Should -Be 'App'
        }

        It 'classes the Avanan app as TrustedVendor and returns its definition' {
            $R = Get-CIPPAuditActorClass -Record (New-Rec "3ENDT.onmicrosoft.com\$($script:Avanan.ToUpper())") -MspTenantIds @($script:Msp) -TrustedVendorApps $script:Vendors
            $R.Class | Should -Be 'TrustedVendor'
            $R.IsMsp | Should -BeFalse
            $R.Vendor.Name | Should -Be 'Avanan'
            $R.Detail | Should -Match 'Avanan application'
        }

        It 'matches the vendor on the app id of a ServicePrincipal_ actor too' {
            (Get-CIPPAuditActorClass -Record (New-Rec 'ServicePrincipal_b93afada-0000-4000-8000-000000000000' -UserType 5 -Extra @{ AppId = $script:Avanan }) -TrustedVendorApps $script:Vendors).Class | Should -Be 'TrustedVendor'
        }

        It 'does not trust a user whose name merely contains the vendor app id' {
            (Get-CIPPAuditActorClass -Record (New-Rec "$($script:Avanan)@contoso.com" -UserType 0) -TrustedVendorApps $script:Vendors).Class | Should -Be 'Tenant'
        }

        It 'classes CIPP acting app-only through Exchange as CIPP' {
            (Get-CIPPAuditActorClass -Record (New-Rec "contoso.onmicrosoft.com\$script:CippApp") -CippAppId $script:CippApp).Class | Should -Be 'CIPP'
        }

        It 'leaves a GDAP partner actor alone' {
            (Get-CIPPAuditActorClass -Record (New-Rec "contoso.onmicrosoft.com\tenant: $script:Msp, object: $script:Avanan") -MspTenantIds @($script:Msp) -TrustedVendorApps $script:Vendors).Class | Should -Be 'MSP'
        }
    }
}
