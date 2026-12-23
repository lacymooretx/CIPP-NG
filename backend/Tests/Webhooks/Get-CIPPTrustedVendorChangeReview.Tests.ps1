# Aspendora fork (Vikunja CIPP-32): which changes by a trusted vendor's app (Avanan) are routine. The parameters
# follow the real 3E records of 2026-12-22 (CW 62453-62455).

BeforeAll {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $RepoRoot 'Modules/CIPPCore/Public/Webhooks/Get-CIPPTrustedVendorChangeReview.ps1')
    . (Join-Path $RepoRoot 'Modules/CIPPCore/Public/Standards/Get-CIPPConnectionFilterAllowListReview.ps1')
    function Get-CIPPStandards { param($TenantFilter) }
    $script:Vendor = @{ Name = 'Avanan'; SenderDomains = @('cloud-sec-av.com') }
    $script:Smtp2Go = @('203.31.36.0/24', '43.228.184.0/24', '194.195.251.175')
    $script:AvananRanges = @('35.174.145.124', '18.97.17.224/28')
    $script:Settings = @([pscustomobject]@{
            IPAllowListAdd  = @($script:Smtp2Go | ForEach-Object { [pscustomobject]@{ label = $_; value = $_ } })
            ApprovedEntries = @($script:AvananRanges | ForEach-Object { [pscustomobject]@{ label = $_; value = $_ } })
        })
    function New-Params {
        param([hashtable]$Values)
        @(foreach ($Key in $Values.Keys) { [pscustomobject]@{ Name = $Key; Value = $Values[$Key] } })
    }
    function Invoke-Review {
        param([string]$Operation, [hashtable]$Values, $Settings = $script:Settings)
        Get-CIPPTrustedVendorChangeReview -Operation $Operation -Parameters (New-Params $Values) -Vendor $script:Vendor -TenantFilter '3endt.com' -Settings $Settings
    }
}

Describe 'Get-CIPPTrustedVendorChangeReview' {
    Context 'Set-HostedConnectionFilterPolicy' {
        It 'is routine when every SMTP2GO entry stays and only approved entries are added' {
            $List = (@($script:Smtp2Go) + @('35.174.145.124/32', '18.97.17.224/28')) -join ';'
            $R = Invoke-Review 'Set-HostedConnectionFilterPolicy' @{ Identity = 'Default'; IPAllowList = $List }
            $R.Routine | Should -BeTrue
            $R.Reasons | Should -BeNullOrEmpty
        }

        It 'is not routine when an SMTP2GO entry is removed' {
            $List = (@($script:Smtp2Go | Select-Object -Skip 1) + $script:AvananRanges) -join ';'
            $R = Invoke-Review 'Set-HostedConnectionFilterPolicy' @{ Identity = 'Default'; IPAllowList = $List }
            $R.Routine | Should -BeFalse
            $R.Reasons -join ' ' | Should -Match 'removed standard \(SMTP2GO\) entries: 203\.31\.36\.0/24'
        }

        It 'is not routine when an entry outside the standard is added' {
            $List = (@($script:Smtp2Go) + $script:AvananRanges + '198.51.100.0/24') -join ';'
            $R = Invoke-Review 'Set-HostedConnectionFilterPolicy' @{ Identity = 'Default'; IPAllowList = $List }
            $R.Routine | Should -BeFalse
            $R.Reasons -join ' ' | Should -Match '198\.51\.100\.0/24'
        }

        It 'is not routine when another setting changes too' {
            $R = Invoke-Review 'Set-HostedConnectionFilterPolicy' @{ Identity = 'Default'; IPAllowList = ($script:Smtp2Go -join ';'); EnableSafeList = 'True' }
            $R.Routine | Should -BeFalse
            $R.Reasons -join ' ' | Should -Match 'EnableSafeList'
        }

        It 'is not routine when the list uses add/remove syntax it cannot read' {
            (Invoke-Review 'Set-HostedConnectionFilterPolicy' @{ Identity = 'Default'; IPAllowList = '@{Remove=203.31.36.0/24}' }).Routine | Should -BeFalse
        }

        It 'is not routine when no allow list standard applies' {
            $R = Invoke-Review 'Set-HostedConnectionFilterPolicy' @{ Identity = 'Default'; IPAllowList = ($script:Smtp2Go -join ';') } -Settings @()
            $R.Routine | Should -BeFalse
            $R.Reasons -join ' ' | Should -Match 'no connection filter allow list standard'
        }

        It 'ignores Confirm and other common parameters' {
            (Invoke-Review 'Set-HostedConnectionFilterPolicy' @{ Identity = 'Default'; IPAllowList = ($script:Smtp2Go -join ';'); Confirm = 'False' }).Routine | Should -BeTrue
        }
    }

    Context 'spoofed-sender entries' {
        It 'is routine to allow spoofing from Avanan infrastructure' {
            (Invoke-Review 'New-TenantAllowBlockListSpoofItems' @{ Identity = 'Default'; SpoofType = 'External'; SpoofedUser = '*'; SendingInfrastructure = 'us-internal.cloud-sec-av.com'; Action = 'Allow' }).Routine | Should -BeTrue
        }

        It 'is not routine to allow spoofing from someone else''s infrastructure' {
            $R = Invoke-Review 'New-TenantAllowBlockListSpoofItems' @{ Identity = 'Default'; SpoofType = 'External'; SpoofedUser = '*'; SendingInfrastructure = 'mail.evil-cloud-sec-av.com'; Action = 'Allow' }
            $R.Routine | Should -BeFalse
            $R.Reasons -join ' ' | Should -Match 'evil-cloud-sec-av\.com'
        }

        It 'is routine to block' {
            (Invoke-Review 'New-TenantAllowBlockListSpoofItems' @{ Identity = 'Default'; SpoofType = 'External'; SpoofedUser = 'x@contoso.com'; SendingInfrastructure = 'bad.example'; Action = 'Block' }).Routine | Should -BeTrue
        }

        It 'is not routine to change an entry to Allow by id' {
            (Invoke-Review 'Set-TenantAllowBlockListSpoofItems' @{ Identity = 'Default'; Ids = 'abc'; Action = 'Allow' }).Routine | Should -BeFalse
        }
    }

    Context 'Tenant Allow/Block List items' {
        It 'is routine to allow an Avanan sender domain' {
            (Invoke-Review 'New-TenantAllowBlockListItems' @{ ListType = 'Sender'; Entries = 'alerts@us.cloud-sec-av.com'; Allow = 'True'; NoExpiration = 'True' }).Routine | Should -BeTrue
        }

        It 'is not routine to allow any other sender' {
            (Invoke-Review 'New-TenantAllowBlockListItems' @{ ListType = 'Sender'; Entries = 'alerts@us.cloud-sec-av.com;ceo@attacker.example'; Allow = 'True' }).Routine | Should -BeFalse
        }

        It 'is not routine to allow a file hash' {
            (Invoke-Review 'New-TenantAllowBlockListItems' @{ ListType = 'FileHash'; Entries = 'abcd'; Allow = 'True' }).Routine | Should -BeFalse
        }

        It 'is routine to block' {
            (Invoke-Review 'New-TenantAllowBlockListItems' @{ ListType = 'Url'; Entries = 'https://phish.example/x'; Block = 'True' }).Routine | Should -BeTrue
        }

        It 'checks the host of an allowed URL' {
            (Invoke-Review 'New-TenantAllowBlockListItems' @{ ListType = 'Url'; Entries = 'https://portal.cloud-sec-av.com/path'; Allow = 'True' }).Routine | Should -BeTrue
            (Invoke-Review 'New-TenantAllowBlockListItems' @{ ListType = 'Url'; Entries = 'https://cloud-sec-av.com.attacker.example/'; Allow = 'True' }).Routine | Should -BeFalse
        }
    }

    It 'treats any other operation as not routine' {
        $R = Invoke-Review 'Set-AntiPhishPolicy' @{ Identity = 'Office365 AntiPhish Default'; EnableSpoofIntelligence = 'False' }
        $R.Routine | Should -BeFalse
        $R.Reasons -join ' ' | Should -Match 'not one of the routine Avanan changes'
    }
}
