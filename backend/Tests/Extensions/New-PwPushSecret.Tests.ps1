# Aspendora fork: the saved default passphrase may be a key store marker, which must never be sent as the passphrase.
BeforeAll {
    function Get-PwPushConfiguration { $script:Config }
    function Get-ExtensionAPIKey { param($Extension, $Address) if ($Extension -eq 'PWPushDefaultPassphrase') { 'stored-value' } }
    function Invoke-PwPushRequest { param($Path, $Method, $Body, $Configuration) $script:Sent = $Body; [pscustomobject]@{ url_token = 'abc' } }
    function Write-LogMessage { param($API, $message, $Sev, $LogData) }
    . "$PSScriptRoot/../../Modules/CippExtensions/Public/PwPush/New-PwPushSecret.ps1"
}

Describe 'New-PwPushSecret default passphrase' {
    BeforeEach { $script:Sent = $null }
    It 'reads the passphrase from the key store when the configuration holds the marker' {
        $script:Config = [pscustomobject]@{ BaseUrl = 'https://push.example.com'; DefaultPassphrase = 'SentToKeyVault' }
        $null = New-PwPushSecret -Payload 'x'
        $script:Sent.password.passphrase | Should -Be 'stored-value'
    }
    It 'still uses a passphrase saved in the configuration before the key store change' {
        $script:Config = [pscustomobject]@{ BaseUrl = 'https://push.example.com'; DefaultPassphrase = 'older' }
        $null = New-PwPushSecret -Payload 'x'
        $script:Sent.password.passphrase | Should -Be 'older'
    }
    It 'sends no passphrase when none is configured' {
        $script:Config = [pscustomobject]@{ BaseUrl = 'https://push.example.com'; DefaultPassphrase = '' }
        $null = New-PwPushSecret -Payload 'x'
        $script:Sent.password.ContainsKey('passphrase') | Should -BeFalse
    }
}
