function Get-CIPPBreakGlassPlannedReason {
    <#
    .SYNOPSIS
        Decide whether one sign-in or directory-audit event on a break-glass account is our own planned work.
    .DESCRIPTION
        Returns $null when the event must page a human (the default), or an object with Reason, Category and
        WindowId when it is planned work that should be documented instead of ticketed.

        Planned, with no window needed:
          - Microsoft's own method plumbing: 'Update user' by Azure Credential Configuration Endpoint Service,
            Azure MFA StrongAuthenticationService or Device Registration Service that changes nothing but the
            StrongAuthentication* / SearchableDeviceKey properties. The meaningful "security info" event that
            always accompanies it is judged on its own.
          - Sign-in method changes made by our own CIPP app (CIPP-SAM, $env:ApplicationID), e.g. removing the
            phone and OATH methods after FIDO2 enrolment.
          - The account itself registering a passkey / FIDO2 key, and the companion events of that registration.
          - Sign-ins to the security-info apps only (My Sign-ins, My Profile, Approval Management, OfficeHome,
            My Apps, App Access Panel) from an IP on CIPP's trusted-IP list, with success or a flow interrupt
            (KMSI, MFA registration/strong-auth required). Not wrong passwords.

        Planned only inside a declared maintenance window for the account (or its tenant):
          - Sign-ins to the security-info apps from an IP the window allows (any IP if it lists none), including
            wrong passwords typed by the person doing the work.
          - The account registering or removing ANY method itself (Entra's registration interrupt forces an
            Authenticator/SMS registration before a passkey can be added). The alert re-checks the account's
            methods once the window is over and pages if anything but password/FIDO2/Windows Hello is left.

        Everything else returns $null: other apps, role/group/CA/password changes, changes by anyone else,
        sign-ins from unknown IPs outside a window, non-FIDO methods outside a window.

        Directory audits are not IP-checked: Authentication Methods events carry a Microsoft proxy address on one
        of each pair, so the sign-ins are what prove who was there. Aspendora fork addition (2026-12-13).
    .FUNCTIONALITY
        Internal
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('SignIn', 'Audit')][string]$Kind,
        [Parameter(Mandatory)]$Record,
        [Parameter(Mandatory)][string]$UserId,
        # Rows from Get-CIPPBreakGlassMaintenance for the tenant.
        $Windows = @(),
        # Scriptblock taking an IP and returning $true when it is on CIPP's trusted-IP list.
        [scriptblock]$IsTrustedIp,
        # The other audit events for the account in this run, used to pair companion events.
        $Neighbours = @(),
        # Our CIPP application id; defaults to $env:ApplicationID.
        [string]$OurAppId = $env:ApplicationID
    )

    $SecurityInfoApps = @{
        '19db86c3-b2b9-44cc-b339-36da233a3be2' = 'My Signins'
        '8c59ead7-d703-4a27-9e55-c96a0054c8d2' = 'My Profile'
        '65d91a3d-ab74-42e6-8a2f-0add61688c74' = 'Microsoft Approval Management'
        '4765445b-32c6-49b0-83e6-1d93765276ca' = 'OfficeHome'
        '2793995e-0a7d-40d7-bd35-6968ba142197' = 'My Apps'
        '0000000c-0000-0000-c000-000000000000' = 'Microsoft App Access Panel'
    }
    # 0 success, 50140 KMSI interrupt, 50072/50079 MFA registration required, 50074/50076 strong auth required,
    # 50199 CMSI interrupt, 50125 password reset/registration interrupt.
    $InterruptCodes = @(0, 50140, 50072, 50079, 50074, 50076, 50199, 50125)
    # Inside a window the person doing the work may also mistype the password or hit an expired one.
    $WindowCodes = $InterruptCodes + @(50126, 50055)

    $At = if ($Kind -eq 'SignIn') { $Record.createdDateTime } else { $Record.activityDateTime }
    $Window = $null
    if ($At) {
        $T = ([datetimeoffset]$At).UtcDateTime
        foreach ($W in $Windows) {
            if (($W.UserId -eq '*' -or [string]$W.UserId -eq $UserId) -and $W.StartUtc -and $W.EndUtc -and
                ([datetimeoffset]$W.StartUtc).UtcDateTime -le $T -and $T -le ([datetimeoffset]$W.EndUtc).UtcDateTime) { $Window = $W; break }
        }
    }
    $Planned = { param($Reason, $Category, $Window) [pscustomobject]@{ Reason = $Reason; Category = $Category; WindowId = [string]$Window.RowKey; TicketId = [string]$Window.TicketId } }

    if ($Kind -eq 'SignIn') {
        $AppId = [string]$Record.appId
        $AppName = if ($AppId -and $SecurityInfoApps.ContainsKey($AppId)) { $SecurityInfoApps[$AppId] } elseif (-not $AppId -and $Record.appDisplayName -in $SecurityInfoApps.Values) { [string]$Record.appDisplayName } else { $null }
        if (-not $AppName) { return $null }
        $Code = [int]$Record.status.errorCode
        $Ip = [string]$Record.ipAddress
        $Trusted = [bool]($Ip -and $IsTrustedIp -and (& $IsTrustedIp $Ip))
        if ($Window -and $Code -in $WindowCodes) {
            $Allowed = @(([string]$Window.AllowedIps) -split '[,;\s]+' | Where-Object { $_ })
            $IpOk = $Allowed.Count -eq 0 -or $Trusted -or ($Ip -and $Ip -in $Allowed)
            if (-not $IpOk -and $Ip -match '^\d{1,3}(?:\.\d{1,3}){3}$') {
                $B = ([System.Net.IPAddress]::Parse($Ip)).GetAddressBytes()
                $IpInt = ([uint32]$B[0] -shl 24) -bor ([uint32]$B[1] -shl 16) -bor ([uint32]$B[2] -shl 8) -bor [uint32]$B[3]
                foreach ($Entry in $Allowed) {
                    if ($Entry -notmatch '^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$') { continue }
                    $Bits = [int]$Matches[2]
                    if ($Bits -gt 32) { continue }
                    $N = ([System.Net.IPAddress]::Parse($Matches[1])).GetAddressBytes()
                    $NetInt = ([uint32]$N[0] -shl 24) -bor ([uint32]$N[1] -shl 16) -bor ([uint32]$N[2] -shl 8) -bor [uint32]$N[3]
                    $Mask = if ($Bits -eq 0) { [uint32]0 } else { [uint32]([uint32]::MaxValue -shl (32 - $Bits)) }
                    if (($IpInt -band $Mask) -eq ($NetInt -band $Mask)) { $IpOk = $true; break }
                }
            }
            if ($IpOk) { return (& $Planned "Sign-in to $AppName from $Ip inside maintenance window ($($Window.Reason))" 'SignIn' $Window) }
            return $null
        }
        if ($Code -in $InterruptCodes -and $Trusted) {
            return (& $Planned "Sign-in to $AppName from trusted IP $Ip" 'SignIn' $null)
        }
        return $null
    }

    # ---- Directory audit ------------------------------------------------------------------------
    $A = $Record
    $Activity = [string]$A.activityDisplayName
    $Details = @($A.additionalDetails)
    $InitiatedFrom = [string](($Details | Where-Object { $_.key -eq 'InitiatedFrom' } | Select-Object -First 1).value)
    $ByUs = [bool]($OurAppId -and (
            ([string]$A.initiatedBy.app.appId -eq $OurAppId) -or
            ($InitiatedFrom -match [regex]::Escape($OurAppId))
        ))
    $BySelf = [string]$A.initiatedBy.user.id -eq $UserId

    $MethodProps = @('StrongAuthenticationMethod', 'StrongAuthenticationUserDetails', 'StrongAuthenticationPhoneAppDetail', 'SearchableDeviceKey')
    $Changed = @($A.targetResources | Where-Object { [string]$_.id -eq $UserId } | ForEach-Object { $_.modifiedProperties } |
            ForEach-Object { [string]$_.displayName } | Where-Object { $_ -notin @('Included Updated Properties', 'TargetId.UserType') })
    if ($Activity -eq 'Update user' -and @($Changed | Where-Object { $_ -notin $MethodProps }).Count -eq 0) {
        $Plumbing = @('Azure Credential Configuration Endpoint Service', 'Azure MFA StrongAuthenticationService', 'Device Registration Service')
        if ([string]$A.initiatedBy.app.displayName -in $Plumbing) {
            return (& $Planned "Method bookkeeping by $($A.initiatedBy.app.displayName) ($(if ($Changed) { $Changed -join ', ' } else { 'no property change' }))" 'MethodPlumbing' $Window)
        }
        if ($ByUs -and $Changed.Count -gt 0) {
            return (& $Planned "Sign-in method update by our CIPP app ($($Changed -join ', '))" 'Method' $Window)
        }
        return $null
    }

    $IsMethodEvent = [string]$A.loggedByService -eq 'Authentication Methods' -or $Activity -match 'security info|passkey'
    if (-not $IsMethodEvent) { return $null }

    if ($ByUs -and $Activity -match '^Admin (registered|deleted|updated|changed|started)') {
        return (& $Planned "$Activity by our CIPP app ($($A.resultReason))" 'Method' $Window)
    }
    if (-not $BySelf) { return $null }

    $MethodText = @(
        ($Details | Where-Object { $_.key -in @('AuthenticationMethodType', 'AuthenticationMethod') } | ForEach-Object { [string]$_.value })
        [string]$A.resultReason
        $Changed
        $Activity
    ) -join ' '
    $PhishResistant = $MethodText -match 'passkey|fido|windows ?hello'
    $KnownMethod = $PhishResistant -or $MethodText -match 'AppCode|Authenticator|Phone|SMS|Oath|Email|TemporaryAccessPass|password'

    if ($Window) {
        return (& $Planned "$Activity ($($A.resultReason)) by the account inside maintenance window ($($Window.Reason))" 'Method' $Window)
    }
    if ($PhishResistant) {
        return (& $Planned "$Activity ($($A.resultReason)) - passkey/FIDO2" 'Method' $null)
    }
    if (-not $KnownMethod) {
        # A companion row ('User registered security info' with no method named, 'all required security info')
        # rides on the detailed row next to it: planned only if a passkey/FIDO2 registration happened within 60 s.
        $T = ([datetimeoffset]$A.activityDateTime).UtcDateTime
        $Twin = @($Neighbours | Where-Object {
                $_.id -ne $A.id -and [string]$_.initiatedBy.user.id -eq $UserId -and $_.activityDateTime -and
                [math]::Abs((([datetimeoffset]$_.activityDateTime).UtcDateTime - $T).TotalSeconds) -le 60 -and
                ("$(@($_.additionalDetails | ForEach-Object { $_.value }) -join ' ') $($_.resultReason) $(@($_.targetResources.modifiedProperties.displayName) -join ' ')" -match 'passkey|fido')
            })
        if ($Twin.Count -gt 0) {
            return (& $Planned "$Activity - companion of a passkey/FIDO2 registration" 'Method' $null)
        }
    }
    return $null
}
