function Test-CIPPTransientReadError {
    <#
    .SYNOPSIS
        True when an alert's read failed for a reason that says nothing about the tenant (access, throttling, an outage, a CIPP bug)
    .DESCRIPTION
        Alerts must not report "the tenant is broken" when CIPP simply could not read it. These errors come and go
        between runs and are not tenant findings: 401/403 and access denied (token or GDAP hiccup), 408/429/5xx and
        timeouts (Microsoft throttling or an outage), "The request could not be completed" (Graph's generic failure,
        seen on the mailbox usage report), and a .NET null reference (a CIPP-side failure, seen on Get-OrganizationConfig).
        Aspendora fork addition (2026-12-26, after storage-quota and ExoProvisioning emails that opened no ticket).
    .PARAMETER ErrorText
        The NormalizedError (or message) of the failure.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$ErrorText)
    if ([string]::IsNullOrWhiteSpace($ErrorText)) { return $false }
    $Patterns = @(
        '\b(401|403|408|429|500|502|503|504)\b'
        'Forbidden'
        'Unauthori[sz]ed'
        'Access (is )?denied'
        'Object reference not set'
        'request could not be completed'
        'timed? ?out|timeout'
        'Too ?Many ?Requests|throttl'
        'temporarily|try again later|Service ?Unavailable|Bad ?Gateway|Gateway ?Time'
        'Internal ?Server ?Error'
        'connection (was )?(reset|closed|refused)|An error occurred while sending the request'
    )
    foreach ($Pattern in $Patterns) {
        if ($ErrorText -match $Pattern) { return $true }
    }
    return $false
}
