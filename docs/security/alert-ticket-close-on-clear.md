# CIPP alert tickets that close themselves (Vikunja MSP-3)

Branch `fix/msp-3-alert-tickets`. Covers `todo-cipp-bugs.md` #10 B and `todo-cipp-enhancements.md` C2 (in `~/code/cipp/docs`),
plus the opt-in service principal allowlist from C1.

## Why tickets never closed

- `New-CippExtAlert` → `New-ConnectWiseTicket` only ever **opens** tickets. Upstream has no close path for any PSA.
- The only ticket-id store was `PSATickets` with `ConsolidateTickets`, which is off on our instance, so nothing knew
  which ticket belonged to which finding.
- Scheduled alerts only reach the PSA when they return rows (`Push-ExecScheduledCommand` skips `Send-CIPPScheduledTaskAlert`
  for empty results), so "the condition cleared" never reached ticketing at all.
- The storage alert also only re-read Exchange for mailboxes **about to notify**. A held mailbox stayed "at risk" on the
  lagging usage report (3E NDT, CW #58755/#59128/#59853) indefinitely.

## What changed

### Tracked tickets (ConnectWise)

- `Get-CIPPAlertTicketTrackKey` (CIPPCore/Public/Alerts) lists the alerts that can tell when they clear. Today only
  `Get-CIPPAlertStorageQuota`. Key: `<cmdlet>|<tenant>` lower case.
- `Send-CIPPScheduledTaskAlert` passes it as `ConnectWiseTrackKey` (consolidated PSA path only; ConnectWise never splits per user)
  → `Send-CIPPAlert` → `New-CippExtAlert`.
- `New-CippExtAlert` (ConnectWise branch): with a track key and an open tracked ticket, the alert becomes an internal note on it
  (`Add-ConnectWiseTicketNote -RequireOpen`, same company). Otherwise it opens a ticket and records it in `PSATickets`,
  PartitionKey `ConnectWiseAlertTicket`, RowKey = track key, with `TicketID`, `CompanyId`, `TenantFilter`, `OpenedUtc`.
  A closed or unreadable tracked ticket opens a new one (fails toward a ticket).
- `Close-ConnectWiseAlertTicket` (CippExtensions/Public/ConnectWise): reads the ticket; already closed in CW → row marked
  `ClosedInConnectWise`, nothing posted; another company → left alone; otherwise posts the internal note once (`NotedUtc`),
  then PATCHes a closed status from the ticket's own board: `ConnectWise.AlertCloseStatus` (optional config, a status name) →
  `>Closed - No Email` → `>Closed` → the board's first closed status. Row gets `ClosedUtc`, `CloseReason = Cleared`.
  Never throws; a failure leaves the row open for the next run.

### Storage quota alert

- While a tracked ticket is open, every at-risk mailbox is confirmed live with `Get-MailboxStatistics`, not just the ones about
  to notify.
- When nothing is at risk, every mailbox in the previous notification state is re-read live. If all are under the threshold, the
  ticket is closed with the note:
  `Resolved: no mailbox in <tenant> is at or above 85% of its quota any more (checked live <time> US Central).`
  followed by one line per mailbox (`now N% full (X GB of Y GB)`). Any failed live read keeps the ticket open.
- Only tickets opened after deploy are tracked. Tickets opened before have no row and must be closed by hand.

### Service principal allowlist (audit alerts, opt-in)

- `Get-CIPPAuditActorClass` takes `-AllowedAppIds`; a service-principal actor whose object id or app id is listed is classed
  `AllowedApp` (not `IsMsp`). `Test-CIPPAuditLogRules` reads them from the `CIPP_AUDIT_APP_ALLOWLIST` app setting
  (comma separated).
- `Invoke-CIPPWebhookProcessing` opens **no PSA ticket** for an `AllowedApp` actor and logs an Info line. Email and webhook
  actions still run; a rule can drop those with `CIPPActorClass` not equal to `AllowedApp`.
- **Empty by default, so nothing changes on deploy.** On 2026-11-03 an allowlist was "chosen against" because it could hide a
  real grant (Hudu 791). This build keys on the **actor** (our automation), not the grantee, and is inert until Lacy sets the
  setting. Identify the service principals behind the 2026-10-18 storm before using it.
- Dedupe of role-grant bursts was already live (one ticket per tenant per hour, 9aa7c9195).

## How to test

```bash
cd backend
pwsh -NoProfile -c 'Invoke-Pester -Path Tests/Alerts,Tests/Extensions,Tests/Webhooks -Output Detailed'
```

New or extended: `Tests/Extensions/Close-ConnectWiseAlertTicket.Tests.ps1`, `New-CippExtAlert.TicketReference.Tests.ps1`
(tracked ticket), `Tests/Alerts/Get-CIPPAlertStorageQuotaAspendora.Tests.ps1` (close on clear),
`Send-CIPPScheduledTaskAlert.Tests.ps1` (track key), `Tests/Webhooks/Get-CIPPAuditActorClass.Tests.ps1` and
`Invoke-CIPPWebhookProcessing.Tests.ps1` (allowlist).

After deploy: the first storage ticket opened carries a `ConnectWiseAlertTicket` row in `PSATickets`; when the mailbox is
cleaned up the next run (task 4be17be1) logs `ConnectWise: closed alert ticket ...` under API Alerts.

## Rollback

Revert the branch's commits and redeploy. Rows in `PSATickets` under `ConnectWiseAlertTicket` are then ignored. Tickets
CIPP closed are ordinary CW status changes and carry the note explaining why.
