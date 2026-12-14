# Break-glass Accounts

This page manages the emergency-access (break-glass) accounts that CIPP watches. Every registered account is monitored by the **Break-glass account activity** alert, which raises a High alert for any sign-in (successful or failed, interactive or not), any directory change made to or by the account, and the account being disabled or deleted. It is also checked weekly by the **Break-glass posture** alert.

Registering or unregistering an account only changes what CIPP watches. Nothing on the account itself is changed.

## Page Actions

| Action           | Description                                                                                                                                                                       |
| ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Register account | Registers a user (by user principal name or object id) in the selected tenant, with an optional note such as where its credentials are kept. Needs a single tenant selected.   |
| Suggest accounts | Looks for likely break-glass accounts: the user excluded from the most All-users Conditional Access policies, and accounts whose name looks like an emergency-access account. |

## Table Actions

| Action                   | Description                                                                  |
| ------------------------ | ---------------------------------------------------------------------------- |
| Unregister               | Stops watching the account. Its sign-ins and changes no longer raise alerts. |
| Register as break-glass  | (Suggestions table) Registers the suggested account.                         |

## Posture

The Posture tab runs the break-glass posture check for the selected tenant. It reports only and changes nothing. It checks that the tenant has at least two break-glass accounts; that each is cloud-only on the `onmicrosoft.com` domain, a permanent active Global Administrator, excluded from every enabled Conditional Access policy (with users, groups and roles resolved), set to never expire its password, protected by FIDO2 with no person-bound MFA method, and signed in to within the last 90 days. It also lists other accounts excluded from many All-users policies.

## Planned work

Work on a break-glass account that we plan, such as enrolling its FIDO2 keys, a periodic test sign-in or removing old sign-in methods, is recorded in the CIPP log instead of raising an alert.

- **Always treated as planned:** sign-in method changes made through CIPP itself, the account registering a passkey or FIDO2 key, and sign-ins to the security-info pages (My Sign-ins, My Profile, My Apps, Office home, Approval Management) from an address on CIPP's trusted IP list.
- **Planned only inside a maintenance window:** sign-ins to those same pages from the window's addresses, including mistyped passwords, and any sign-in method the account adds or removes itself. Entra forces an Authenticator or SMS registration before a passkey can be added, which is why this needs a window.
- **Still alerts, window or not:** sign-ins to any other app, sign-ins from an address the window does not list, role, group, Conditional Access or password changes, and changes by anyone other than CIPP or the account itself.

After planned method work, once no window is open, CIPP checks the account's sign-in methods again and raises an alert if anything other than its password, FIDO2 keys or Windows Hello is still on it.

To open a window, call `ExecBreakGlassAccounts` with `Action=SetMaintenance`:

| Field | Meaning |
| --- | --- |
| `tenantFilter` | The tenant (required). |
| `UserPrincipalName` or `UserId` | One registered account. Leave both out to cover every break-glass account in the tenant. |
| `Reason` | What the work is (required). |
| `Minutes` | Length of the window, 5 to 480. Default 120. |
| `StartUtc` | Start time. Default now; it cannot be more than 30 minutes in the past. |
| `AllowedIps` | Addresses or IPv4 ranges (for example `203.0.113.10, 198.51.100.0/24`) the technician signs in from. Leave it empty to accept any address. |
| `TicketId` | ConnectWise ticket number. The planned activity is added to it as an internal note. |

`Action=EndMaintenance` (with `WindowId`, or none to close every open window in the tenant) ends a window early. `Action=ListMaintenance` lists open windows and those that ended in the last 30 days.

{% hint style="info" %}
The alerts only cover tenants they are scheduled for. Schedule **Break-glass account activity** (every 30 minutes) and **Break-glass posture** (weekly) under Alerts for the tenants you manage.
{% endhint %}
