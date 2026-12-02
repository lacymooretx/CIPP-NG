IPs on the connection filter allow list bypass spam, spoof and authentication checks. CIS recommends keeping this list empty.

Entries approved in the **Add entries to the connection filter IP allow list** standard count as accepted exceptions. The test fails only when the list holds an entry that is not approved. Remove that entry, or approve it in the standard.

**Remediation Action**

```powershell
# Remove only the entry that is not approved; -IPAllowList @() would also remove approved ones
Set-HostedConnectionFilterPolicy -Identity Default -IPAllowList @{Remove='192.0.2.1'}
```

**Links**
- [CIS Microsoft 365 Foundations Benchmark v7.0.0 - 2.1.12](https://www.cisecurity.org/benchmark/microsoft_365)

<!--- Results --->
%TestResult%
