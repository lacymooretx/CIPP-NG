# Effective Policy

Shows everything Intune applies to one device. The page is read-only and changes nothing. Aspendora fork.

Pick a device, or open the page with `?deviceId=<id>`. For that device it lists:

* every configuration policy, compliance policy, script and assigned app that targets it, and how: through which group, or to all devices or all users
* the assignment filter on each assignment, and whether CIPP evaluated the filter
* exclusions that keep a policy off the device
* the device's status for each policy
* Settings Catalog settings that more than one applicable policy sets, which is where conflicts come from

Use it to answer "why did this device get, or not get, this setting?" without opening each policy.
