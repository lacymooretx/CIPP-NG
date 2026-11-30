# Intune Hygiene

A read-only report of Intune policy assignment problems in the selected tenant. Aspendora fork.

It lists:

* **Unassigned** policies, which apply to nothing
* **Exclusion-only** policies, which have exclusions but no included group
* assignments to groups that **no longer exist** or have **no members**

Each row names the policy and the assignment, so you can fix or delete it in Intune. The page changes nothing.
