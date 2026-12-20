# LockSonar release notes

## Unreleased · RC1 preparation since v1.0.1

The candidate is for internal evaluation. The version used by the local Composer fixture is synthetic. No public release number has been assigned.

- A failed refresh retains the last assessment and shows the failed attempt separately. Legacy data with insufficient evidence can show partial or unknown coverage.
- Local comparison now distinguishes newly listed, still present, verified absent and unchecked observations. Changes are visible in Admin, CLI and reports. The previous summary expires after 30 days and can be cleared independently.
- For oversized summaries the dashboard, table and reports explain the 128 KiB limit. CLI JSON adds `comparison_unavailable_reason` with value `size_limit` in that case. No rows are truncated. Two Admin comparison notices have Spanish translations. Reports remain in English.
- Observation and receipt matching distinguishes core and extension IDs. Ambiguous historic delivery records can cause one fresh alert. Check the [migration details](COMPATIBILITY.md#observation-identity-and-upgrades-phase-45).
- Executive webhook and relay receivers need schema 2.0 support. The technical webhook retains schema 1.0. Review [outbound fields and retry behavior](COMPATIBILITY.md#data-and-delivery) before enabling channels.

Follow the [operator guide](OPERATIONS.md) for installation, upgrade checks and recovery. The integrated browser rehearsal used synthetic accounts with pre-enrolled TOTP on Magento Open Source 2.4.8 and 2.4.9 and Mage-OS 4.2.0. The desktop Admin shell retains its minimum width. Confirm feed freshness, remote distribution, account policies and the target environment before considering production.
