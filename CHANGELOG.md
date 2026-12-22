# LockSonar release notes

## v2.0.0 · Stable release

[Install in staging and review the first scan](OPERATIONS.md#first-scan) or [explore the simulated demo](https://kadvora.github.io/locksonar/).

- Compare the latest two assessments and distinguish a verified fix from a gap in evidence. A failed refresh keeps the last assessment visible.
- Review patch evidence, platform requirements and version references in Admin and reports. Desktop executive reports now give advisory and CVE identifiers more space.
- Review grouped technical alerts by package. Only scheduled scans send weekly heartbeats.

**Upgrading from a public beta.** Select `2.0.0` explicitly. Preserve your assessment and highest accepted catalog sequence. The notification schemas are unchanged from beta.2.

### Before upgrading from v1.0.1

**Breaking change.** Executive webhooks and executive Cloud Relay messages use schema `2.0`. The webhook now limits store context to the label and omits the detailed findings, posture alerts, host and platform versions. The technical profile retains schema `1.0`. Check the `X-LockSonar-Schema-Version` header and [receiver requirements](COMPATIBILITY.md#data-and-delivery). Relay routing fields still apply.

Pause scans and outbound delivery before upgrading. Keep the prior package, lock and state together. Check the last assessment and the highest accepted catalog sequence before resuming. Ambiguous historic receipts can trigger one fresh alert. See [migration details](COMPATIBILITY.md#observation-identity-and-upgrades-phase-45) and [recovery](OPERATIONS.md#recover-after-an-unsuccessful-upgrade).

## v2.0.0-beta.2 · Patch history and shorter alerts

- Keep per-rule history when patch checks become available. Require positive evidence to close findings and retain uncertainty when coverage drops.
- Restrict heartbeat delivery and retries to cron. Skip channels recently notified of security issues.
- Group technical alerts by package, highlight critical and known exploited issues and direct readers to full reports. Keep both webhook schemas unchanged.
- Distinguish product requirements from available version references without reducing severity. Explain gaps, simplify feed configuration and keep status words together in printed reports.
- Document [permanent removal](OPERATIONS.md#retire-the-module-permanently) separately from recovery.

## v2.0.0-beta.1 · First public beta

### What changed

- Failed refreshes show the latest attempt separately from the retained assessment. Missing evidence can leave coverage partial or unknown.
- Admin, CLI and reports distinguish new, persistent, verified absent and unchecked observations. Disappearing from the inventory alone cannot verify a fix.
- One previous summary is available for up to 30 days and can be cleared separately. If it exceeds 128 KiB, the comparison is omitted in full. CLI JSON reports `comparison_unavailable_reason` as `size_limit`.
- Patch checks distinguish declarations, conflicting or skipped records and file evidence. Core and extension observations with the same ID are tracked separately.

### Limits and feedback

File checks cover selected rules and versions. Private packages and custom code can leave gaps. Configuration checks cannot establish PCI compliance. Mage-OS core coverage is partial. Adobe Commerce has no integration run. See the [evidence matrix](COMPATIBILITY.md).

Tell us which step was unclear or which result surprised you. Use [GitHub issues](https://github.com/kadvora/locksonar/issues) for sanitized feedback and [private reporting](SECURITY.md) for security concerns.
