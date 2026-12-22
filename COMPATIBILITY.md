# LockSonar compatibility and data guide

Evidence through 22 December 2026. A version accepted by Composer still needs an integration run on the intended edition, runtime and deployment configuration.

## Evidence by environment

Two isolated Magento Open Source stores (2.4.8 and 2.4.8-p5 on PHP 8.4.28) were used to validate the upgrade between the public betas with synthetic data. The checks covered saved state, cron, patch comparisons and local notifications. These results do not establish production performance or coverage of every extension.

| Platform | PHP | Evidence | Limits |
| --- | --- | --- | --- |
| Magento Open Source 2.4.8 and 2.4.9 | 8.4.29 | [Integration on main](https://github.com/kadvora/locksonar/actions/runs/50693048240) with installation, ZIP upgrade from v1.0.1, recovery, three Admin roles with TOTP and report exports | Isolated CI on the pre-release code. Synthetic accounts and local mail capture. |
| Magento Open Source 2.4.9 | 8.4.28 | Composer path and ZIP, v1.0.1 upgrade and recovery, DI, lock contention, three Admin roles, exports, failed refresh and recovery, 1,000-row size notice, queued cron cleanup and local native mail capture | Docker, MariaDB 11.8 and OpenSearch 2.19.1. Synthetic accounts with pre-enrolled TOTP, local sendmail sink, no external delivery. |
| Magento Open Source 2.4.8 | 8.4.28 | Composer path, DI, CLI, contention, Admin rendering and candidate ZIP with three TOTP roles and report exports | Isolated Docker with MariaDB 11.4 and OpenSearch 2.19.1. |
| Magento Open Source 2.4.8 | 8.2.37, 8.3.38 | Composer path, installation, DI, CLI, contention and Admin block | MariaDB 11.4. Browser and recovery tested separately on PHP 8.4.28. |
| Magento Open Source 2.4.9 | 8.3.38, 8.5.14 | Same path integration | MariaDB 11.8. Browser and recovery tested separately on PHP 8.4.28. |
| Magento Open Source 2.4.6-p15 | 8.1.34, 8.2.37 | Same path integration | MariaDB 10.6. No browser or recovery evidence. |
| Magento Open Source 2.4.7-p10 | 8.2.37, 8.3.38 | Same path integration | MariaDB 10.6. No browser or recovery evidence. |
| Magento Open Source 2.4.8-p5 | 8.4.28 | Same path integration | MariaDB 11.4. No browser or recovery evidence on this patch level. |
| Mage-OS 4.2.0 | 8.3.38, 8.4.29, 8.5.14 | Same path integration | MariaDB 11.8. Core coverage remains partial. |
| Adobe Commerce, including Cloud | Target only | Product metadata recognition | No Commerce integration run. |
| Mage-OS 4.2.0 | 8.4.28 | Composer path, DI, CLI, contention and Admin block, ZIP, three TOTP roles, report exports and recovery on MariaDB 11.8 and OpenSearch 2.19.1 | No verified upstream version mapping. Core coverage remains partial and comparisons are unavailable when the upstream branch is unknown. |

The [CI workflow](https://github.com/kadvora/locksonar/blob/main/.github/workflows/ci-tests.yml) defines unit jobs on PHP 8.1 through 8.5 and integrations for Open Source 2.4.8 and 2.4.9 on PHP 8.4 on qualifying main pushes, manual runs and published releases. The module and feed unit suites and PHPStan ran locally on PHP 8.1.34, 8.2.37, 8.3.38, 8.4.28 and 8.5.14. The PHP 8.1 module job requires legacy development dependencies blocked by Composer's default advisory policy. Keep it confined to isolated testing. Only the exact combinations above have integration evidence. All used OpenSearch 2.19.1 in disposable environments. An integration pass does not establish a safe production baseline for legacy versions. Account enrollment, SSO and account recovery flows remain untested. The [local smoke script](https://github.com/kadvora/locksonar/blob/main/scripts/smoke-magento.sh) uses prepared Magento sources, an isolated database and an internal network. It omits the sandbox's private configuration. The initial Admin block is rendered through Magento's Admin area. Browser checks of populated states use synthetic data. See the [operator guide](OPERATIONS.md) and [release notes](CHANGELOG.md).

## Interpreting a result

- A complete result applies to matching rules in the retrieved catalog. A positive status requires matching core coverage, a readable production inventory, a current verified feed and all six posture checks passing. A product version alone cannot establish that every issue is covered. Posture checks provide observations for review and cannot certify PCI compliance.
- Core bulletins are curated. Third-party coverage is limited to the curated package list and [watchlist](https://github.com/kadvora/locksonar/blob/main/threat-feed/curated/watchlist.json). Private extensions, custom code and missing package metadata can leave gaps. A suggested version is a catalog reference to verify against the relevant vendor.
- The online producer requires successful collection from KEV, Packagist and OSV. It records source status in its own job log. A store sees the signed edition and its age. It cannot infer the last successful query of every upstream package from the generation date.
- `distribution_version` identifies the installed product. `base_version` and `branch` describe the upstream base used for core rules. An unverified mapping leaves both blank. Composer ranges use `composer/semver` for numeric releases, including RCs, wildcards, disjunctions and tilde constraints. Development branches and invalid constraints on installed packages yield partial coverage. Magento minimum releases use separate numeric patch ordering.
- `cvss_source` records provenance. Only reported or curated numbers are displayed. Estimated, unknown and legacy scores are suppressed. Severity remains available.
- `actively_exploited_since` is a public reference. Local tracking starts at zero on the first observation of each finding. A change of status or a failed attempt interrupts the duration estimate. `first_observed_at` and its compatibility alias `first_exposed_at` record that instant. `exposure_days` counts elapsed full days, with no claim of continuous exposure. A known first observation with `exposure_days` set to null means there was an observation gap. Duration stays unknown until a conclusive absence ends the window. A subsequent reappearance starts at zero. Failed downloads preserve the last assessment. Older records with a feed error or an invalid signature and no separate attempt timestamp are displayed as failed attempts without an assessment.

### Example of a verified change

On isolated Magento Open Source 2.4.8, signed edition [2026121625](https://github.com/kadvora/locksonar/commit/e72e6f2f77c73bbe71e31353f2ad58d61528de88) identified an active [APSB25-88](https://helpx.adobe.com/security/products/magento/apsb25-88.html) finding by file evidence. After the official VULN-32437 correction, the same version and Composer lock produced `verified_absent` for that rule. A separate rule covers the optional custom attributes package. Other builds, files and advisories require their own evidence.

### Patch tooling

| Detected evidence | Effective adapter status | Interpretation |
| --- | --- | --- |
| Quality Patches Tool package or magento-patches executable alone | no_adapter | Presence only. No native QPT command is run. Coverage is partial. |
| Executable vendor/bin/patch-status with supported JSON and exit zero | consulted | The adapter returned a status list. Tested with a synthetic local executable. |
| Timeout, invalid response or nonzero exit | failed | Partial coverage. Fallback evidence remains identified separately. |
| No adapter and no QPT | no_adapter | The scan uses available metadata and declared file checks. |
| No successful feed or older saved data | not_checked or retained status | Read the attempt time and the date of the underlying assessment together. |

Tool names appear under `patch_tools`. The adapter result appears under `patch_status`. Each finding has its own `detection_source`. A package name or a patch declaration alone cannot confirm application.

## Saved state and scan consistency

A scan reads the production package list and patch references from one copy of `composer.lock`. The production package collection must be a non-empty JSON list. A later scan reloads the file. Registered module metadata is read as needed. Local files outside the lock and the separate Magento flags can change independently.

The assessment and local observation history now share one Magento flag. A rejected assessment write leaves the previous dates intact. Unmeasured findings are kept locally by ID and domain, with their original first observation if available. The private observation map is excluded from current counts and exports. A comparison may identify a previously listed item as unchecked. Pending observations are retained until reassessment or 30 days after the last observation. Legacy entries use the saved assessment time when that date is missing. A new scan reads existing `first_observed_at` values from the saved findings. The old `locksonar_exposure_windows` flag is left in place for compatibility. It may be stale and is ignored when a snapshot exists. Older ambiguous public dates cannot establish local history.

The internal `ExposureWindowTracker::track` method now takes the previous assessment and returns both findings and pending observations. Extensions calling it directly need to adapt. The legacy `saveExposureWindows` method rejects independent writes after an assessment exists.

On first use, `locksonar:status --format=json` returns `NO_SNAPSHOT` with exit code 0. A storage failure in either scan or status returns `STATE_ERROR` with exit code 1. The dashboard distinguishes unreadable data from first use. Reports return HTTP 500 for unreadable data and 404 for an absent assessment.

Check `var/log/locksonar.log` for the operation and flag name. Reload the saved assessment and check its timestamp before repeating a scan. A failed write of a notification receipt can occur after the assessment was saved and the message was sent. The individual flag writes do not form a transaction.

## Comparing two assessments

The Admin dashboard, `locksonar:scan`, `locksonar:status` and technical briefs show changes since the preceding assessment. In JSON, `comparison` is null when unavailable. Otherwise it includes `previous_at` and `rows`. Each row includes the domain and ID, previous and current status, previous and current source, and one change label. The executive report shows counts and prioritized follow-up tasks. Review prior IDs and evidence before sharing exports. Comparison data is excluded from automatic notifications.

| Change | Interpretation |
| --- | --- |
| `new` | Newly listed since the prior assessment. The underlying condition may be older. |
| `present` | Seen in both assessments. Check for changes in status and evidence. |
| `verified_absent` | The same rule has affirmative evidence from a conclusive file check, a supported patch-status result or a production package version outside the same range. This conclusion applies only to that rule. |
| `not_checked` | The comparison lacks equivalent evidence. Keep the item open for review. A missing catalog record, missing package or local patch declaration cannot prove absence. |

Comparison requires the same installation scope, distribution, platform branch, catalog identity and schema, with a nondecreasing edition. The scope includes the project root and is stored as a digest. A changed root can restart comparison. A copied database on an identical path may be indistinguishable. A failed refresh hides the comparison and keeps the last assessment as the baseline. After recovery, the two confirmed endpoints may still be compared. A gap prevents a continuous duration estimate.

The latest assessment keeps one comparison summary in the same flag, capped at 128 KiB. No partial summary is shown on overflow. A legacy assessment without comparison evidence needs a fresh baseline. Repeated gaps without a preceding measurement can also suppress the comparison. The previous assessment must be less than 30 days old. Expired comparison data becomes unavailable immediately on read. Physical cleanup runs on the next snapshot write or the next successful hourly Magento cron cleanup, even when scheduled scans are off. Without either, expired bytes can remain at rest.

To remove the previous summary immediately, run `bin/magento locksonar:history:clear`. It shares the scan lock and returns 1 if busy or unable to confirm removal. It keeps the latest assessment, current tracking of unresolved observations, notification receipts and feed sequence. The next assessment can use the current one as its baseline. Clearing the summary does not remove previously exported files or backups.

## Data and delivery

The store requests the configured feed and detached signature. Collection against upstream sources happens at the producer using its own catalog. The store inventory stays local during that retrieval. Automatic scans and all four external notification channels start disabled. A manual test sends a real message to the selected destination.

Magento flags hold a single latest assessment with the latest failed attempt, the accepted feed sequence, observation dates, aggregate account counts and notification state. The latter includes event and component fingerprints, finding identifiers, timestamps and per-channel receipts. The comparison and pending observations have the age limits above. Other operational state is replaced as it changes and has no automatic time-based purge. Operational messages go to `var/log/locksonar.log`. Site log rotation and backups determine retention. LockSonar creates no Admin Inbox entries. Existing Inbox messages are left untouched.

| Destination | Data sent when enabled |
| --- | --- |
| Executive webhook, schema 2.0 | `event_type`, `schema_version`, `generated_at`, `recipient_profile`, `store_context.store_label` and `summary`. Summary contains `overall_status`, `active_critical_count`, `active_important_count`, `mitigated_disabled_count` and `posture_failures_count`. |
| Technical webhook, schema 1.0 | Summary plus store host, distribution, detected version, PHP version, active findings with IDs, CVEs, severity, exploitation flag, remediation, sequence and local duration, and posture codes, statuses and summaries. |
| Cloud Relay | Selected webhook profile plus rendered text and routing information including store identifier, channel hint and optional destination phone. |
| Email and Telegram | Formatted text or HTML, store context and destination. The technical profile includes detailed findings and posture information. Review the selected profile and store label before enabling. |

**Receiver migration.** Executive webhook and executive relay receivers must accept the 2.0 summary. The webhook test uses the same profile. The schema version is also sent in the version header. A configured signing secret adds a signature header. Choose a neutral store label if identifying information should stay local.

Technical email and relay text group repeated Composer packages and highlight exploitation and critical advisories first. Above five active findings the long guidance stays in Admin and the Technical Brief. Telegram reserves space for coverage and the report location. Executive Telegram delivery omits the store URL and host fallback. The versioned JSON webhook contracts are unchanged.

A scan reserves each attempt before transport. Successful channels are acknowledged individually. A pending channel can retry on the next eligible scan after one hour, then 24 hours after the second attempt. Each event allows at most three attempts within seven days. If a scan temporarily loses previously observed findings and has no new actionable evidence, retries of the affected alert pause. Existing receipts and deadlines survive the gap. A due heartbeat can still describe partial coverage. A new finding or changed alert can supersede an earlier event. Readable messages warn about incomplete coverage. A weekly summary alone cannot establish scheduler health. Older flags preserve the existing cadence without inventing receipts. A remote acceptance followed by a local interruption can still cause repeat delivery. There is no background delivery queue.

## Observation identity and upgrades (phase 4.5)

Tracking uses the domain and ID together. Earlier flat pending entries keep their recorded domain and last observation. Without comparable evidence they remain unresolved until measured again or expired. Expiry is 30 days from the last observation, never from a later inconclusive check. Active findings can be older.

Moving from `no_adapter` to `consulted` keeps a measured finding comparable when its scope and rule are unchanged. A missing finding still requires affirmative proof for that rule. A later successful check can clear a pending beta.1 entry with a matching original digest. An existing gap cannot be reconstructed.

For the same installation, changing the catalog identity, schema, rule or finding status, or losing adapter coverage, interrupts the duration. The first local date remains and elapsed days become unknown. A known project root, branch or distribution change starts a new timeline. An unavailable inventory is a gap. A legacy assessment without a comparable scope cannot establish a duration. Clones at an identical path with the same metadata cannot be distinguished.

Notification receipts remain per event and channel. Successful security alerts and reminders retain the last acknowledgement time per channel for the seven-day heartbeat exclusion. Legacy receipts are re-keyed only when the previous event and exploitation map can be reconstructed. Conflicting legacy values may result in one fresh alert. A gap does not renew delivery deadlines. Internal evidence digests and pending entries are excluded from public reports.

## Reading comparisons on desktop and mobile

Use Magento Admin on a desktop. The Magento/backend shell tested on Open Source 2.4.9 has a minimum width of 1024 CSS pixels. At 390 px the sidebar can cover content while scrolling. LockSonar leaves global layout settings intact. For a small screen, ask a user with report access for the standalone executive HTML report through your approved private channel. It fits the tested 390 px viewport. Review individual findings and operate the dashboard on desktop.

If a comparison summary exceeds 128 KiB, the current assessment remains available. No partial comparison is shown. Both CLI JSON commands return a null `comparison` and add `comparison_unavailable_reason` with value `size_limit` in this case. A failed refresh takes precedence. Manual history clearing and 30-day expiry also clear the size notice. The new Admin notices include Spanish translations. CLI and generated reports use English.
