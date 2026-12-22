# LockSonar operator guide

## First scan

Start in staging on Magento Open Source 2.4.8 or 2.4.9 with PHP 8.4, Composer 2, cURL, JSON and Sodium. Use synthetic data, desktop Admin and a test account with 2FA. Keep scheduled scans and all outbound channels disabled. A manual scan can send alerts even when scheduled scanning is off.

**Upgrading from either public beta?** Follow [Install or upgrade](#install-or-upgrade) and replace the pinned beta constraint with `2.0.0`. Keep the existing assessment and feed sequence. After the upgrade, compare the next scan with the saved result. A previous gap in the observation history still means the duration is unknown.

**Already using 1.x?** Read the [migration notes](CHANGELOG.md) and follow [Install or upgrade](#install-or-upgrade) before changing packages.

1. From the Magento root, check that [Packagist](https://packagist.org/packages/kadvora/module-locksonar) lists `v2.0.0`. Request the stable release without lowering the project’s minimum stability.

   ```sh
   composer require kadvora/module-locksonar:2.0.0
   composer show kadvora/module-locksonar
   ```

2. Confirm the selected version, enable the module and finish Magento setup in staging. Follow the site's normal compilation and cache steps.

   ```sh
   php bin/magento module:enable Kadvora_LockSonar
   php bin/magento setup:upgrade
   php bin/magento module:status Kadvora_LockSonar
   php bin/magento locksonar:status --format=json
   ```

3. Expect an enabled module and `NO_SNAPSHOT` on a fresh install. The default feed requires outbound HTTPS to `raw.githubusercontent.com` for the catalog and its signature. Confirm alerts are off in **System → Security → LockSonar Settings**, then run one assessment.

   ```sh
   php bin/magento locksonar:scan
   php bin/magento locksonar:status --format=json
   ```

4. Look for `failed_attempt_at` set to `null`, `feed.signature_valid` set to `true` and `feed.is_stale` set to `false`. Check `scanned_at` and `coverage.issues` before using the counts. A failed refresh can leave older results on screen. See [Troubleshooting](#troubleshooting) if the attempt failed or the catalog is stale.
5. Open **System → Security → LockSonar**. Review the evidence for an active finding or a coverage gap, then open the executive report. The first assessment has no previous result to compare.

[Share feedback](https://github.com/kadvora/locksonar/issues) with the Magento, PHP and module versions, the step and the expected and observed behavior. Keep store identifiers, logs, reports and credentials private. Use the [private security channel](SECURITY.md) for suspected vulnerabilities.

## Install or upgrade

1. Check the package version and source reference against the approved release and Composer lock. If the release provides a digest for the same archive, verify it. Keep the prior package, dependency lock, application configuration and a consistent private backup of the store state together. Keep backups out of source control.
2. On upgrades, pause scheduled and manual assessments and suspend outbound channels. Wait for in-flight work to finish. Record the last assessment time, highest accepted catalog sequence and channel acknowledgements. A transition from older data may briefly show partial coverage. Confirm that executive webhook and relay consumers accept schema 2.0 before restoring delivery.
3. In the isolated copy, use the site's Composer release process to resolve `kadvora/module-locksonar` at the approved revision (exact constraint `2.0.0` for this release). Check the installed reference, PHP extensions and framework constraint against `composer.json`. Have the platform owner enable `Kadvora_LockSonar` and complete the site's normal compilation and cache lifecycle. Keep only one registered copy.
4. Verify the module is enabled and read the saved status from the Magento root.

```sh
php bin/magento module:status Kadvora_LockSonar
php bin/magento locksonar:status --format=json
```

On first use expect `NO_SNAPSHOT`. On upgrade compare the previous assessment and its timestamp with the record from step 2. An unreadable state or a missing prior assessment needs investigation before scanning again.

## Roll out in stages

Before production use, check that Admin, storefront and cron still work in staging with your extensions and PHP version. Verify a fresh signed catalog, review the coverage limits and test delivery only against an isolated destination. Rehearse recovery with the previous package and its compatible state. Use your normal change approval and deployment process. After rollout, confirm the first assessment and review each destination before turning on alerts.

## Configure access and the first assessment

In **Stores → Configuration → Security → LockSonar Security Monitor**, use the default scope. Settings apply to the installation. Assign a neutral environment label. Check the signed catalog and signature locations, expected public key and freshness limit with the catalog owner. The supplied limit is 72 hours. Keep the private mirror option off unless the site's approved configuration requires it.

| Responsibility | Magento resources to grant under LockSonar |
|---|---|
| Review results | Security Dashboard |
| Prepare reports | Security Dashboard and Export Technical Briefs & Executive Reports |
| Run a manual assessment | Security Dashboard and Run Passive Security Scan |
| Manage settings | LockSonar Security Configuration in the configuration tree |

Use individual accounts and the site's normal second factor. Verify that only intended actions appear under **System → Security → LockSonar**. Use desktop Admin. The standalone executive report is the small-screen option.

With alerts off and an approved feed available, select **Run Scan Now** or use `php bin/magento locksonar:scan`. A manual run can fetch the feed and deliver to enabled channels even when scheduled scanning is off. Reopen the dashboard. Compare the assessment time, coverage, catalog edition and results with the status command. A completed command can still report a failed refresh.

After confirming the first assessment, choose the scan cadence and alert threshold. Defaults are six hours and IMPORTANT. Enable scheduled scans only when Magento cron is operational. The hourly job checks whether a scan is due. Check the last successful timestamp after a full interval. Enable each approved destination individually. A channel test sends a message. Confirm the recipient, profile, content and receipt in a controlled environment first.

### Feed access and weekly summaries

Choose **Community** for the public signed catalog. The defaults work without a token. **Authenticated mirror (Pro)** is for operators who already have a compatible feed and credentials. This setting does not provision a subscription or guarantee faster updates. Ask the mirror operator for both HTTPS URLs, the signing key and a token valid for those endpoints. Check the URLs under **Advanced / Custom Feed Mirror** before saving a token. The authenticated mode can send it to both endpoints. Existing settings remain under `locksonar/feed/`.

Only scheduled scans can send or retry a weekly heartbeat. A channel that acknowledged a security alert or critical reminder in the past seven days skips the heartbeat. A manual scan can still send a security alert, a due critical reminder or their retries. When testing delivery, use an isolated receiver and a neutral store label.

## Review and hand off

1. Read the latest attempt and assessment times separately. If refresh failed, report the age of the retained results. If there is no assessment, leave current counts unknown.
2. Review active issues and failed or unmeasured checks. `PROTECTED` applies only to covered evidence. Partial coverage and a missing record cannot establish a fix. Keep maintenance and validation tasks open until their evidence is available.
3. Expand changes by ID. Pair each ID with its domain. For example, an extension disappearing from inventory calls for validation. A version outside the same measured range can produce `verified_absent` for that rule. A new listing gives no date for when exposure began.
4. Copy the Markdown or JSON technical brief for an authorized integrator. Open the printable HTML report for a business review. Agree on an owner and next action for each unresolved item. The observations alone do not establish PCI compliance.

## Data handling

The store requests the configured feed and detached signature. The module keeps assessments, coverage, observation history, aggregate account counts and notification state in Magento flags. Operational messages use `var/log/locksonar.log`. Restrict access to those records, logs, backups and exports. The [destination table](COMPATIBILITY.md#data-and-delivery) describes which fields leave the installation when notifications are enabled. Review labels, hostnames, versions, finding IDs and evidence before sharing. Treat a copied brief as a separate document with its own recipients and retention.

One prior summary is available for less than 30 days. Pending observations age from their last observation. Current assessment, receipts, backups and exported copies have separate lifecycles. The cleanup job runs at minute 17 even if scheduled scans are off. Without successful cron or a subsequent write, expired bytes can remain stored. For an authorized manual removal of the prior summary only, use `php bin/magento locksonar:history:clear`. Verify that the comparison is empty and the current assessment is unchanged. This action cannot recall sent messages.

### Read package findings

A critical advisory stays critical when the catalog has no reference version. **Required by the platform** means an installed product metapackage explicitly requires this package in the production lock. It does not imply an exact version pin. **No fixed version listed** means LockSonar could not identify a target for this advisory. Check the vendor bulletin, available safeguards and product compatibility with your integrator. A reference for one advisory may leave others open.

For a long alert, start with known exploitation and critical items. Open **System → Security → LockSonar** and the Technical Brief for every advisory, its evidence, mitigations and post-patch guidance.

## Troubleshooting

| Symptom | Next check |
|---|---|
| Failed or stale refresh | Compare UTC times and edition. Ask the feed owner to confirm availability, freshness, key and signature. Keep the existing sequence and trust settings. |
| No comparison | Check for a first assessment, changed scope, repeated gaps, manual clearing or 30-day expiry. A 128 KiB notice means the complete summary was too large. Review current results directly. |
| `SCAN_IN_PROGRESS` or busy cleanup | Let the existing job finish and read saved status before retrying. |
| `STATE_ERROR` | Check the operation and flag name in the restricted log. Confirm whether the assessment or a delivery was already saved before retrying. |
| Absent menu or action | Confirm the module registration, assigned role and current Admin session with the platform owner. |
| Two copies after an interruption | A destination can accept the message before its receipt is saved. Compare store, event, affected items and assessment times against the existing incident. Reconcile both deliveries before opening a second task. A later assessment may contain new evidence. |
| Unexpectedly quiet channel | Check cadence, severity, delivery history, coverage gaps and per-channel retries. An unchanged, acknowledged event normally produces no duplicate. |

## Recover after an unsuccessful upgrade

Keep assessment writers and deliveries paused. Have the release owner restore the prior verified package and dependency set with the site's normal release tooling. Have the data owner restore the matching assessment, legacy observation windows, privileged baseline and alert state. Preserve the highest accepted catalog sequence across the operation. If that value cannot be established or preserved, stop before resuming assessments and involve the catalog owner.

Verify registration, compilation and the prior CLI result before admitting any new writes. A previous assessment from edition 41 can coexist with a highest accepted sequence of 42. A recovery that lowers that counter is unacceptable. Check for deliveries made after the backup and reconcile them with recipients before reactivating channels. Resume in stages and monitor the next scheduled cycle. The rehearsal covered a disposable application and four synthetic flags. A full database restore, real deliveries and concurrent writers require site-specific recovery testing.

## Retire the module permanently

Removing the package leaves state in Magento's shared tables. For a temporary removal or possible reinstall, keep the state, especially `locksonar_last_sequence`. Losing that counter removes the previous lower bound for signed catalog editions. Clearing comparison history alone does not remove all module data.

For permanent retirement, use the site's approved database and file maintenance process.

1. Disable scans and outbound channels, finish running jobs and remove the module. Confirm no other deployment shares the same data. Take a restorable backup under your retention policy.
2. Resolve the actual Magento table prefix. Inspect only flag codes, configuration paths, scopes and row counts. Avoid printing values or encrypted credentials.
3. Start a transaction. Select only the following exact `flag.flag_code` entries for removal when present.
   - `locksonar_last_snapshot`
   - `locksonar_alert_state`
   - `locksonar_privileged_baseline`
   - `locksonar_exposure_windows` (legacy)
   - `locksonar_last_sequence` **only** if retirement is final and the loss of rollback protection is accepted.
4. Remove the selected flags and only the `core_config_data` rows whose path starts with the literal `locksonar/` across the retired installation's scopes. Verify row counts before committing. Roll back unexpected changes. Refresh Magento's configuration cache and check for configuration supplied outside the database.
5. Handle `var/log/locksonar.log`, rotated copies, exported briefs and backups under the site's retention policy. Verify the selected rows are gone and that Admin and storefront still work. Restore the backup if needed, preserving the highest accepted sequence before reactivation.
