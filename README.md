<div align="center">

<img src="https://raw.githubusercontent.com/kadvora/locksonar/main/docs/assets/locksonar-icon.svg" alt="LockSonar Icon" width="76" height="76" />

# LockSonar (`kadvora/module-locksonar`)

**Review Magento patch evidence, catalog matches and configuration checks.**

Passive monitoring for Magento Open Source. Adobe Commerce and Mage-OS integration remains unverified.

[![Live Interactive Demo](https://img.shields.io/badge/Live%20Demo-Interactive%20Sandbox-0284C7?logo=githubpages&logoColor=white)](https://kadvora.github.io/locksonar/)
[![Packagist Version](https://img.shields.io/packagist/v/kadvora/module-locksonar?label=Packagist&color=0F766E)](https://packagist.org/packages/kadvora/module-locksonar)
[![CI](https://github.com/kadvora/locksonar/actions/workflows/ci-tests.yml/badge.svg)](https://github.com/kadvora/locksonar/actions/workflows/ci-tests.yml)
[![Strictly Read-Only](https://img.shields.io/badge/Mode-Strictly%20Read--Only-0F766E)](#safety-guarantees)
[![License: MIT](https://img.shields.io/badge/License-MIT-1E293B)](LICENSE)

[**Launch Live Interactive Demo →**](https://kadvora.github.io/locksonar/)

</div>

> **Read-only Composer package mirror** of [`kadvora/locksonar`](https://github.com/kadvora/locksonar). Please submit issues, security reports, and pull requests to the main repository.

![LockSonar Adminhtml Security Dashboard](https://raw.githubusercontent.com/kadvora/locksonar/main/docs/assets/dashboard.png)

---

## Why LockSonar?

LockSonar compares local package metadata and patch evidence with a signed catalog. The dashboard identifies gaps in coverage and keeps the previous assessment visible when a refresh fails.

**Verified reference environment** — Magento Open Source 2.4.9 with PHP 8.4.28. Read the [compatibility matrix, coverage limits and data guide](COMPATIBILITY.md) before enabling alerts.

[Operator guide](OPERATIONS.md) · [Release notes](CHANGELOG.md)

## What It Does

| Area | What you get |
| --- | --- |
| **Signed catalog** | Verifies the downloaded edition before use. The producer combines curated entries with CISA KEV, OSV and Packagist data. |
| **Patch evidence** | Distinguishes declared patches, applied records and file evidence. Detecting a tool alone cannot confirm patch status. |
| **Third-party extensions** | Compares installed versions with entries in a finite watchlist and curated catalog. Private or unlisted packages can lack coverage. |
| **PCI-DSS 4.0 Health Checks** | Audits 6 critical store settings: production mode, Admin 2FA, Checkout CSP, `env.php` file permissions, anonymous API access, and admin account changes. |
| **Optional alerts and reports** | Email, Telegram, webhook and Cloud Relay support per-channel receipts. Technical briefs and printable executive reports are available in Admin. |

**Catalog snapshot** — Signed edition `2026121608` (16 December 2026) contains 191 third-party records for 23 package names. The watchlist has 30 names. None of the 25 core rules in that edition includes a direct file fingerprint. The dashboard reports production inventory availability, matching rules and conclusive file checks separately for the loaded edition.

## Safety Guarantees

- **Read-only assessment** — Scan state is stored in Magento flags and operational events in the LockSonar log. The module leaves code, store configuration, schema and Admin Inbox unchanged.
- **Zero Storefront Impact:** Runs exclusively in Magento Admin and CLI—never loads on customer pages, checkout, or public APIs.
- **Safe by Default:** All scheduled scans and alert channels start disabled until you explicitly opt in under `Stores > Configuration > Security > LockSonar`.
- **Zero Secret Exposure:** Never reads or logs `app/etc/env.php` values; all credentials are stored encrypted by Magento.

## Usage

Install `kadvora/module-locksonar` through your organization's standard Composer and deployment workflow, enable `Kadvora_LockSonar`, and run a passive CLI check:

```bash
php bin/magento locksonar:scan
php bin/magento locksonar:status --format=json
```

Then open **`System > Security > LockSonar`** in Magento Admin to review prioritized findings, copy technical briefs, or generate printable Executive & PCI-DSS 4.0 reports.

<details>
<summary>Preview Printable Executive &amp; PCI-DSS 4.0 Report</summary>
<br />

![LockSonar Printable Executive & PCI-DSS 4.0 Report](https://raw.githubusercontent.com/kadvora/locksonar/main/docs/assets/executive-report.png)

</details>

## Security

Please report suspected vulnerabilities privately using the guidelines in [SECURITY.md](SECURITY.md) or via [GitHub Security Advisories on `kadvora/locksonar`](https://github.com/kadvora/locksonar/security/advisories/new).

---

<div align="center">
  Built by <strong>Kadvora</strong> · <a href="https://github.com/kadvora/locksonar">Main Repository</a> · <a href="https://kadvora.github.io/locksonar/">Live Demo</a> · <a href="SECURITY.md">Security Policy</a> · <a href="https://github.com/kadvora/locksonar/blob/main/ARCHITECTURE.md">Architecture</a> · <a href="LICENSE">MIT License</a>
</div>
