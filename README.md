<div align="center">

<img src="https://raw.githubusercontent.com/kadvora/locksonar/main/docs/assets/locksonar-icon.svg" alt="LockSonar Icon" width="76" height="76" />

# LockSonar (`kadvora/module-locksonar`)

**Know if your Magento store is exposed — before attackers do.**

Passive, strictly read-only security monitoring, patch verification, and PCI-DSS 4.0 posture checks for **Magento Open Source**, **Mage-OS**, and **Adobe Commerce**.

[![Live Interactive Demo](https://img.shields.io/badge/Live%20Demo-Interactive%20Sandbox-0284C7?logo=githubpages&logoColor=white)](https://kadvora.github.io/locksonar/)
[![Packagist Version](https://img.shields.io/packagist/v/kadvora/module-locksonar?label=Packagist&color=0F766E)](https://packagist.org/packages/kadvora/module-locksonar)
[![CI](https://github.com/kadvora/locksonar/actions/workflows/ci-tests.yml/badge.svg)](https://github.com/kadvora/locksonar/actions/workflows/ci-tests.yml)
[![PHP 8.1–8.5](https://img.shields.io/badge/PHP-8.1%E2%80%938.5-777BB4?logo=php&logoColor=white)](composer.json)
[![Magento 2.4.6–2.4.9+](https://img.shields.io/badge/Magento%20%2F%20Mage--OS-2.4.6%E2%80%932.4.9%2B-EE672F)](composer.json)
[![Strictly Read-Only](https://img.shields.io/badge/Mode-Strictly%20Read--Only-0F766E)](#safety-guarantees)
[![License: MIT](https://img.shields.io/badge/License-MIT-1E293B)](LICENSE)

[**Launch Live Interactive Demo →**](https://kadvora.github.io/locksonar/)

</div>

> **Read-only Composer package mirror** of [`kadvora/locksonar`](https://github.com/kadvora/locksonar). Please submit issues, security reports, and pull requests to the main repository.

![LockSonar Adminhtml Security Dashboard](https://raw.githubusercontent.com/kadvora/locksonar/main/docs/assets/dashboard.png)

---

## Why LockSonar?

Magento security updates and isolated hotfixes are easy to miss across agencies and growing stores. **LockSonar** watches your store silently in the background, verifies which real vulnerabilities actually affect it, and alerts your team where they already work — **without ever touching your storefront or modifying a single file.**

## What It Does

| Area | What you get |
| --- | --- |
| **Tamper-Proof Threat Feed** | Daily vulnerability intelligence (Adobe advisories, CISA KEV, OSV, Packagist) verified with an Ed25519 digital signature before your store trusts it. |
| **Real Patch Detection** | Checks whether core patches and hotfixes are truly applied—not just what version number is installed—and avoids false alarms on disabled modules. |
| **Third-Party Extensions** | Scans installed Composer packages against live security databases and flags the exact safe version for your branch. |
| **PCI-DSS 4.0 Health Checks** | Audits 6 critical store settings: production mode, Admin 2FA, Checkout CSP, `env.php` file permissions, anonymous API access, and admin account changes. |
| **Instant Alerts & Reports** | Sends clean, deduplicated alerts via Email, Telegram, signed Webhooks, Cloud Relay, or Admin Inbox—plus 1-click briefs for Jira and printable PDF reports. |

## Safety Guarantees

- **100% Read-Only:** Never edits your code, store config, or database schema.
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
