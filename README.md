<div align="center">

<img src="https://raw.githubusercontent.com/kadvora/locksonar/main/docs/assets/locksonar-icon.svg" alt="LockSonar Icon" width="76" height="76" />

# LockSonar (`kadvora/module-locksonar`)

**Review Magento patch evidence, catalog matches and configuration checks.**

Passive monitoring for Magento Open Source. Explore the demo with synthetic data or run your first scan in staging.

[![Live Interactive Demo](https://img.shields.io/badge/Live%20Demo-Interactive%20Sandbox-0284C7?logo=githubpages&logoColor=white)](https://kadvora.github.io/locksonar/)
[![Packagist Version](https://img.shields.io/packagist/v/kadvora/module-locksonar?label=Packagist&color=0F766E)](https://packagist.org/packages/kadvora/module-locksonar)
[![CI](https://github.com/kadvora/locksonar/actions/workflows/ci-tests.yml/badge.svg)](https://github.com/kadvora/locksonar/actions/workflows/ci-tests.yml)
[![Strictly Read-Only](https://img.shields.io/badge/Mode-Strictly%20Read--Only-0F766E)](#safety-guarantees)
[![License: MIT](https://img.shields.io/badge/License-MIT-1E293B)](LICENSE)

[**Launch Live Interactive Demo →**](https://kadvora.github.io/locksonar/)

</div>

> **Read-only Composer package mirror** of [`kadvora/locksonar`](https://github.com/kadvora/locksonar). Use the main repository for contributions and [report vulnerabilities privately](SECURITY.md).

## Get LockSonar v2.0.0

Install [`kadvora/module-locksonar:2.0.0`](https://packagist.org/packages/kadvora/module-locksonar) with Composer. Start on a staging copy with alerts disabled. The reference environments are Magento Open Source 2.4.8 and 2.4.9 with PHP 8.4. Check your exact patch level, extensions and configuration before a production rollout.

[Install and run your first scan](OPERATIONS.md#first-scan) · [Changes since v1.0.1](CHANGELOG.md) · [Tested environments](COMPATIBILITY.md)

Upgrading from 1.x? Executive webhooks and executive Cloud Relay messages now use a smaller schema 2.0 payload. Check your receiver before enabling delivery.

![LockSonar Adminhtml Security Dashboard](https://raw.githubusercontent.com/kadvora/locksonar/main/docs/assets/dashboard.png)

---

## Why LockSonar?

LockSonar compares local package metadata and patch evidence with a signed catalog. The dashboard identifies gaps in coverage and keeps the previous assessment visible when a refresh fails.

## What It Does

| Area | What you get |
| --- | --- |
| **Signed catalog** | Verifies the downloaded edition before use. The producer combines curated entries with CISA KEV, OSV and Packagist data. |
| **Patch evidence** | Distinguishes declared patches, applied records and file evidence. Detecting a tool alone cannot confirm patch status. |
| **Third-party extensions** | Compares installed versions with entries in a finite watchlist and curated catalog. Private or unlisted packages can lack coverage. |
| **Configuration checks** | Reviews six signals related to PCI DSS 4.0 including production mode, Admin 2FA, Checkout CSP, `env.php` file permissions, anonymous API access, and admin account changes. This cannot establish compliance. |
| **Optional alerts and reports** | Email, Telegram, webhook and Cloud Relay support per-channel receipts. Technical briefs and printable executive reports are available in Admin. |

**How to read a result.** Check the last successful assessment and coverage first. File checks apply only where the signed catalog supplies a matching rule and the local evidence is conclusive. Even a `PROTECTED` result is limited to the checks performed.

## Safety Guarantees

- **Read-only assessment** — Scan state is stored in Magento flags and operational events in the LockSonar log. The module leaves code, store configuration, schema and Admin Inbox unchanged.
- **Storefront** — Assessments run through Admin, CLI or cron. The module adds no storefront routes or checkout scripts.
- **Defaults** — Scheduled scans and alert channels start disabled.
- **Secrets** — The permissions check reads file metadata. It leaves the contents of `app/etc/env.php` private.

## Review the first result

Open **System → Security → LockSonar** on desktop. Check the latest attempt, assessment time and catalog coverage. Review the evidence alongside each finding. Share a technical brief or executive report only with authorized recipients.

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
