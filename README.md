# Kadvora LockSonar (`kadvora/module-locksonar`)

> **Read-only split package** of [`kadvora/locksonar`](https://github.com/kadvora/locksonar). Please submit issues, security reports, and pull requests to the main repository.

Passive, strictly **read-only** security vulnerability, isolated patch verification, third-party extension advisory, and **PCI-DSS 4.0** defensive posture monitoring module for **Magento Open Source**, **Mage-OS**, and **Adobe Commerce** (`2.4.6–2.4.9+`, `PHP 8.1–8.5`).

[![Live Interactive Demo](https://img.shields.io/badge/Live%20Demo-Interactive%20Sandbox-0284C7?logo=githubpages&logoColor=white)](https://kadvora.github.io/locksonar/)
[![Packagist Version](https://img.shields.io/packagist/v/kadvora/module-locksonar?label=Packagist&color=0F766E)](https://packagist.org/packages/kadvora/module-locksonar)
[![PHP 8.1–8.5](https://img.shields.io/badge/PHP-8.1%E2%80%938.5-777BB4?logo=php&logoColor=white)](composer.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-1E293B)](LICENSE)

## Key Capabilities

- **Ed25519 Signed Threat Feed:** Verifies raw feed bytes with `ext-sodium` before decoding and enforces monotonic anti-rollback protection.
- **Real Patch Detection:** Verifies isolated security patches and out-of-band hotfixes via exact allowlisted file fingerprints and suppresses false alarms on disabled modules.
- **Third-Party Extension Audits:** Flags vulnerable Composer packages against live OSV and Packagist security advisories.
- **PCI-DSS 4.0 Posture Checks:** Audits deploy mode, Admin 2FA, Checkout Strict CSP, `app/etc/env.php` POSIX permissions (without reading secret values), anonymous REST API exposure, and privileged account baseline changes.
- **Multi-Channel Alerts & Reports:** Safe-by-default opt-in alerts via Email, Telegram, HMAC-SHA256 Webhooks, Cloud Relay, and Admin Inbox, plus 1-click Markdown/JSON technical briefs and printable Executive PDF reports under `System > Security > LockSonar`.

## Installation

Add `kadvora/module-locksonar` to your Magento 2 / Mage-OS project through your standard Composer and release management workflow, then enable `Kadvora_LockSonar` and run a first passive CLI check:

```bash
php bin/magento locksonar:scan
php bin/magento locksonar:status --format=json
```

All scheduled scans and external alert channels are **disabled by default** until explicitly configured under `Stores > Configuration > Security > LockSonar`.

## Safety Guarantees

- **Strictly Read-Only:** Never modifies project source files, store configuration, or database schema.
- **Zero Storefront Impact:** Runs exclusively in Magento `adminhtml` and CLI (`0` frontend, GraphQL, or WebAPI hooks).
- **Zero Secret Exposure:** Never reads or logs `app/etc/env.php` values; all notification secrets use Magento encrypted backend storage.

## Documentation & Links

- **Main Repository:** [github.com/kadvora/locksonar](https://github.com/kadvora/locksonar)
- **Live Interactive Demo:** [kadvora.github.io/locksonar](https://kadvora.github.io/locksonar/)
- **Architecture:** [ARCHITECTURE.md](https://github.com/kadvora/locksonar/blob/main/ARCHITECTURE.md)
- **Security Policy:** [SECURITY.md](https://github.com/kadvora/locksonar/blob/main/SECURITY.md)
- **License:** [MIT](LICENSE)
