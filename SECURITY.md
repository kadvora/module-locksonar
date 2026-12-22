# Security Policy

LockSonar (`Kadvora_LockSonar`) is a passive, read-only security monitor built for PCI-DSS 4.0 commerce environments.

## Reporting scope

| Component | Versions in scope | Target PHP range |
| --- | --- | --- |
| `kadvora/module-locksonar` | `1.x`, `2.0.0-beta.1` and `2.0.0-beta.2` (Magento / Mage-OS / Adobe Commerce `2.4.6–2.4.9+`) | `8.1 – 8.5` |
| `kadvora/locksonar-threat-feed` | Schema `1.0.0` (`locksonar-community-v1`) | `8.1 – 8.5` |

See the [integration matrix](COMPATIBILITY.md) for the editions and runtimes tested together.

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Report suspected issues privately through [GitHub Security Advisories](https://github.com/kadvora/locksonar/security/advisories/new) with:
- Affected component (`magento-module` or `threat-feed`) and version or commit SHA
- Reproduction steps or proof of concept
- Assessed security impact

### Response Timeline
- **Acknowledgment:** within 48 hours
- **Triage & severity assessment:** within 5 business days
- **Coordinated fix & disclosure:** prioritized by severity, with expedited releases for cryptographic, RCE, or XSS issues

## Scope

- **In scope:** Ed25519 signature or anti-rollback bypasses, path traversal in `CodeFingerprintVerifier`, XSS / Strict-CSP violations, CSRF / ACL bypasses, SSRF in alert transports, and accidental secret exposure.
- **Out of scope:** Automated patching, shell command generation, or storefront modifications—LockSonar is strictly read-only and never touches storefront code or `app/etc/env.php` values.
