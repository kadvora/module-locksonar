<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Report;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;

final class TechnicalBriefGenerator
{
    private const SEVERITY_ORDER = [
        Finding::SEVERITY_CRITICAL => 1,
        'HIGH' => 2,
        Finding::SEVERITY_IMPORTANT => 3,
        Finding::SEVERITY_MODERATE => 4,
        'MEDIUM' => 4,
        Finding::SEVERITY_LOW => 5,
    ];

    /**
     * Deployment/patching command patterns strictly prohibited by Scope OUT.
     */
    private const FORBIDDEN_COMMAND_PATTERNS = [
        '/\bcomposer\s+update\b/i',
        '/\bcomposer\s+require\b/i',
        '/\bpatch\s+-p1\b/i',
        '/\bgit\s+apply\b/i',
        '/\bsetup:upgrade\b/i',
    ];

    public function generateMarkdown(ScanSnapshot $snapshot, string $storeLabel = 'Magento Store'): string
    {
        $env = $snapshot->getEnvironment();
        $feed = $snapshot->getFeed();
        $findings = $this->orderFindingsChronologically($snapshot->getFindings());
        $posture = $snapshot->getPostureResults();
        $label = $this->sanitizeDynamicText(trim($storeLabel) !== '' ? trim($storeLabel) : 'Magento Store');

        $activeCount = 0;
        $criticalCount = 0;
        $mitigatedCount = 0;
        foreach ($findings as $finding) {
            if ($finding->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE) {
                $activeCount++;
                if ($finding->getSeverity() === Finding::SEVERITY_CRITICAL) {
                    $criticalCount++;
                }
            } elseif ($finding->getStatus() === Finding::STATUS_MITIGATED_BY_DISABLED_MODULE) {
                $mitigatedCount++;
            }
        }

        $lines = [];
        $lines[] = sprintf('# LockSonar Security Technical Brief — %s', $label);
        $lines[] = '';
        $lines[] = '> Deployment-agnostic security assessment generated in strict read-only mode. Apply remediation through your organization\'s standard VCS, CI/CD, and change-management pipeline.';
        $lines[] = '';
        $lines[] = '## 1. Environment & Threat Intelligence Verification';
        $lines[] = '';
        $lines[] = '| Field | Value |';
        $lines[] = '| --- | --- |';
        $lines[] = sprintf('| **Overall Status** | `%s` |', $snapshot->getOverallStatus());
        $lines[] = sprintf('| **Scanned At (UTC)** | `%s` |', $snapshot->getScannedAt());
        $lines[] = sprintf(
            '| **Platform** | `%s` `%s` (Branch `%s`) |',
            $env->getDistribution(),
            $env->getBaseVersion() !== '' ? $env->getBaseVersion() : 'unknown',
            $env->getBranch() !== '' ? $env->getBranch() : 'unknown'
        );
        $lines[] = sprintf('| **PHP Runtime** | `%s` |', $env->getPhpVersion());
        $lines[] = sprintf(
            '| **Patch Tooling Detected** | %s |',
            $env->getPatchTools() !== [] ? '`' . implode('`, `', $env->getPatchTools()) . '`' : 'None detected'
        );
        $lines[] = sprintf(
            '| **Threat Feed** | `%s` (Seq `#%d`, Generated `%s`) |',
            $feed->getFeedId() !== '' ? $feed->getFeedId() : 'n/a',
            $feed->getSequenceNumber(),
            $feed->getGeneratedAt() !== '' ? $feed->getGeneratedAt() : 'n/a'
        );
        $lines[] = sprintf(
            '| **Ed25519 Signature** | `%s` / Feed Freshness: `%s` |',
            $feed->isSignatureValid() ? 'VALID' : 'INVALID',
            $feed->isStale() ? 'STALE_FEED' : 'FRESH'
        );
        $lines[] = sprintf(
            '| **Summary Counts** | Active Exposures: **%d** (Critical: **%d**) · Mitigated/Disabled: **%d** |',
            $activeCount,
            $criticalCount,
            $mitigatedCount
        );
        $lines[] = '';

        $errors = $snapshot->getErrors();
        if ($errors !== []) {
            $lines[] = '### Scan Warnings / Feed Notices';
            $lines[] = '';
            foreach ($errors as $error) {
                $lines[] = '- ' . $this->sanitizeDynamicText($error);
            }
            $lines[] = '';
        }

        $lines[] = '## 2. Prioritized Advisories & Chronological Remediation Sequence';
        $lines[] = '';

        if ($findings === []) {
            $lines[] = 'No active or mitigated vulnerability exposures were detected for this environment snapshot.';
            $lines[] = '';
        } else {
            $index = 1;
            foreach ($findings as $finding) {
                $orderLabel = $finding->getSequenceOrder() > 0
                    ? sprintf('#%d', $finding->getSequenceOrder())
                    : sprintf('#%d', $index);

                $badges = [
                    $finding->getSeverity(),
                    $finding->getStatus(),
                ];
                if ($finding->isActivelyExploited()) {
                    $badges[] = 'ACTIVELY_EXPLOITED';
                }
                if ($finding->isCisaKev()) {
                    $badges[] = 'CISA_KEV';
                }
                if (strtoupper($finding->getRemediationStatus()) === 'MITIGATION_ONLY') {
                    $badges[] = '0-DAY / MITIGATION_ONLY';
                }
                if ($finding->getTargetType() !== 'core') {
                    $badges[] = strtoupper($finding->getTargetType());
                }

                $lines[] = sprintf(
                    '### %s — %s: %s',
                    $orderLabel,
                    $this->sanitizeDynamicText($finding->getAdvisoryId() !== '' ? $finding->getAdvisoryId() : $finding->getId()),
                    $this->sanitizeDynamicText($finding->getTitle())
                );
                $lines[] = '';
                $lines[] = sprintf('- **Classification:** `%s`', implode('` | `', $badges));
                if ($finding->getCves() !== []) {
                    $lines[] = sprintf('- **CVEs:** `%s`', implode('`, `', $finding->getCves()));
                }
                if ($finding->getCvssScore() !== null) {
                    $cvssText = number_format($finding->getCvssScore(), 1);
                    if ($finding->getVendorPriority() !== null) {
                        $cvssText .= sprintf(' (Vendor Priority: %s)', $finding->getVendorPriority());
                    }
                    $lines[] = sprintf('- **CVSS / Priority:** %s', $cvssText);
                }
                $lines[] = sprintf('- **Detection Source:** `%s`', $finding->getDetectionSource());
                if ($finding->getDetectionSource() === 'code-fingerprint') {
                    $lines[] = '- **Code Fingerprint Discrepancy:** Expected post-patch code signature was not observed in target source files, overriding metadata-only indicators.';
                }
                if ($finding->getComposerPackage() !== null) {
                    $lines[] = sprintf(
                        '- **Affected Package:** `%s` (Installed: `%s`, Fixed Version: `%s`)',
                        $finding->getComposerPackage(),
                        $finding->getInstalledVersion() ?? 'unknown',
                        $finding->getFixedVersion() ?? 'see advisory'
                    );
                }
                if ($finding->getPatchIdentifiers() !== []) {
                    $lines[] = sprintf('- **Vendor Patch Identifiers:** `%s`', implode('`, `', $finding->getPatchIdentifiers()));
                }
                if ($finding->getPrerequisites() !== []) {
                    $lines[] = sprintf('- **Prerequisites (Apply Earlier in Sequence):** `%s`', implode('`, `', $finding->getPrerequisites()));
                }
                if ($finding->getAffectedModules() !== []) {
                    $lines[] = sprintf('- **Affected Modules:** `%s`', implode('`, `', $finding->getAffectedModules()));
                }
                if ($finding->getExposureDays() !== null || $finding->getFirstExposedAt() !== null) {
                    $lines[] = sprintf(
                        '- **Observed Exposure Window:** %s day(s)%s',
                        $finding->getExposureDays() !== null ? (string) $finding->getExposureDays() : '0',
                        $finding->getFirstExposedAt() !== null ? sprintf(' (first observed %s)', $finding->getFirstExposedAt()) : ''
                    );
                }

                if ($finding->getMitigations() !== []) {
                    $lines[] = '- **Verified Defensive Mitigations (By Layer):**';
                    foreach ($finding->getMitigations() as $mitigation) {
                        $lines[] = sprintf(
                            '  - `[%s]` %s',
                            strtoupper($mitigation['layer']),
                            $this->sanitizeDynamicText($mitigation['description'])
                        );
                    }
                }

                if ($finding->getIneffectiveWorkarounds() !== []) {
                    $lines[] = '- **Ineffective Workarounds to Avoid:**';
                    foreach ($finding->getIneffectiveWorkarounds() as $workaround) {
                        $lines[] = '  - DO NOT rely on: ' . $this->sanitizeDynamicText($workaround);
                    }
                }

                if ($finding->isPostPatchHygieneRequired() && $finding->getPostPatchHygieneSteps() !== []) {
                    $lines[] = '- **Post-Patch Hygiene & Compromise Verification Checklist:**';
                    foreach ($finding->getPostPatchHygieneSteps() as $step) {
                        $lines[] = '  - [ ] ' . $this->sanitizeDynamicText($step);
                    }
                }

                if ($finding->getOfficialUrls() !== []) {
                    $lines[] = '- **Official References:**';
                    foreach ($finding->getOfficialUrls() as $url) {
                        $lines[] = '  - ' . $url;
                    }
                }

                $lines[] = '';
                $index++;
            }
        }

        $lines[] = '## 3. Defensive Posture Audit (PCI-DSS 4.0)';
        $lines[] = '';
        if ($posture === []) {
            $lines[] = 'No posture checks were recorded in this snapshot.';
        } else {
            $lines[] = '| Control | Status | PCI-DSS Reference | Finding Summary | Conceptual Remediation |';
            $lines[] = '| --- | --- | --- | --- | --- |';
            foreach ($posture as $check) {
                $lines[] = sprintf(
                    '| %s | `%s` | %s | %s | %s |',
                    $this->escapeMarkdownCell($this->sanitizeDynamicText($check->getTitle())),
                    $check->getStatus(),
                    $this->escapeMarkdownCell($this->sanitizeDynamicText($check->getPciReference())),
                    $this->escapeMarkdownCell($this->sanitizeDynamicText($check->getSummary())),
                    $this->escapeMarkdownCell($this->sanitizeDynamicText($check->getRemediation()))
                );
            }
        }
        $lines[] = '';

        return implode("\n", $lines);
    }

    public function generateJson(ScanSnapshot $snapshot, string $storeLabel = 'Magento Store'): string
    {
        $findings = $this->orderFindingsChronologically($snapshot->getFindings());
        $label = $this->sanitizeDynamicText(trim($storeLabel) !== '' ? trim($storeLabel) : 'Magento Store');

        $payload = [
            'report_type' => 'locksonar_technical_brief',
            'schema_version' => '1.0',
            'store_label' => $label,
            'deployment_agnostic_notice' => 'Passive read-only assessment. Remediation must be executed through your organization change-management and CI/CD workflow.',
            'scanned_at' => $snapshot->getScannedAt(),
            'overall_status' => $snapshot->getOverallStatus(),
            'environment' => $snapshot->getEnvironment()->toArray(),
            'threat_feed' => $snapshot->getFeed()->toArray(),
            'warnings' => array_map(
                fn (string $error): string => $this->sanitizeDynamicText($error),
                $snapshot->getErrors()
            ),
            'findings' => array_map(
                fn (Finding $finding): array => $this->serializeFinding($finding),
                $findings
            ),
            'posture_checks' => array_map(
                fn (PostureResult $check): array => [
                    'check_id' => $check->getCheckId(),
                    'title' => $this->sanitizeDynamicText($check->getTitle()),
                    'status' => $check->getStatus(),
                    'pci_reference' => $this->sanitizeDynamicText($check->getPciReference()),
                    'summary' => $this->sanitizeDynamicText($check->getSummary()),
                    'remediation' => $this->sanitizeDynamicText($check->getRemediation()),
                    'metadata' => $check->getMetadata(),
                ],
                $snapshot->getPostureResults()
            ),
        ];

        $encoded = json_encode(
            $payload,
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
        );

        return $encoded !== false ? $encoded . "\n" : "{}\n";
    }

    /**
     * @param list<Finding> $findings
     * @return list<Finding>
     */
    private function orderFindingsChronologically(array $findings): array
    {
        usort($findings, static function (Finding $a, Finding $b): int {
            $aActive = $a->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE ? 0 : 1;
            $bActive = $b->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE ? 0 : 1;
            if ($aActive !== $bActive) {
                return $aActive <=> $bActive;
            }

            $aSeq = $a->getSequenceOrder();
            $bSeq = $b->getSequenceOrder();
            if ($aSeq > 0 && $bSeq > 0 && $aSeq !== $bSeq) {
                return $aSeq <=> $bSeq;
            }
            if ($aSeq > 0 && $bSeq === 0) {
                return -1;
            }
            if ($aSeq === 0 && $bSeq > 0) {
                return 1;
            }

            $aSev = self::SEVERITY_ORDER[strtoupper($a->getSeverity())] ?? 99;
            $bSev = self::SEVERITY_ORDER[strtoupper($b->getSeverity())] ?? 99;
            if ($aSev !== $bSev) {
                return $aSev <=> $bSev;
            }

            return strcmp($a->getAdvisoryId(), $b->getAdvisoryId());
        });

        return $findings;
    }

    /**
     * @return array<string, mixed>
     */
    private function serializeFinding(Finding $finding): array
    {
        return [
            'id' => $this->sanitizeDynamicText($finding->getId()),
            'advisory_id' => $this->sanitizeDynamicText($finding->getAdvisoryId()),
            'title' => $this->sanitizeDynamicText($finding->getTitle()),
            'target_type' => $finding->getTargetType(),
            'severity' => $finding->getSeverity(),
            'cvss_score' => $finding->getCvssScore(),
            'vendor_priority' => $finding->getVendorPriority(),
            'cves' => $finding->getCves(),
            'status' => $finding->getStatus(),
            'remediation_status' => $finding->getRemediationStatus(),
            'sequence_order' => $finding->getSequenceOrder(),
            'actively_exploited' => $finding->isActivelyExploited(),
            'actively_exploited_since' => $finding->getActivelyExploitedSince(),
            'public_exploit' => $finding->hasPublicExploit(),
            'cisa_kev' => $finding->isCisaKev(),
            'detection_source' => $finding->getDetectionSource(),
            'code_fingerprint_discrepancy' => $finding->getDetectionSource() === 'code-fingerprint',
            'patch_identifiers' => $finding->getPatchIdentifiers(),
            'prerequisites' => $finding->getPrerequisites(),
            'affected_modules' => $finding->getAffectedModules(),
            'composer_package' => $finding->getComposerPackage(),
            'installed_version' => $finding->getInstalledVersion(),
            'fixed_version' => $finding->getFixedVersion(),
            'exposure_window' => [
                'first_exposed_at' => $finding->getFirstExposedAt(),
                'exposure_days' => $finding->getExposureDays(),
            ],
            'mitigations' => array_map(
                fn (array $item): array => [
                    'layer' => $item['layer'],
                    'description' => $this->sanitizeDynamicText($item['description']),
                ],
                $finding->getMitigations()
            ),
            'ineffective_workarounds' => array_map(
                fn (string $item): string => $this->sanitizeDynamicText($item),
                $finding->getIneffectiveWorkarounds()
            ),
            'post_patch_hygiene' => [
                'required_if_exposed' => $finding->isPostPatchHygieneRequired(),
                'steps' => array_map(
                    fn (string $step): string => $this->sanitizeDynamicText($step),
                    $finding->getPostPatchHygieneSteps()
                ),
            ],
            'official_urls' => $finding->getOfficialUrls(),
            'published_at' => $finding->getPublishedAt(),
        ];
    }

    private function sanitizeDynamicText(string $text): string
    {
        $sanitized = $this->sanitizeServerPaths($text);
        foreach (self::FORBIDDEN_COMMAND_PATTERNS as $pattern) {
            $replaced = preg_replace($pattern, '[deployment-action-redacted]', $sanitized);
            if (is_string($replaced)) {
                $sanitized = $replaced;
            }
        }

        return $sanitized;
    }

    private function sanitizeServerPaths(string $text): string
    {
        $sanitized = preg_replace(
            '#(?<![A-Za-z0-9_])/(?:var|home|srv|opt|usr|etc|root|tmp|mnt|app)/[^\s"\'<>|;]+#',
            '[server-path-redacted]',
            $text
        );

        return is_string($sanitized) ? $sanitized : $text;
    }

    private function escapeMarkdownCell(string $value): string
    {
        return str_replace(["\r", "\n", '|'], [' ', ' ', '\\|'], trim($value));
    }
}
