<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Report;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;

final class TechnicalBriefGenerator
{
    private const ASSESSMENT_LIMITS = 'This passive assessment covers only the available catalog and configured checks. '
        . 'It cannot establish the absence of other issues or provide PCI-DSS certification.';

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
        $lines[] = '> ' . self::ASSESSMENT_LIMITS;
        $notice = EvidenceNotice::forAssessment($snapshot);
        if ($notice !== null) {
            $lines[] = '> **' . $notice . '**';
        }
        $lines[] = '';
        $lines[] = '## 1. Environment & Threat Intelligence Verification';
        $lines[] = '';
        $lines[] = '| Field | Value |';
        $lines[] = '| --- | --- |';
        $lines[] = sprintf('| **Overall Status** | `%s` |', $snapshot->getOverallStatus());
        $lines[] = sprintf('| **Coverage** | %s |', $snapshot->getCoverage()['status']);
        if ($snapshot->getFailedAttemptAt() !== null) {
            $lines[] = sprintf('| **Failed attempt (UTC)** | `%s` |', $snapshot->getFailedAttemptAt());
            $lines[] = $snapshot->hasAssessment()
                ? sprintf('| **Previous assessment (UTC)** | `%s` |', $snapshot->getScannedAt())
                : '| **Assessment** | No assessment available |';
        } else {
            $lines[] = sprintf('| **Scanned At (UTC)** | `%s` |', $snapshot->getScannedAt());
        }
        $lines[] = sprintf(
            '| **Platform** | `%s` `%s` (Branch `%s`) |',
            $env->getDistribution(),
            $env->getDistributionVersion() !== '' ? $env->getDistributionVersion() : 'unknown',
            $env->getBranch() !== '' ? $env->getBranch() : 'unknown'
        );
        $lines[] = sprintf('| **Patch status adapter** | `%s` |', $env->getPatchStatus());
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
            $snapshot->getFailedAttemptAt() !== null ? 'UNAVAILABLE' : ($feed->isStale() ? 'STALE_FEED' : 'FRESH')
        );
        if ($snapshot->hasAssessment()) {
            $lines[] = sprintf(
                '| **Summary Counts** | Active Exposures: **%d** (Critical: **%d**) · Mitigated/Disabled: **%d** |',
                $activeCount,
                $criticalCount,
                $mitigatedCount
            );
        }
        $lines[] = '';

        $errors = $snapshot->getWarnings();
        if ($errors !== []) {
            $lines[] = '### Scan Warnings / Feed Notices';
            $lines[] = '';
            foreach ($errors as $error) {
                $lines[] = '- ' . $this->sanitizeDynamicText($error);
            }
            $lines[] = '';
        }

        array_push($lines, ...$this->renderFollowUp($snapshot));

        $lines[] = '## 2. Prioritized Advisories & Chronological Remediation Sequence';
        $lines[] = '';

        if ($findings === []) {
            $lines[] = 'No findings recorded in the available data.';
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
                    $cvssText = number_format($finding->getCvssScore(), 1) . ' (' . $finding->getCvssSource() . ')';
                    if ($finding->getVendorPriority() !== null) {
                        $cvssText .= sprintf(' (Vendor Priority: %s)', $finding->getVendorPriority());
                    }
                    $lines[] = sprintf('- **CVSS / Priority:** %s', $cvssText);
                }
                $lines[] = sprintf('- **Detection Source:** `%s`', $finding->getDetectionSource());
                if ($finding->getDetectionSource() === 'branch-rule') {
                    $lines[] = '- Patch status unverified. A version match alone cannot establish whether an isolated fix is present.';
                } elseif ($finding->getDetectionSource() === 'code-fingerprint') {
                    $lines[] = '- **Code Fingerprint Discrepancy:** Expected post-patch code signature was not observed in target source files, overriding metadata-only indicators.';
                }
                if ($finding->getComposerPackage() !== null) {
                    $lines[] = sprintf(
                        '- **Affected Package:** `%s` (Installed: `%s`, Reference version: `%s`)',
                        $finding->getComposerPackage(),
                        $finding->getInstalledVersion() ?? 'unknown',
                        $finding->getFixedVersion() ?? 'No fixed version listed'
                    );
                    if ($finding->isPlatformRequirement()) {
                        $lines[] = '- Required by the platform. Check product compatibility before choosing a release.';
                    }
                    if ($finding->getFixedVersion() === null) {
                        $lines[] = '- Consult the vendor advisory for fixes or interim safeguards. Keep the finding open.';
                    }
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
                $lines[] = '- **Public advisory date:** ' . $this->formatMarkdownValue(
                    $this->sanitizeDynamicText($finding->getPublishedAt() ?: 'Unknown')
                );
                $lines[] = '- **First observed locally:** ' . $this->formatMarkdownValue(
                    $this->sanitizeDynamicText($finding->getFirstExposedAt() ?: 'Unknown')
                );
                $duration = $finding->getExposureDays() !== null
                    ? sprintf('%d day(s)', $finding->getExposureDays())
                    : ($finding->hasObservationGap() ? 'Unknown (observation gap)' : 'Unknown');
                $lines[] = '- **Local duration:** ' . $duration;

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

    /** @return list<string> */
    private function renderFollowUp(ScanSnapshot $snapshot): array
    {
        $comparison = $this->reportComparison($snapshot);
        $lines = ['### Assessment Follow-up', ''];
        if ($comparison !== null) {
            $lines[] = 'Previous assessment (UTC): ' . $this->formatMarkdownValue($comparison['previous_at']);
            $lines[] = '';
            if ($comparison['rows'] === []) {
                $lines[] = 'No comparison rows were recorded.';
            } else {
                $lines[] = '| ID | Domain | Change | Previous status | Current status | Previous source | Current source |';
                $lines[] = '| --- | --- | --- | --- | --- | --- | --- |';
                foreach ($comparison['rows'] as $row) {
                    $change = match ($row['change']) {
                        'new' => 'Newly listed',
                        'present' => 'Still listed',
                        'verified_absent' => 'Verified absent',
                        'not_checked' => 'Not checked',
                        default => 'Unknown',
                    };
                    $cells = [
                        $row['id'], $row['domain'], $change, $row['previous_status'], $row['status'],
                        $row['previous_source'], $row['source'],
                    ];
                    $lines[] = '| ' . implode(' | ', array_map($this->formatMarkdownValue(...), $cells)) . ' |';
                }
            }
            $lines[] = '';
        }
        $lines[] = $this->comparisonLimits($snapshot, $comparison !== null);
        $lines[] = '';
        foreach ($this->followUpTasks($snapshot, array_column($comparison['rows'] ?? [], 'change')) as $task) {
            $lines[] = sprintf('- **%s** — %s', $task['priority'], $task['task']);
        }
        $lines[] = '';

        return $lines;
    }

    /**
     * @return array{previous_at:string,rows:list<array{
     *     id:string,domain:string,change:string,
     *     previous_status:?string,status:?string,previous_source:?string,source:?string
     * }>}|null
     */
    private function reportComparison(ScanSnapshot $snapshot): ?array
    {
        $comparison = $snapshot->getComparison();
        if ($comparison === null) {
            return null;
        }

        $comparison['previous_at'] = $this->sanitizeDynamicText($comparison['previous_at']);
        $sanitizeNullable = fn (?string $value): ?string => $value === null ? null : $this->sanitizeDynamicText($value);
        foreach ($comparison['rows'] as $index => $row) {
            $comparison['rows'][$index] = [
                'id' => $this->sanitizeDynamicText($row['id']),
                'domain' => $this->sanitizeDynamicText($row['domain']),
                'change' => $this->sanitizeDynamicText($row['change']),
                'previous_status' => $sanitizeNullable($row['previous_status']),
                'status' => $sanitizeNullable($row['status']),
                'previous_source' => $sanitizeNullable($row['previous_source']),
                'source' => $sanitizeNullable($row['source']),
            ];
        }

        return $comparison;
    }

    private function comparisonLimits(ScanSnapshot $snapshot, bool $hasComparison): string
    {
        if ($hasComparison) {
            return 'Findings added since the previous assessment may be older. '
                . 'Verified absence applies only to the rule checked. '
                . 'For “Not checked” items, the change could not be verified. Compare the listed sources and keep the issue open.';
        }

        return ComparisonNotice::unavailable($snapshot);
    }

    /**
     * @param list<string> $changes
     * @return list<array{priority:string,task:string}>
     */
    private function followUpTasks(ScanSnapshot $snapshot, array $changes): array
    {
        $immediate = [];
        $planned = [];
        foreach ($snapshot->getFindings() as $finding) {
            if ($finding->getStatus() !== Finding::STATUS_ACTIVE_EXPOSURE) {
                continue;
            }
            if ($finding->getSeverity() === Finding::SEVERITY_CRITICAL || $finding->isActivelyExploited() || $finding->isCisaKev()) {
                $immediate['advisories'] = 'Verify detection evidence and vendor guidance for critical or exploited exposures.';
            } else {
                $planned['advisories'] = 'Review vendor prerequisites and mitigation evidence for remaining active advisories.';
            }
        }
        foreach ($snapshot->getPostureResults() as $check) {
            if ($check->getStatus() === PostureResult::STATUS_FAIL) {
                $immediate['posture'] = 'Review the observed configuration and guidance for failed posture checks.';
            } elseif ($check->getStatus() === PostureResult::STATUS_WARN) {
                $planned['posture'] = 'Assign posture warnings to their control owners for review.';
            }
        }

        $tasks = [];
        if ($immediate !== []) {
            $tasks[] = ['priority' => 'Immediate', 'task' => implode(' ', $immediate)];
        }
        if ($planned !== []) {
            $tasks[] = ['priority' => 'Planned', 'task' => implode(' ', $planned)];
        }
        if ($snapshot->getFailedAttemptAt() !== null) {
            $tasks[] = ['priority' => 'Validation', 'task' => 'Check feed availability and confirm a successful assessment before comparing results.'];
        } elseif ($snapshot->getCoverage()['status'] !== 'complete' || in_array('not_checked', $changes, true)) {
            $tasks[] = ['priority' => 'Validation', 'task' => 'Review coverage notices and confirm fresh evidence for unchecked advisories.'];
        }
        if ($tasks === []) {
            $tasks[] = ['priority' => 'Routine', 'task' => 'Review the next scheduled assessment and keep this report for reference.'];
        }

        return $tasks;
    }

    public function generateJson(ScanSnapshot $snapshot, string $storeLabel = 'Magento Store'): string
    {
        $findings = $this->orderFindingsChronologically($snapshot->getFindings());
        $label = $this->sanitizeDynamicText(trim($storeLabel) !== '' ? trim($storeLabel) : 'Magento Store');
        $comparison = $this->reportComparison($snapshot);

        $limits = [self::ASSESSMENT_LIMITS, $this->comparisonLimits($snapshot, $comparison !== null)];
        $notice = EvidenceNotice::forAssessment($snapshot);
        if ($notice !== null) {
            $limits[] = $notice;
        }
        $payload = [
            'report_type' => 'locksonar_technical_brief',
            'schema_version' => '1.0',
            'store_label' => $label,
            'deployment_agnostic_notice' => 'Passive read-only assessment. Remediation must be executed through your organization change-management and CI/CD workflow.',
            'scanned_at' => $snapshot->getScannedAt(),
            'overall_status' => $snapshot->getOverallStatus(),
            'coverage' => $snapshot->getCoverage(),
            'comparison' => $comparison,
            'assessment_limits' => $limits,
            'follow_up_tasks' => $this->followUpTasks($snapshot, array_column($comparison['rows'] ?? [], 'change')),
            'failed_attempt_at' => $snapshot->getFailedAttemptAt(),
            'retained_status' => $snapshot->getRetainedStatus(),
            'environment' => $snapshot->getEnvironment()->toArray(),
            'threat_feed' => $snapshot->getFeed()->toArray(),
            'warnings' => array_map(
                fn (string $error): string => $this->sanitizeDynamicText($error),
                $snapshot->getWarnings()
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
        $firstObserved = $finding->getFirstExposedAt();
        $published = $finding->getPublishedAt();
        $firstObserved = $firstObserved ? $this->sanitizeDynamicText($firstObserved) : null;

        return [
            'id' => $this->sanitizeDynamicText($finding->getId()),
            'advisory_id' => $this->sanitizeDynamicText($finding->getAdvisoryId()),
            'title' => $this->sanitizeDynamicText($finding->getTitle()),
            'target_type' => $finding->getTargetType(),
            'severity' => $finding->getSeverity(),
            'cvss_score' => $finding->getCvssScore(),
            'cvss_source' => $finding->getCvssSource(),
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
            'platform_requirement' => $finding->isPlatformRequirement(),
            'exposure_window' => [
                'first_observed_at' => $firstObserved,
                'first_exposed_at' => $firstObserved,
                'exposure_days' => $finding->getExposureDays(),
                'observation_gap' => $finding->hasObservationGap(),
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
            'published_at' => $published ? $this->sanitizeDynamicText($published) : null,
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

    private function formatMarkdownValue(?string $value): string
    {
        if ($value === null || trim($value) === '') {
            return '—';
        }

        return strtr(htmlspecialchars($value, ENT_NOQUOTES | ENT_SUBSTITUTE, 'UTF-8'), [
            "\r" => ' ', "\n" => ' ', '|' => '&#124;', '\\' => '&#92;', '`' => '&#96;',
            '[' => '&#91;', ']' => '&#93;',
        ]);
    }
}
