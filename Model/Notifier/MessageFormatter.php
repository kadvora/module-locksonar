<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Notifier;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\NotificationChannelInterface;

/**
 * @phpstan-type WebhookSummary array{
 *     overall_status: string,
 *     active_critical_count: int,
 *     active_important_count: int,
 *     mitigated_disabled_count: int,
 *     posture_failures_count: int
 * }
 */
class MessageFormatter
{
    public const SCHEMA_VERSION = '1.0';
    public const EXECUTIVE_SCHEMA_VERSION = '2.0';
    public const PROFILE_TECHNICAL = NotificationChannelInterface::PROFILE_TECHNICAL;
    public const PROFILE_EXECUTIVE = NotificationChannelInterface::PROFILE_EXECUTIVE;

    private const TELEGRAM_MAX_LENGTH = 3900;
    private const TELEGRAM_MAX_FINDINGS = 5;
    private const TELEGRAM_MAX_POSTURE_ALERTS = 4;
    private const INLINE_GUIDANCE_LIMIT = 5;
    private const TELEGRAM_POSTURE_BUDGET = 1000;
    private const FULL_REPORT_NOTICE = 'Full report: Magento Admin → System → Security → LockSonar.';

    /**
     * Deployment/patching command patterns strictly prohibited by Scope OUT.
     */
    private const FORBIDDEN_PATTERNS = [
        '/\bcomposer\s+update\b/i',
        '/\bcomposer\s+require\b/i',
        '/\bpatch\s+-p1\b/i',
        '/\bgit\s+apply\b/i',
        '/\bsetup:upgrade\b/i',
    ];

    public function formatSubject(
        ScanSnapshot $snapshot,
        string $eventType,
        string $profile,
        string $storeLabel = ''
    ): string {
        $normalizedProfile = $this->normalizeProfile($profile);
        $prefix = $storeLabel !== '' ? '[' . $storeLabel . '] ' : '';
        $summary = $this->buildSummaryCounts($snapshot);

        $subject = match ($eventType) {
            AlertDeduplicator::EVENT_WEEKLY_REMINDER => sprintf(
                '%sLockSonar Weekly Reminder: %d active critical exposure(s)',
                $prefix,
                $summary['active_critical_count']
            ),
            AlertDeduplicator::EVENT_CRON_HEARTBEAT => sprintf(
                '%sLockSonar Weekly Heartbeat: %s',
                $prefix,
                $this->getReportStatus($snapshot)
            ),
            DeliveryResult::EVENT_TEST_ALERT => sprintf('%sLockSonar Connectivity Test Alert', $prefix),
            default => $normalizedProfile === self::PROFILE_EXECUTIVE
                ? sprintf(
                    '%sLockSonar Security Advisory: %s (%d critical, %d important)',
                    $prefix,
                    $this->humanStatus($this->getReportStatus($snapshot)),
                    $summary['active_critical_count'],
                    $summary['active_important_count']
                )
                : sprintf(
                    '%sLockSonar [%s] %d Critical / %d Important / %d Posture Fail',
                    $prefix,
                    $this->getReportStatus($snapshot),
                    $summary['active_critical_count'],
                    $summary['active_important_count'],
                    $summary['posture_failures_count']
                ),
        };

        return $this->sanitizeText(str_replace(["\r", "\n"], ' ', $subject));
    }

    public function formatPlainText(
        ScanSnapshot $snapshot,
        string $eventType,
        string $profile,
        string $storeLabel = '',
        string $storeUrl = ''
    ): string {
        $normalizedProfile = $this->normalizeProfile($profile);
        $text = $normalizedProfile === self::PROFILE_EXECUTIVE
            ? $this->buildExecutivePlainText($snapshot, $eventType, $storeLabel, $storeUrl)
            : $this->buildTechnicalPlainText($snapshot, $eventType, $storeLabel, $storeUrl);

        return $this->sanitizeText($text);
    }

    public function formatHtml(
        ScanSnapshot $snapshot,
        string $eventType,
        string $profile,
        string $storeLabel = '',
        string $storeUrl = ''
    ): string {
        $normalizedProfile = $this->normalizeProfile($profile);
        $html = $normalizedProfile === self::PROFILE_EXECUTIVE
            ? $this->buildExecutiveHtml($snapshot, $eventType, $storeLabel, $storeUrl)
            : $this->buildTechnicalHtml($snapshot, $eventType, $storeLabel, $storeUrl);

        return $this->sanitizeText($html);
    }

    public function formatTelegramHtml(
        ScanSnapshot $snapshot,
        string $eventType,
        string $profile,
        string $storeLabel = '',
        string $storeUrl = ''
    ): string {
        $normalizedProfile = $this->normalizeProfile($profile);
        return $normalizedProfile === self::PROFILE_EXECUTIVE
            ? $this->buildExecutiveTelegramHtml($snapshot, $eventType, $storeLabel, '')
            : $this->buildTechnicalTelegramHtml($snapshot, $eventType, $storeLabel, $storeUrl);
    }

    /**
     * Build the exact versioned JSON contract for webhook and cloud relay deliveries.
     *
     * @return array{
     *     event_type: string,
     *     schema_version: string,
     *     generated_at: string,
     *     recipient_profile: string,
     *     store_context: array{
     *         store_label: string,
     *         base_url_host?: string,
     *         distribution?: string,
     *         detected_version?: string,
     *         php_version?: string
     *     },
     *     summary: WebhookSummary,
     *     active_findings?: list<array{
     *         id: string,
     *         advisory_id: string,
     *         cves: list<string>,
     *         severity: string,
     *         actively_exploited: bool,
     *         remediation_status: string,
     *         sequence_order: int,
     *         exposure_days: int|null
     *     }>,
     *     posture_alerts?: list<array{
     *         check_code: string,
     *         status: string,
     *         summary: string
     *     }>
     * }
     */
    public function buildWebhookPayload(
        ScanSnapshot $snapshot,
        string $eventType,
        string $profile,
        string $storeLabel,
        string $baseUrlHost
    ): array {
        $normalizedProfile = $this->normalizeProfile($profile);
        $generatedAt = $snapshot->getScannedAt() !== ''
            ? $snapshot->getScannedAt()
            : (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format(\DateTimeInterface::ATOM);
        $payload = $this->buildWebhookEnvelope(
            $eventType,
            $generatedAt,
            $normalizedProfile,
            $storeLabel,
            ['overall_status' => $this->getReportStatus($snapshot)] + $this->buildSummaryCounts($snapshot)
        );
        if ($normalizedProfile === self::PROFILE_EXECUTIVE) {
            return $payload;
        }

        $env = $snapshot->getEnvironment();
        $payload['store_context'] += [
            'base_url_host' => $this->sanitizeText($baseUrlHost),
            'distribution' => $this->sanitizeText($env->getDistribution()),
            'detected_version' => $this->sanitizeText($env->getDistributionVersion()),
            'php_version' => $this->sanitizeText($env->getPhpVersion()),
        ];

        $activeFindings = [];
        foreach ($this->getActiveFindings($snapshot) as $finding) {
            $activeFindings[] = [
                'id' => $this->sanitizeText($finding->getId()),
                'advisory_id' => $this->sanitizeText($finding->getAdvisoryId()),
                'cves' => array_values(array_map([$this, 'sanitizeText'], $finding->getCves())),
                'severity' => strtoupper($finding->getSeverity()),
                'actively_exploited' => $finding->isActivelyExploited(),
                'remediation_status' => $this->sanitizeText($finding->getRemediationStatus()),
                'sequence_order' => $finding->getSequenceOrder(),
                'exposure_days' => $finding->getExposureDays(),
            ];
        }

        $postureAlerts = [];
        foreach ($this->getPostureAlerts($snapshot) as $result) {
            $postureAlerts[] = [
                'check_code' => $this->sanitizeText($result->getCheckId()),
                'status' => strtoupper($result->getStatus()),
                'summary' => $this->sanitizeText($result->getSummary()),
            ];
        }

        $payload['active_findings'] = $activeFindings;
        $payload['posture_alerts'] = $postureAlerts;
        return $payload;
    }

    /**
     * @param WebhookSummary $summary
     * @return array{
     *     event_type: string,
     *     schema_version: string,
     *     generated_at: string,
     *     recipient_profile: string,
     *     store_context: array{store_label: string},
     *     summary: WebhookSummary
     * }
     */
    private function buildWebhookEnvelope(
        string $eventType,
        string $generatedAt,
        string $profile,
        string $storeLabel,
        array $summary
    ): array {
        return [
            'event_type' => $this->sanitizeText($eventType),
            'schema_version' => $profile === self::PROFILE_EXECUTIVE
                ? self::EXECUTIVE_SCHEMA_VERSION : self::SCHEMA_VERSION,
            'generated_at' => $generatedAt,
            'recipient_profile' => $profile,
            'store_context' => ['store_label' => $this->sanitizeText($storeLabel)],
            'summary' => $summary,
        ];
    }

    public function formatTestPlainText(string $channelCode, string $storeLabel, string $baseUrlHost): string
    {
        $now = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format(\DateTimeInterface::ATOM);
        return $this->sanitizeText(implode("\n", [
            'LockSonar Notification Connectivity Test',
            '========================================',
            'Store: ' . $storeLabel . ($baseUrlHost !== '' ? ' (' . $baseUrlHost . ')' : ''),
            'Channel: ' . $channelCode,
            'Timestamp (UTC): ' . $now,
            '',
            'This synthetic test confirms your LockSonar passive monitoring channel can deliver alerts.',
            'No store files or configurations were modified.',
        ]));
    }

    public function formatTestHtml(string $channelCode, string $storeLabel, string $baseUrlHost): string
    {
        $now = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format(\DateTimeInterface::ATOM);
        $html = '<div style="font-family:Arial,Helvetica,sans-serif;max-width:640px;margin:0 auto;color:#111827;">'
            . '<div style="background-color:#0f172a;color:#f8fafc;padding:16px 20px;border-radius:8px 8px 0 0;">'
            . '<h2 style="margin:0;font-size:18px;">LockSonar Connectivity Test</h2>'
            . '</div>'
            . '<div style="border:1px solid #e5e7eb;border-top:none;padding:20px;border-radius:0 0 8px 8px;">'
            . '<p style="margin:0 0 12px;">Your <strong>' . $this->escapeHtml($channelCode)
            . '</strong> alert channel is configured and reachable.</p>'
            . '<p style="margin:0 0 8px;"><strong>Store:</strong> ' . $this->escapeHtml($storeLabel)
            . ' (' . $this->escapeHtml($baseUrlHost) . ')</p>'
            . '<p style="margin:0 0 12px;"><strong>Timestamp (UTC):</strong> ' . $this->escapeHtml($now) . '</p>'
            . '<p style="margin:0;font-size:13px;color:#4b5563;">LockSonar operates strictly read-only and never '
            . 'executes deployment or patching actions.</p>'
            . '</div></div>';

        return $this->sanitizeText($html);
    }

    public function formatTestTelegramHtml(string $channelCode, string $storeLabel, string $baseUrlHost): string
    {
        $now = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format('Y-m-d H:i \U\T\C');
        return implode("\n", [
            '<b>LOCKSONAR CONNECTIVITY TEST</b>',
            '',
            '<blockquote>Store: ' . $this->formatTelegramStoreIdentity($storeLabel, $baseUrlHost),
            'Channel: <code>' . $this->telegramText($channelCode, 32) . '</code>',
            'UTC: <code>' . $this->escapeHtml($now) . '</code></blockquote>',
            '',
            'Passive security alert delivery verified.',
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    public function buildTestWebhookPayload(
        string $storeLabel,
        string $baseUrlHost,
        string $profile = self::PROFILE_TECHNICAL
    ): array {
        $now = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format(\DateTimeInterface::ATOM);
        $profile = $this->normalizeProfile($profile);
        $payload = $this->buildWebhookEnvelope(DeliveryResult::EVENT_TEST_ALERT, $now, $profile, $storeLabel, [
            'overall_status' => ScanSnapshot::STATUS_PROTECTED,
            'active_critical_count' => 0,
            'active_important_count' => 0,
            'mitigated_disabled_count' => 0,
            'posture_failures_count' => 0,
        ]);
        if ($profile === self::PROFILE_TECHNICAL) {
            $payload['store_context'] += [
                'base_url_host' => $this->sanitizeText($baseUrlHost),
                'distribution' => 'unknown',
                'detected_version' => '',
                'php_version' => PHP_VERSION,
            ];
            $payload['active_findings'] = [];
            $payload['posture_alerts'] = [];
        }
        return $payload;
    }

    /**
     * Strip any forbidden deployment/patching commands to enforce Scope OUT compliance.
     */
    public function sanitizeText(string $text): string
    {
        $result = $text;
        foreach (self::FORBIDDEN_PATTERNS as $pattern) {
            $replaced = preg_replace($pattern, '[deployment-action-redacted]', $result);
            if (is_string($replaced)) {
                $result = $replaced;
            }
        }

        return $result;
    }

    private function buildTechnicalPlainText(
        ScanSnapshot $snapshot,
        string $eventType,
        string $storeLabel = '',
        string $storeUrl = ''
    ): string {
        $env = $snapshot->getEnvironment();
        $feed = $snapshot->getFeed();
        $summary = $this->buildSummaryCounts($snapshot);
        $activeFindings = $this->getActiveFindings($snapshot);
        $postureAlerts = $this->getPostureAlerts($snapshot);
        $coverageWarning = $this->getCoverageWarning($snapshot);

        $lines = [
            'LockSonar Technical Security Report',
            '===================================',
        ];
        $storeLine = $this->formatPlainStoreIdentity($storeLabel, $storeUrl);
        if ($storeLine !== '') {
            $lines[] = 'Store: ' . $storeLine;
        }
        $lines = array_merge($lines, [
            'Event: ' . $eventType,
            'Overall Status: ' . $this->getReportStatus($snapshot),
            'Scanned At (UTC): ' . $snapshot->getScannedAt(),
            sprintf(
                'Environment: %s %s (branch %s) | PHP %s',
                $env->getDistribution(),
                $env->getDistributionVersion() !== '' ? $env->getDistributionVersion() : 'unknown',
                $env->getBranch() !== '' ? $env->getBranch() : 'unknown',
                $env->getPhpVersion()
            ),
            sprintf(
                'Threat Feed: seq #%d | signature=%s | stale=%s',
                $feed->getSequenceNumber(),
                $feed->isSignatureValid() ? 'valid' : 'invalid',
                $feed->isStale() ? 'yes' : 'no'
            ),
            sprintf(
                'Summary: %d critical, %d important, %d mitigated (disabled module), %d posture FAIL',
                $summary['active_critical_count'],
                $summary['active_important_count'],
                $summary['mitigated_disabled_count'],
                $summary['posture_failures_count']
            ),
        ]);

        if ($coverageWarning !== null) {
            $lines[] = '';
            $lines[] = $coverageWarning;
        }

        if ($activeFindings !== []) {
            $lines[] = '';
            $lines[] = 'Active Exposures:';
            $groups = $this->groupTechnicalFindings($activeFindings);
            foreach ($groups as $group) {
                if (count($group) > 1) {
                    $lines[] = '- ' . $this->packageHeading($group);
                    foreach ($this->packageDetails($group) as $detail) {
                        $lines[] = '  ' . $detail;
                    }
                    continue;
                }

                $finding = $group[0];
                $cves = $finding->getCves() !== [] ? implode(', ', $finding->getCves()) : 'N/A';
                $flags = [];
                if ($finding->isActivelyExploited()) {
                    $flags[] = 'ACTIVELY EXPLOITED';
                }
                if ($finding->isCisaKev()) {
                    $flags[] = 'CISA KEV';
                }
                $flagText = $flags !== [] ? ' [' . implode(' | ', $flags) . ']' : '';

                $lines[] = sprintf(
                    '- #%d [%s] %s (%s): %s%s',
                    $finding->getSequenceOrder(),
                    strtoupper($finding->getSeverity()),
                    $finding->getAdvisoryId(),
                    $finding->getId(),
                    $finding->getTitle(),
                    $flagText
                );
                if ($finding->getDetectionSource() === 'branch-rule') {
                    $lines[] = '  Version match · Patch status unverified';
                }
                $lines[] = '  CVEs: ' . $cves;
                $lines[] = '  Components: ' . $this->describeComponents($finding);
                $lines[] = sprintf(
                    '  Remediation Status: %s | Sequence Order: %d | Exposure Days Observed Locally: %s',
                    $finding->getRemediationStatus(),
                    $finding->getSequenceOrder(),
                    $finding->getExposureDays() !== null ? (string) $finding->getExposureDays() : 'Unknown'
                );

                if (count($activeFindings) > self::INLINE_GUIDANCE_LIMIT) {
                    continue;
                }
                if ($finding->getMitigations() !== []) {
                    $lines[] = '  Verified Mitigations:';
                    foreach ($finding->getMitigations() as $mitigation) {
                        $lines[] = sprintf('    * [%s] %s', $mitigation['layer'], $mitigation['description']);
                    }
                }

                if ($finding->getIneffectiveWorkarounds() !== []) {
                    $lines[] = '  Ineffective Workarounds (DO NOT RELY ON THESE):';
                    foreach ($finding->getIneffectiveWorkarounds() as $workaround) {
                        $lines[] = '    * ' . $workaround;
                    }
                }

                if ($finding->isPostPatchHygieneRequired() && $finding->getPostPatchHygieneSteps() !== []) {
                    $lines[] = '  Post-Patch Hygiene Required:';
                    foreach ($finding->getPostPatchHygieneSteps() as $step) {
                        $lines[] = '    * ' . $step;
                    }
                }
            }
            if (count($groups) < count($activeFindings) || count($activeFindings) > self::INLINE_GUIDANCE_LIMIT) {
                $lines[] = '';
                $lines[] = self::FULL_REPORT_NOTICE;
            }
        }

        if ($postureAlerts !== []) {
            $lines[] = '';
            $lines[] = 'Defensive Posture Alerts (PCI-DSS 4.0):';
            foreach ($postureAlerts as $result) {
                $lines[] = sprintf(
                    '- [%s] %s (%s): %s',
                    strtoupper($result->getStatus()),
                    $result->getCheckId(),
                    $result->getPciReference(),
                    $result->getSummary()
                );
                if ($result->getRemediation() !== '') {
                    $lines[] = '  Guidance: ' . $result->getRemediation();
                }
            }
        }

        $lines[] = '';
        $lines[] = 'Note: LockSonar is strictly read-only. Coordinate remediation through your standard release workflow.';

        return implode("\n", $lines);
    }

    private function buildExecutivePlainText(
        ScanSnapshot $snapshot,
        string $eventType,
        string $storeLabel = '',
        string $storeUrl = ''
    ): string {
        $summary = $this->buildSummaryCounts($snapshot);
        $activeFindings = $this->getActiveFindings($snapshot);
        $postureAlerts = $this->getPostureAlerts($snapshot);
        $exploitedCount = $this->countActivelyExploited($activeFindings);
        $coverageWarning = $this->getCoverageWarning($snapshot);
        $status = $this->getReportStatus($snapshot);

        $lines = [
            'LockSonar Executive Security Brief',
            '==================================',
        ];
        $storeLine = $this->formatPlainStoreIdentity($storeLabel, $storeUrl);
        if ($storeLine !== '') {
            $lines[] = 'Store: ' . $storeLine;
        }
        $lines = array_merge($lines, [
            'Status: ' . $this->humanStatus($status),
            'Report Type: ' . $this->humanEventType($eventType),
            'Assessment Date (UTC): ' . $snapshot->getScannedAt(),
            '',
            'Business Risk Summary:',
            sprintf(
                '- Critical security exposures requiring urgent remediation: %d',
                $summary['active_critical_count']
            ),
            sprintf(
                '- Important security exposures requiring scheduled maintenance: %d',
                $summary['active_important_count']
            ),
            sprintf(
                '- Threats with confirmed active exploitation in the wild: %d',
                $exploitedCount
            ),
            sprintf(
                '- PCI-DSS 4.0 defensive posture controls needing attention: %d',
                count($postureAlerts)
            ),
        ]);

        if ($exploitedCount > 0) {
            $lines[] = '';
            $lines[] = 'Immediate Urgency: One or more active exposures are being actively exploited in the wild. '
                . 'This represents an elevated risk of storefront compromise, unauthorized admin access, '
                . 'or payment data exposure.';
        } elseif ($summary['active_critical_count'] > 0 || $status === ScanSnapshot::STATUS_CRITICAL_EXPOSURE) {
            $lines[] = '';
            $lines[] = 'High Priority: Critical security advisories remain unresolved. '
                . 'Escalate to your engineering or agency partner to prioritize vendor remediation.';
        } elseif ($summary['active_important_count'] > 0 || $postureAlerts !== []) {
            $lines[] = '';
            $lines[] = 'Maintenance Advisory: Important security updates or PCI-DSS defensive controls '
                . 'require review during your next planned maintenance window.';
        } elseif ($coverageWarning === null) {
            $lines[] = '';
            $lines[] = $status !== ScanSnapshot::STATUS_PROTECTED
                ? 'Maintenance Advisory: Review the assessment with your technical team.'
                : 'Posture Healthy: No active security exposures or critical compliance gaps were detected.';
        }

        if ($coverageWarning !== null) {
            $lines[] = '';
            $lines[] = $coverageWarning;
        }

        if ($activeFindings !== []) {
            $maxExposureDays = null;
            foreach ($activeFindings as $finding) {
                $days = $finding->getExposureDays();
                if ($days !== null && ($maxExposureDays === null || $days > $maxExposureDays)) {
                    $maxExposureDays = $days;
                }
            }
            $lines[] = sprintf(
                'Longest Locally Observed Active Exposure: %s.',
                $maxExposureDays !== null ? sprintf('%d day(s)', $maxExposureDays) : 'Unknown'
            );
        }

        $lines[] = '';
        $lines[] = 'Recommended Executive Action: Share this briefing with your technical lead or security partner '
            . 'to confirm remediation timelines and post-incident review requirements.';

        return implode("\n", $lines);
    }

    private function buildTechnicalHtml(
        ScanSnapshot $snapshot,
        string $eventType,
        string $storeLabel = '',
        string $storeUrl = ''
    ): string {
        $env = $snapshot->getEnvironment();
        $summary = $this->buildSummaryCounts($snapshot);
        $activeFindings = $this->getActiveFindings($snapshot);
        $postureAlerts = $this->getPostureAlerts($snapshot);
        $status = $this->getReportStatus($snapshot);
        $coverageWarning = $this->getCoverageWarning($snapshot);

        $chunks = [];
        $chunks[] = '<div style="font-family:Arial,Helvetica,sans-serif;max-width:720px;margin:0 auto;color:#111827;">';
        $chunks[] = '<div style="background-color:#0f172a;color:#f8fafc;padding:18px 22px;border-radius:8px 8px 0 0;">';
        $chunks[] = '<div style="font-size:12px;text-transform:uppercase;letter-spacing:0.06em;color:#94a3b8;">'
            . 'LockSonar Technical Alert &middot; ' . $this->escapeHtml($eventType) . '</div>';
        $chunks[] = '<h2 style="margin:6px 0 0;font-size:20px;">Status: '
            . '<span style="color:' . $this->statusColor($status) . ';">' . $this->escapeHtml($status) . '</span></h2>';
        $storeLine = $this->formatPlainStoreIdentity($storeLabel, $storeUrl);
        if ($storeLine !== '') {
            $chunks[] = '<div style="margin-top:6px;font-size:13px;color:#cbd5e1;">'
                . '<strong>Store:</strong> ' . $this->escapeHtml($storeLine) . '</div>';
        }
        $chunks[] = '</div>';

        $chunks[] = '<div style="border:1px solid #e5e7eb;border-top:none;padding:20px;border-radius:0 0 8px 8px;">';
        $chunks[] = '<p style="margin:0 0 12px;font-size:13px;color:#374151;">'
            . '<strong>Environment:</strong> ' . $this->escapeHtml($env->getDistribution()) . ' '
            . $this->escapeHtml($env->getDistributionVersion()) . ' (PHP ' . $this->escapeHtml($env->getPhpVersion()) . ')'
            . ' &middot; <strong>Scanned:</strong> ' . $this->escapeHtml($snapshot->getScannedAt()) . '</p>';

        $chunks[] = '<table style="width:100%;border-collapse:collapse;margin-bottom:16px;font-size:13px;"><tr>'
            . '<td style="padding:8px;border:1px solid #e5e7eb;"><strong>Critical:</strong> ' . $summary['active_critical_count'] . '</td>'
            . '<td style="padding:8px;border:1px solid #e5e7eb;"><strong>Important:</strong> ' . $summary['active_important_count'] . '</td>'
            . '<td style="padding:8px;border:1px solid #e5e7eb;"><strong>Mitigated:</strong> ' . $summary['mitigated_disabled_count'] . '</td>'
            . '<td style="padding:8px;border:1px solid #e5e7eb;"><strong>Posture Fail:</strong> ' . $summary['posture_failures_count'] . '</td>'
            . '</tr></table>';

        if ($coverageWarning !== null) {
            $chunks[] = '<p style="margin:0 0 12px;color:#92400e;">' . $this->escapeHtml($coverageWarning) . '</p>';
        }

        if ($activeFindings !== []) {
            $chunks[] = '<h3 style="margin:16px 0 8px;font-size:15px;">Active Exposures</h3>';
            $groups = $this->groupTechnicalFindings($activeFindings);
            foreach ($groups as $group) {
                if (count($group) > 1) {
                    $chunks[] = '<div style="border:1px solid #e5e7eb;padding:12px;margin-bottom:10px;">'
                        . '<strong>' . $this->escapeHtml($this->packageHeading($group)) . '</strong>';
                    foreach ($this->packageDetails($group) as $detail) {
                        $chunks[] = '<div>' . $this->escapeHtml($detail) . '</div>';
                    }
                    $chunks[] = '</div>';
                    continue;
                }

                $finding = $group[0];
                $cves = $finding->getCves() !== [] ? implode(', ', $finding->getCves()) : 'N/A';
                $badgeColor = strtoupper($finding->getSeverity()) === Finding::SEVERITY_CRITICAL ? '#dc2626' : '#d97706';
                $chunks[] = '<div style="border:1px solid #e5e7eb;border-left:4px solid ' . $badgeColor
                    . ';padding:12px;margin-bottom:10px;border-radius:4px;">';
                $chunks[] = '<div style="font-weight:bold;font-size:14px;">'
                    . '#' . $finding->getSequenceOrder() . ' [' . $this->escapeHtml(strtoupper($finding->getSeverity())) . '] '
                    . $this->escapeHtml($finding->getAdvisoryId()) . ' &mdash; ' . $this->escapeHtml($finding->getTitle())
                    . ($finding->getDetectionSource() === 'branch-rule' ? ' (Patch status unverified)' : '')
                    . ($finding->isActivelyExploited() ? ' <span style="color:#dc2626;">(ACTIVELY EXPLOITED)</span>' : '')
                    . ($finding->isCisaKev() ? ' (CISA KEV)' : '')
                    . '</div>';
                $chunks[] = '<div style="font-size:12px;color:#374151;margin-top:6px;">'
                    . '<strong>CVEs:</strong> ' . $this->escapeHtml($cves)
                    . ' | <strong>Components:</strong> ' . $this->escapeHtml($this->describeComponents($finding))
                    . ' | <strong>Remediation:</strong> ' . $this->escapeHtml($finding->getRemediationStatus())
                    . ' | <strong>Exposure Days Observed Locally:</strong> ' . ($finding->getExposureDays() ?? 'Unknown')
                    . '</div>';

                if (count($activeFindings) > self::INLINE_GUIDANCE_LIMIT) {
                    $chunks[] = '</div>';
                    continue;
                }
                if ($finding->getMitigations() !== []) {
                    $chunks[] = '<div style="font-size:12px;margin-top:6px;"><strong>Verified Mitigations:</strong><ul style="margin:4px 0 0 18px;padding:0;">';
                    foreach ($finding->getMitigations() as $mitigation) {
                        $chunks[] = '<li>[' . $this->escapeHtml($mitigation['layer']) . '] '
                            . $this->escapeHtml($mitigation['description']) . '</li>';
                    }
                    $chunks[] = '</ul></div>';
                }

                if ($finding->getIneffectiveWorkarounds() !== []) {
                    $chunks[] = '<div style="font-size:12px;margin-top:6px;color:#991b1b;">'
                        . '<strong>Ineffective Workarounds (False Mitigations):</strong><ul style="margin:4px 0 0 18px;padding:0;">';
                    foreach ($finding->getIneffectiveWorkarounds() as $workaround) {
                        $chunks[] = '<li>' . $this->escapeHtml($workaround) . '</li>';
                    }
                    $chunks[] = '</ul></div>';
                }

                $chunks[] = '</div>';
            }
            if (count($groups) < count($activeFindings) || count($activeFindings) > self::INLINE_GUIDANCE_LIMIT) {
                $chunks[] = '<p>' . self::FULL_REPORT_NOTICE . '</p>';
            }
        }

        if ($postureAlerts !== []) {
            $chunks[] = '<h3 style="margin:16px 0 8px;font-size:15px;">Defensive Posture Alerts (PCI-DSS 4.0)</h3>';
            $chunks[] = '<ul style="margin:0;padding-left:18px;font-size:13px;">';
            foreach ($postureAlerts as $result) {
                $chunks[] = '<li style="margin-bottom:6px;"><strong>[' . $this->escapeHtml(strtoupper($result->getStatus())) . '] '
                    . $this->escapeHtml($result->getCheckId()) . '</strong> (' . $this->escapeHtml($result->getPciReference()) . '): '
                    . $this->escapeHtml($result->getSummary()) . '</li>';
            }
            $chunks[] = '</ul>';
        }

        $chunks[] = '<p style="margin:16px 0 0;font-size:12px;color:#6b7280;">'
            . 'LockSonar passive security monitor &middot; Strictly read-only &middot; Deployment-agnostic advisory.</p>';
        $chunks[] = '</div></div>';

        return implode('', $chunks);
    }

    private function buildExecutiveHtml(
        ScanSnapshot $snapshot,
        string $eventType,
        string $storeLabel = '',
        string $storeUrl = ''
    ): string {
        $summary = $this->buildSummaryCounts($snapshot);
        $activeFindings = $this->getActiveFindings($snapshot);
        $postureAlerts = $this->getPostureAlerts($snapshot);
        $exploitedCount = $this->countActivelyExploited($activeFindings);
        $coverageWarning = $this->getCoverageWarning($snapshot);
        $status = $this->getReportStatus($snapshot);

        $chunks = [];
        $chunks[] = '<div style="font-family:Arial,Helvetica,sans-serif;max-width:640px;margin:0 auto;color:#111827;">';
        $chunks[] = '<div style="background-color:#0f172a;color:#f8fafc;padding:18px 22px;border-radius:8px 8px 0 0;">';
        $chunks[] = '<div style="font-size:12px;text-transform:uppercase;letter-spacing:0.06em;color:#94a3b8;">'
            . 'LockSonar Executive Brief &middot; ' . $this->escapeHtml($this->humanEventType($eventType)) . '</div>';
        $chunks[] = '<h2 style="margin:6px 0 0;font-size:20px;color:' . $this->statusColor($status) . ';">'
            . $this->escapeHtml($this->humanStatus($status)) . '</h2>';
        $storeLine = $this->formatPlainStoreIdentity($storeLabel, $storeUrl);
        if ($storeLine !== '') {
            $chunks[] = '<div style="margin-top:6px;font-size:13px;color:#cbd5e1;">'
                . '<strong>Store:</strong> ' . $this->escapeHtml($storeLine) . '</div>';
        }
        $chunks[] = '</div>';

        $chunks[] = '<div style="border:1px solid #e5e7eb;border-top:none;padding:20px;border-radius:0 0 8px 8px;">';
        $chunks[] = '<p style="margin:0 0 12px;font-size:14px;">'
            . 'Assessment Date (UTC): <strong>'
            . $this->escapeHtml($snapshot->getScannedAt()) . '</strong>.</p>';

        $chunks[] = '<ul style="margin:0 0 16px;padding-left:20px;font-size:14px;line-height:1.6;">';
        $chunks[] = '<li><strong>Critical active exposures:</strong> ' . $summary['active_critical_count'] . '</li>';
        $chunks[] = '<li><strong>Important active exposures:</strong> ' . $summary['active_important_count'] . '</li>';
        $chunks[] = '<li><strong>Confirmed active exploitation in the wild:</strong> ' . $exploitedCount . '</li>';
        $chunks[] = '<li><strong>PCI-DSS 4.0 defensive posture items needing review:</strong> ' . count($postureAlerts) . '</li>';
        $chunks[] = '</ul>';

        if ($exploitedCount > 0) {
            $chunks[] = '<div style="background-color:#fef2f2;border:1px solid #fecaca;color:#991b1b;padding:12px;border-radius:6px;font-size:13px;margin-bottom:14px;">'
                . '<strong>Immediate Business Risk:</strong> Active exploitation has been observed in the wild. '
                . 'Engage your engineering leadership immediately to schedule emergency remediation and incident hygiene review.</div>';
        } elseif ($summary['active_critical_count'] > 0 || $status === ScanSnapshot::STATUS_CRITICAL_EXPOSURE) {
            $chunks[] = '<div style="background-color:#fffbeb;border:1px solid #fde68a;color:#92400e;padding:12px;border-radius:6px;font-size:13px;margin-bottom:14px;">'
                . '<strong>Urgent Action Needed:</strong> Critical security vulnerabilities require prioritized scheduling with your technical team.</div>';
        } elseif ($coverageWarning === null && $status !== ScanSnapshot::STATUS_PROTECTED) {
            $chunks[] = '<p style="margin:0 0 14px;color:#92400e;">'
                . '<strong>Maintenance Advisory:</strong> Review the assessment with your technical team.</p>';
        } elseif ($coverageWarning === null) {
            $chunks[] = '<div style="background-color:#f0fdf4;border:1px solid #bbf7d0;color:#166534;padding:12px;border-radius:6px;font-size:13px;margin-bottom:14px;">'
                . '<strong>Status Update:</strong> Continue routine maintenance and compliance oversight with your technical team.</div>';
        }

        if ($coverageWarning !== null) {
            $chunks[] = '<p style="margin:0 0 14px;color:#92400e;">' . $this->escapeHtml($coverageWarning) . '</p>';
        }

        $chunks[] = '<p style="margin:0;font-size:12px;color:#6b7280;">'
            . 'This executive summary intentionally omits internal server paths and technical identifiers.</p>';
        $chunks[] = '</div></div>';

        return implode('', $chunks);
    }

    private function buildTechnicalTelegramHtml(
        ScanSnapshot $snapshot,
        string $eventType,
        string $storeLabel = '',
        string $storeUrl = ''
    ): string {
        $summary = $this->buildSummaryCounts($snapshot);
        $activeFindings = $this->getActiveFindings($snapshot);
        $postureAlerts = $this->getPostureAlerts($snapshot);
        $exploitedCount = count(array_filter($activeFindings, $this->isKnownExploited(...)));
        $env = $snapshot->getEnvironment();
        $coverageWarning = $this->getCoverageWarning($snapshot);

        $title = '<b>LOCKSONAR ' . $this->telegramText(strtoupper($this->humanEventType($eventType)), 48) . '</b>';
        $identityLine = $this->formatTelegramStoreIdentity($storeLabel, $storeUrl);

        $distLabel = $this->humanDistribution($env->getDistribution());
        $stackLabel = trim($distLabel . ' ' . $env->getDistributionVersion());

        $summaryLines = [
            '<blockquote><b>Status:</b> ' . $this->telegramText($this->humanStatus($this->getReportStatus($snapshot)), 48),
            '<b>Stack:</b> <code>' . $this->telegramText($stackLabel, 80)
                . '</code>  ·  PHP <code>' . $this->telegramText($env->getPhpVersion(), 24) . '</code>',
            sprintf(
                '<b>Critical:</b> %d  ·  <b>High/Important:</b> %d  ·  <b>Known exploited:</b> %d',
                $summary['active_critical_count'],
                $summary['active_important_count'],
                $exploitedCount
            ),
            sprintf(
                '<b>Total Active:</b> %d  ·  <b>Mitigated:</b> %d  ·  <b>Posture Fail:</b> %d</blockquote>',
                count($activeFindings),
                $summary['mitigated_disabled_count'],
                $summary['posture_failures_count']
            ),
        ];

        $header = $identityLine !== '' ? $title . "\n" . $identityLine : $title;
        $output = $header . "\n\n" . implode("\n", $summaryLines);
        if ($coverageWarning !== null) {
            $output .= "\n\n" . $this->escapeHtml($coverageWarning);
        }

        $tail = $this->buildTelegramPosture($postureAlerts) . "\n\n<i>" . self::FULL_REPORT_NOTICE . '</i>';
        $budget = self::TELEGRAM_MAX_LENGTH - $this->telegramLength($output . $tail);
        return $output . $this->buildTelegramFindings($activeFindings, $budget) . $tail;
    }

    /** @param list<Finding> $findings */
    private function buildTelegramFindings(array $findings, int $budget): string
    {
        $remaining = count($findings);
        $heading = $remaining > self::TELEGRAM_MAX_FINDINGS
            ? "\n\n<b>Top Priority Findings</b>"
            : "\n\n<b>Active Findings</b>";
        $section = '';
        $individuals = 0;
        foreach ($this->groupTechnicalFindings($findings) as $group) {
            $size = count($group);
            if ($size === 1 && $individuals >= self::TELEGRAM_MAX_FINDINGS) {
                continue;
            }

            $block = $size === 1 ? $this->formatTelegramFindingBlock($group[0]) : $this->formatTelegramPackage($group);
            $candidate = ($section !== '' ? $section : $heading) . "\n\n" . $block;
            $omission = $this->buildTelegramOmissionLine($remaining - $size, 'findings');
            if ($this->telegramLength($candidate . $omission) > $budget) {
                continue;
            }

            $section = $candidate;
            $remaining -= $size;
            $individuals += (int) ($size === 1);
        }

        return $section . $this->buildTelegramOmissionLine($remaining, 'findings');
    }

    /** @param non-empty-list<Finding> $group */
    private function formatTelegramPackage(array $group): string
    {
        $package = $this->truncateUtf8($this->sanitizeText(trim((string) $group[0]->getComposerPackage())), 100);
        $lines = ['<b>' . $this->escapeHtml($this->packageHeading($group, $package)) . '</b>'];
        foreach ($this->packageVersionLines($group) as $line) {
            $lines[] = $this->telegramText($line, 150);
        }
        $lines[] = $this->telegramText($this->packageAdvisories($group, 2), 140);
        return implode("\n", $lines);
    }

    /** @param list<PostureResult> $alerts */
    private function buildTelegramPosture(array $alerts): string
    {
        if ($alerts === []) {
            return '';
        }

        $section = "\n\n<b>Posture Alerts (PCI-DSS 4.0)</b>";
        $remaining = count($alerts);
        foreach (array_slice($alerts, 0, self::TELEGRAM_MAX_POSTURE_ALERTS) as $result) {
            $line = "\n• <code>" . $this->escapeHtml(strtoupper($result->getStatus())) . '</code>  '
                . '<code>' . $this->telegramText($result->getCheckId(), 48) . '</code> — '
                . $this->telegramText($result->getSummary(), 90);
            $omission = $this->buildTelegramOmissionLine($remaining - 1, 'posture alerts');
            if ($this->telegramLength($section . $line . $omission) > self::TELEGRAM_POSTURE_BUDGET) {
                break;
            }
            $section .= $line;
            $remaining--;
        }

        return $section . $this->buildTelegramOmissionLine($remaining, 'posture alerts');
    }

    private function formatTelegramFindingBlock(Finding $finding): string
    {
        $severity = strtoupper($finding->getSeverity());
        $exploitation = $this->exploitationLabel($finding);
        $badge = '<b>' . $this->telegramText($severity, 16)
            . ($exploitation !== '' ? ' · ' . $exploitation : '') . '</b>';

        $orderSuffix = $finding->getSequenceOrder() > 0
            ? sprintf('  (#%d)', $finding->getSequenceOrder())
            : '';

        $headerLine = $badge
            . '  <code>' . $this->telegramText($finding->getAdvisoryId(), 48) . '</code>'
            . $orderSuffix;

        $titleLine = $this->telegramText($finding->getTitle(), 105);

        $metaParts = [];
        if ($finding->getCves() !== []) {
            $metaParts[] = '<code>' . $this->telegramText(implode(', ', array_slice($finding->getCves(), 0, 2)), 64)
                . '</code>';
        }
        $components = trim($this->describeComponents($finding));
        if ($components !== '') {
            $metaParts[] = '<code>' . $this->telegramText($components, 105) . '</code>';
        }
        if ($finding->getDetectionSource() === 'branch-rule') {
            $metaParts[] = 'Patch status unverified';
        }

        $lines = [$headerLine, $titleLine];
        if ($metaParts !== []) {
            $lines[] = implode('  ·  ', $metaParts);
        }

        if ($finding->getMitigations() !== []) {
            $first = $finding->getMitigations()[0];
            $layer = $this->telegramText($first['layer'], 24);
            $desc = $this->telegramText($first['description'], 115);
            $lines[] = '<i>Mitigation (' . $layer . '):</i> ' . $desc;
        }

        return implode("\n", $lines);
    }

    private function buildExecutiveTelegramHtml(
        ScanSnapshot $snapshot,
        string $eventType,
        string $storeLabel = '',
        string $storeUrl = ''
    ): string {
        $summary = $this->buildSummaryCounts($snapshot);
        $activeFindings = $this->getActiveFindings($snapshot);
        $postureAlerts = $this->getPostureAlerts($snapshot);
        $exploitedCount = $this->countActivelyExploited($activeFindings);
        $coverageWarning = $this->getCoverageWarning($snapshot);
        $status = $this->getReportStatus($snapshot);

        $identityLine = $this->formatTelegramStoreIdentity($storeLabel, $storeUrl);

        $criticalLine = $exploitedCount > 0
            ? sprintf('Critical Exposures: <b>%d</b> (%d actively exploited)', $summary['active_critical_count'], $exploitedCount)
            : sprintf('Critical Exposures: <b>%d</b>', $summary['active_critical_count']);

        $lines = [
            '<b>LOCKSONAR EXECUTIVE BRIEF</b>',
        ];
        if ($identityLine !== '') {
            $lines[] = $identityLine;
        }
        $lines = array_merge($lines, [
            '',
            '<blockquote><b>Status:</b> ' . $this->telegramText($this->humanStatus($status), 48),
            'Report: ' . $this->telegramText($this->humanEventType($eventType), 48),
            $criticalLine,
            sprintf('High / Important: <b>%d</b>  ·  Total Active: <b>%d</b>', $summary['active_important_count'], count($activeFindings)),
            sprintf('PCI-DSS Posture Items: <b>%d</b></blockquote>', count($postureAlerts)),
        ]);

        if ($exploitedCount > 0) {
            $lines[] = '';
            $lines[] = '<b>Recommended Action</b>';
            $lines[] = 'Escalate immediately to your engineering partner to coordinate emergency remediation.';
        } elseif ($summary['active_critical_count'] > 0 || $status === ScanSnapshot::STATUS_CRITICAL_EXPOSURE) {
            $lines[] = '';
            $lines[] = '<b>Recommended Action</b>';
            $lines[] = 'Prioritize critical remediation with your technical team.';
        } elseif ($coverageWarning === null) {
            $lines[] = '';
            $lines[] = 'Review the assessment with your technical team.';
        }

        if ($coverageWarning !== null) {
            $lines[] = '';
            $lines[] = $this->escapeHtml($coverageWarning);
        }

        return implode("\n", $lines);
    }

    private function buildTelegramOmissionLine(int $omittedCount, string $entityLabel): string
    {
        return $omittedCount > 0
            ? sprintf("\n\n<i>+%d more %s — open LockSonar Dashboard for full details</i>", $omittedCount, $entityLabel)
            : '';
    }

    private function telegramLength(string $html): int
    {
        // Counting UTF-16 units before parsing also budgets for tags and expanded entities.
        return intdiv(strlen(mb_convert_encoding($html, 'UTF-16LE', 'UTF-8')), 2);
    }

    private function telegramText(string $text, int $maxChars): string
    {
        return $this->escapeHtml($this->truncateUtf8($this->sanitizeText($text), $maxChars));
    }

    private function truncateUtf8(string $text, int $maxChars): string
    {
        if (mb_strlen($text, 'UTF-8') <= $maxChars) {
            return $text;
        }

        return rtrim(mb_substr($text, 0, max($maxChars - 1, 1), 'UTF-8')) . '…';
    }

    /**
     * @return array{
     *     active_critical_count: int,
     *     active_important_count: int,
     *     mitigated_disabled_count: int,
     *     posture_failures_count: int
     * }
     */
    private function buildSummaryCounts(ScanSnapshot $snapshot): array
    {
        $critical = 0;
        $important = 0;
        $mitigated = 0;

        foreach ($snapshot->getFindings() as $finding) {
            $status = $finding->getStatus();
            if ($status === Finding::STATUS_MITIGATED_BY_DISABLED_MODULE) {
                $mitigated++;
                continue;
            }
            if ($status !== Finding::STATUS_ACTIVE_EXPOSURE) {
                continue;
            }

            $severity = strtoupper($finding->getSeverity());
            if ($severity === Finding::SEVERITY_CRITICAL) {
                $critical++;
            } elseif ($severity === Finding::SEVERITY_IMPORTANT || $severity === 'HIGH') {
                $important++;
            }
        }

        $postureFailures = 0;
        foreach ($snapshot->getPostureResults() as $result) {
            if (strtoupper($result->getStatus()) === PostureResult::STATUS_FAIL) {
                $postureFailures++;
            }
        }

        return [
            'active_critical_count' => $critical,
            'active_important_count' => $important,
            'mitigated_disabled_count' => $mitigated,
            'posture_failures_count' => $postureFailures,
        ];
    }

    /**
     * @return list<Finding>
     */
    private function getActiveFindings(ScanSnapshot $snapshot): array
    {
        $active = [];
        foreach ($snapshot->getFindings() as $finding) {
            if ($finding->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE) {
                $active[] = $finding;
            }
        }

        return $active;
    }

    /**
     * @param list<Finding> $findings
     * @return list<non-empty-list<Finding>>
     */
    private function groupTechnicalFindings(array $findings): array
    {
        usort($findings, fn (Finding $a, Finding $b): int => $this->findingPriority($a) <=> $this->findingPriority($b));

        $groups = [];
        foreach ($findings as $finding) {
            $package = $finding->getObservationDomain() === 'third_party' ? trim((string) $finding->getComposerPackage()) : '';
            if ($package === '') {
                $groups[] = [$finding];
                continue;
            }

            $groups['composer:' . strtolower($package)][] = $finding;
        }

        return array_values($groups);
    }

    private function findingPriority(Finding $finding): int
    {
        return ($this->isKnownExploited($finding) ? 0 : 2) + ($this->isCritical($finding) ? 0 : 1);
    }

    private function isCritical(Finding $finding): bool
    {
        return strtoupper($finding->getSeverity()) === Finding::SEVERITY_CRITICAL;
    }

    private function isKnownExploited(Finding $finding): bool
    {
        return $finding->isActivelyExploited() || $finding->isCisaKev();
    }

    private function exploitationLabel(Finding $finding): string
    {
        return match (true) {
            $finding->isActivelyExploited() => 'ACTIVELY EXPLOITED',
            $finding->isCisaKev() => 'CISA KEV',
            default => '',
        };
    }

    /** @param non-empty-list<Finding> $group */
    private function packageHeading(array $group, ?string $package = null): string
    {
        return sprintf(
            '%s — %d active findings (%d known exploited, %d critical)',
            $package ?? trim((string) $group[0]->getComposerPackage()),
            count($group),
            count(array_filter($group, $this->isKnownExploited(...))),
            count(array_filter($group, $this->isCritical(...)))
        );
    }

    /**
     * @param non-empty-list<Finding> $group
     * @return list<string>
     */
    private function packageVersionLines(array $group): array
    {
        $installed = [];
        $references = [];
        $withoutReference = 0;
        foreach ($group as $finding) {
            $version = trim((string) $finding->getInstalledVersion());
            if ($version !== '') {
                $installed[] = $version;
            }
            $reference = trim((string) $finding->getFixedVersion());
            if ($reference !== '') {
                $references[] = $reference;
            } else {
                $withoutReference++;
            }
        }

        sort($installed, SORT_NATURAL);
        sort($references, SORT_NATURAL);
        $referenceText = $references === [] ? 'none recorded' : implode(', ', array_unique($references));
        if ($references !== [] && $withoutReference > 0) {
            $referenceText .= sprintf(' (%d without a reference)', $withoutReference);
        }

        return [
            'Installed: ' . ($installed === [] ? 'unknown' : implode(', ', array_unique($installed))),
            'Fix references (per advisory): ' . $referenceText,
            ...($group[0]->isPlatformRequirement() ? ['Required by the platform. Check vendor guidance.'] : []),
        ];
    }

    /** @param non-empty-list<Finding> $group */
    private function packageAdvisories(array $group, int $limit): string
    {
        $references = [];
        foreach (array_slice($group, 0, $limit) as $finding) {
            $reference = $finding->getAdvisoryId();
            if ($finding->getId() !== $reference) {
                $reference .= ' (' . $finding->getId() . ')';
            }
            $flags = array_filter([
                $this->exploitationLabel($finding),
                $this->isCritical($finding) ? Finding::SEVERITY_CRITICAL : '',
            ]);
            $references[] = $reference . ($flags === [] ? '' : ' [' . implode(', ', $flags) . ']');
        }
        if (count($group) > count($references)) {
            $references[] = sprintf('+%d more', count($group) - count($references));
        }

        return 'Advisories: ' . implode(', ', $references);
    }

    /**
     * @param non-empty-list<Finding> $group
     * @return list<string>
     */
    private function packageDetails(array $group): array
    {
        return [...$this->packageVersionLines($group), $this->packageAdvisories($group, 3)];
    }

    /**
     * @return list<PostureResult>
     */
    private function getPostureAlerts(ScanSnapshot $snapshot): array
    {
        $alerts = [];
        foreach ($snapshot->getPostureResults() as $result) {
            $status = strtoupper($result->getStatus());
            if ($status === PostureResult::STATUS_FAIL || $status === PostureResult::STATUS_WARN) {
                $alerts[] = $result;
            }
        }

        return $alerts;
    }

    /**
     * @param list<Finding> $findings
     */
    private function countActivelyExploited(array $findings): int
    {
        $count = 0;
        foreach ($findings as $finding) {
            if ($finding->isActivelyExploited()) {
                $count++;
            }
        }

        return $count;
    }

    private function describeComponents(Finding $finding): string
    {
        $package = trim((string) $finding->getComposerPackage());
        if ($package !== '') {
            return $package . ' · ' . implode(' · ', $this->packageVersionLines([$finding]));
        }

        if ($finding->getAffectedModules() !== []) {
            return implode(', ', $finding->getAffectedModules());
        }

        return $finding->getTargetType();
    }

    private function normalizeProfile(string $profile): string
    {
        return strtolower(trim($profile)) === self::PROFILE_EXECUTIVE
            ? self::PROFILE_EXECUTIVE
            : self::PROFILE_TECHNICAL;
    }

    private function formatTelegramStoreIdentity(string $storeLabel, string $storeUrl): string
    {
        $parts = [];
        $cleanLabel = trim($this->sanitizeText($storeLabel));
        $cleanUrl = trim($this->sanitizeText($storeUrl));

        if ($cleanLabel !== '') {
            $parts[] = '<b>' . $this->escapeHtml($this->truncateUtf8($cleanLabel, 60)) . '</b>';
        }
        if ($cleanUrl !== '' && strcasecmp($cleanUrl, $cleanLabel) !== 0) {
            $parts[] = '<code>' . $this->escapeHtml($this->truncateUtf8($cleanUrl, 80)) . '</code>';
        }

        return implode('  ·  ', $parts);
    }

    private function formatPlainStoreIdentity(string $storeLabel, string $storeUrl): string
    {
        $cleanLabel = trim($this->sanitizeText($storeLabel));
        $cleanUrl = trim($this->sanitizeText($storeUrl));

        if ($cleanLabel !== '' && $cleanUrl !== '' && strcasecmp($cleanLabel, $cleanUrl) !== 0) {
            return $cleanLabel . ' (' . $cleanUrl . ')';
        }

        return $cleanLabel !== '' ? $cleanLabel : $cleanUrl;
    }

    private function humanDistribution(string $distribution): string
    {
        return match (strtolower(trim($distribution))) {
            'magento-open-source' => 'Magento Open Source',
            'adobe-commerce' => 'Adobe Commerce',
            'mage-os' => 'Mage-OS',
            default => $distribution,
        };
    }

    private function getReportStatus(ScanSnapshot $snapshot): string
    {
        $status = $snapshot->getOverallStatus();
        if ($status === ScanSnapshot::STATUS_PROTECTED && $this->getCoverageWarning($snapshot) !== null) {
            return ScanSnapshot::STATUS_MAINTENANCE_NEEDED;
        }

        return $status;
    }

    private function getCoverageWarning(ScanSnapshot $snapshot): ?string
    {
        return match ($snapshot->getCoverage()['status']) {
            'complete' => null,
            'partial' => 'Scan coverage is partial. Review the coverage gaps with your technical team.',
            default => 'Scan coverage is unknown. Review the assessment coverage with your technical team.',
        };
    }

    private function humanStatus(string $status): string
    {
        return match ($status) {
            ScanSnapshot::STATUS_CRITICAL_EXPOSURE => 'Critical Exposure Detected',
            ScanSnapshot::STATUS_MAINTENANCE_NEEDED => 'Maintenance Recommended',
            ScanSnapshot::STATUS_PROTECTED => 'Protected',
            default => $status,
        };
    }

    private function humanEventType(string $eventType): string
    {
        return match ($eventType) {
            AlertDeduplicator::EVENT_SECURITY_ALERT => 'Security Alert',
            AlertDeduplicator::EVENT_WEEKLY_REMINDER => 'Weekly Critical Reminder',
            AlertDeduplicator::EVENT_CRON_HEARTBEAT => 'Weekly Monitoring Heartbeat',
            DeliveryResult::EVENT_TEST_ALERT => 'Connectivity Test',
            default => $eventType,
        };
    }

    private function statusColor(string $status): string
    {
        return match ($status) {
            ScanSnapshot::STATUS_CRITICAL_EXPOSURE => '#f87171',
            ScanSnapshot::STATUS_MAINTENANCE_NEEDED => '#fbbf24',
            default => '#4ade80',
        };
    }

    private function escapeHtml(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}
