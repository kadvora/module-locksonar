<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Notifier;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\NotificationChannelInterface;

class MessageFormatter
{
    public const SCHEMA_VERSION = '1.0';
    public const PROFILE_TECHNICAL = NotificationChannelInterface::PROFILE_TECHNICAL;
    public const PROFILE_EXECUTIVE = NotificationChannelInterface::PROFILE_EXECUTIVE;

    private const TELEGRAM_MAX_LENGTH = 3900;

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
                $snapshot->getOverallStatus()
            ),
            DeliveryResult::EVENT_TEST_ALERT => sprintf('%sLockSonar Connectivity Test Alert', $prefix),
            default => $normalizedProfile === self::PROFILE_EXECUTIVE
                ? sprintf(
                    '%sLockSonar Security Advisory: %s (%d critical, %d important)',
                    $prefix,
                    $this->humanStatus($snapshot->getOverallStatus()),
                    $summary['active_critical_count'],
                    $summary['active_important_count']
                )
                : sprintf(
                    '%sLockSonar [%s] %d Critical / %d Important / %d Posture Fail',
                    $prefix,
                    $snapshot->getOverallStatus(),
                    $summary['active_critical_count'],
                    $summary['active_important_count'],
                    $summary['posture_failures_count']
                ),
        };

        return $this->sanitizeText(str_replace(["\r", "\n"], ' ', $subject));
    }

    public function formatPlainText(ScanSnapshot $snapshot, string $eventType, string $profile): string
    {
        $normalizedProfile = $this->normalizeProfile($profile);
        $text = $normalizedProfile === self::PROFILE_EXECUTIVE
            ? $this->buildExecutivePlainText($snapshot, $eventType)
            : $this->buildTechnicalPlainText($snapshot, $eventType);

        return $this->sanitizeText($text);
    }

    public function formatHtml(ScanSnapshot $snapshot, string $eventType, string $profile): string
    {
        $normalizedProfile = $this->normalizeProfile($profile);
        $html = $normalizedProfile === self::PROFILE_EXECUTIVE
            ? $this->buildExecutiveHtml($snapshot, $eventType)
            : $this->buildTechnicalHtml($snapshot, $eventType);

        return $this->sanitizeText($html);
    }

    public function formatTelegramHtml(ScanSnapshot $snapshot, string $eventType, string $profile): string
    {
        $normalizedProfile = $this->normalizeProfile($profile);
        return $normalizedProfile === self::PROFILE_EXECUTIVE
            ? $this->buildExecutiveTelegramHtml($snapshot, $eventType)
            : $this->buildTechnicalTelegramHtml($snapshot, $eventType);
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
     *         base_url_host: string,
     *         distribution: string,
     *         detected_version: string,
     *         php_version: string
     *     },
     *     summary: array{
     *         overall_status: string,
     *         active_critical_count: int,
     *         active_important_count: int,
     *         mitigated_disabled_count: int,
     *         posture_failures_count: int
     *     },
     *     active_findings: list<array{
     *         id: string,
     *         advisory_id: string,
     *         cves: list<string>,
     *         severity: string,
     *         actively_exploited: bool,
     *         remediation_status: string,
     *         sequence_order: int,
     *         exposure_days: int|null
     *     }>,
     *     posture_alerts: list<array{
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
        $env = $snapshot->getEnvironment();
        $summary = $this->buildSummaryCounts($snapshot);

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

        $generatedAt = $snapshot->getScannedAt() !== ''
            ? $snapshot->getScannedAt()
            : (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format(\DateTimeInterface::ATOM);

        return [
            'event_type' => $this->sanitizeText($eventType),
            'schema_version' => self::SCHEMA_VERSION,
            'generated_at' => $generatedAt,
            'recipient_profile' => $normalizedProfile,
            'store_context' => [
                'store_label' => $this->sanitizeText($storeLabel),
                'base_url_host' => $this->sanitizeText($baseUrlHost),
                'distribution' => $this->sanitizeText($env->getDistribution()),
                'detected_version' => $this->sanitizeText($env->getBaseVersion()),
                'php_version' => $this->sanitizeText($env->getPhpVersion()),
            ],
            'summary' => [
                'overall_status' => $snapshot->getOverallStatus(),
                'active_critical_count' => $summary['active_critical_count'],
                'active_important_count' => $summary['active_important_count'],
                'mitigated_disabled_count' => $summary['mitigated_disabled_count'],
                'posture_failures_count' => $summary['posture_failures_count'],
            ],
            'active_findings' => $activeFindings,
            'posture_alerts' => $postureAlerts,
        ];
    }

    public function formatTestPlainText(string $channelCode, string $storeLabel, string $baseUrlHost): string
    {
        $now = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format(\DateTimeInterface::ATOM);
        return $this->sanitizeText(implode("\n", [
            'LockSonar Notification Connectivity Test',
            '========================================',
            'Store: ' . $storeLabel . ' (' . $baseUrlHost . ')',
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
            . '<div style="background:#0f172a;color:#f8fafc;padding:16px 20px;border-radius:8px 8px 0 0;">'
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
        $now = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format(\DateTimeInterface::ATOM);
        return $this->sanitizeText(implode("\n", [
            '<b>LockSonar Connectivity Test</b>',
            'Store: <b>' . $this->escapeHtml($storeLabel) . '</b> (' . $this->escapeHtml($baseUrlHost) . ')',
            'Channel: <code>' . $this->escapeHtml($channelCode) . '</code>',
            'UTC: <code>' . $this->escapeHtml($now) . '</code>',
            'Status: Passive security alert delivery verified.',
        ]));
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
        return [
            'event_type' => DeliveryResult::EVENT_TEST_ALERT,
            'schema_version' => self::SCHEMA_VERSION,
            'generated_at' => $now,
            'recipient_profile' => $this->normalizeProfile($profile),
            'store_context' => [
                'store_label' => $this->sanitizeText($storeLabel),
                'base_url_host' => $this->sanitizeText($baseUrlHost),
                'distribution' => 'unknown',
                'detected_version' => '',
                'php_version' => PHP_VERSION,
            ],
            'summary' => [
                'overall_status' => ScanSnapshot::STATUS_PROTECTED,
                'active_critical_count' => 0,
                'active_important_count' => 0,
                'mitigated_disabled_count' => 0,
                'posture_failures_count' => 0,
            ],
            'active_findings' => [],
            'posture_alerts' => [],
        ];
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

    private function buildTechnicalPlainText(ScanSnapshot $snapshot, string $eventType): string
    {
        $env = $snapshot->getEnvironment();
        $feed = $snapshot->getFeed();
        $summary = $this->buildSummaryCounts($snapshot);
        $activeFindings = $this->getActiveFindings($snapshot);
        $postureAlerts = $this->getPostureAlerts($snapshot);

        $lines = [
            'LockSonar Technical Security Report',
            '===================================',
            'Event: ' . $eventType,
            'Overall Status: ' . $snapshot->getOverallStatus(),
            'Scanned At (UTC): ' . $snapshot->getScannedAt(),
            sprintf(
                'Environment: %s %s (branch %s) | PHP %s',
                $env->getDistribution(),
                $env->getBaseVersion() !== '' ? $env->getBaseVersion() : 'unknown',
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
        ];

        if ($eventType === AlertDeduplicator::EVENT_CRON_HEARTBEAT) {
            $lines[] = '';
            $lines[] = 'Cron Heartbeat: Scheduled LockSonar passive monitoring is active and healthy.';
        }

        if ($activeFindings !== []) {
            $lines[] = '';
            $lines[] = 'Active Exposures:';
            foreach ($activeFindings as $finding) {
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
                $lines[] = '  CVEs: ' . $cves;
                $lines[] = '  Components: ' . $this->describeComponents($finding);
                $lines[] = sprintf(
                    '  Remediation Status: %s | Sequence Order: %d | Exposure Days: %s',
                    $finding->getRemediationStatus(),
                    $finding->getSequenceOrder(),
                    $finding->getExposureDays() !== null ? (string) $finding->getExposureDays() : '0'
                );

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

    private function buildExecutivePlainText(ScanSnapshot $snapshot, string $eventType): string
    {
        $summary = $this->buildSummaryCounts($snapshot);
        $activeFindings = $this->getActiveFindings($snapshot);
        $postureAlerts = $this->getPostureAlerts($snapshot);
        $exploitedCount = $this->countActivelyExploited($activeFindings);

        $lines = [
            'LockSonar Executive Security Brief',
            '==================================',
            'Status: ' . $this->humanStatus($snapshot->getOverallStatus()),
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
        ];

        if ($eventType === AlertDeduplicator::EVENT_CRON_HEARTBEAT) {
            $lines[] = '';
            $lines[] = 'Monitoring Confirmation: Automated security monitoring is operating normally on schedule.';
        }

        if ($exploitedCount > 0) {
            $lines[] = '';
            $lines[] = 'Immediate Urgency: One or more active exposures are being actively exploited in the wild. '
                . 'This represents an elevated risk of storefront compromise, unauthorized admin access, '
                . 'or payment data exposure.';
        } elseif ($summary['active_critical_count'] > 0) {
            $lines[] = '';
            $lines[] = 'High Priority: Critical security advisories remain unresolved. '
                . 'Escalate to your engineering or agency partner to prioritize vendor remediation.';
        } elseif ($summary['active_important_count'] > 0 || $postureAlerts !== []) {
            $lines[] = '';
            $lines[] = 'Maintenance Advisory: Important security updates or PCI-DSS defensive controls '
                . 'require review during your next planned maintenance window.';
        } else {
            $lines[] = '';
            $lines[] = 'Posture Healthy: No active security exposures or critical compliance gaps were detected.';
        }

        if ($activeFindings !== []) {
            $maxExposureDays = 0;
            foreach ($activeFindings as $finding) {
                $days = $finding->getExposureDays() ?? 0;
                if ($days > $maxExposureDays) {
                    $maxExposureDays = $days;
                }
            }
            $lines[] = sprintf(
                'Longest Active Exposure Window: %d day(s).',
                $maxExposureDays
            );
        }

        $lines[] = '';
        $lines[] = 'Recommended Executive Action: Share this briefing with your technical lead or security partner '
            . 'to confirm remediation timelines and post-incident review requirements.';

        return implode("\n", $lines);
    }

    private function buildTechnicalHtml(ScanSnapshot $snapshot, string $eventType): string
    {
        $env = $snapshot->getEnvironment();
        $summary = $this->buildSummaryCounts($snapshot);
        $activeFindings = $this->getActiveFindings($snapshot);
        $postureAlerts = $this->getPostureAlerts($snapshot);
        $statusColor = $this->statusColor($snapshot->getOverallStatus());

        $chunks = [];
        $chunks[] = '<div style="font-family:Arial,Helvetica,sans-serif;max-width:720px;margin:0 auto;color:#111827;">';
        $chunks[] = '<div style="background:#0f172a;color:#f8fafc;padding:18px 22px;border-radius:8px 8px 0 0;">';
        $chunks[] = '<div style="font-size:12px;text-transform:uppercase;letter-spacing:0.06em;color:#94a3b8;">'
            . 'LockSonar Technical Alert &middot; ' . $this->escapeHtml($eventType) . '</div>';
        $chunks[] = '<h2 style="margin:6px 0 0;font-size:20px;">Status: '
            . '<span style="color:' . $statusColor . ';">' . $this->escapeHtml($snapshot->getOverallStatus()) . '</span></h2>';
        $chunks[] = '</div>';

        $chunks[] = '<div style="border:1px solid #e5e7eb;border-top:none;padding:20px;border-radius:0 0 8px 8px;">';
        $chunks[] = '<p style="margin:0 0 12px;font-size:13px;color:#374151;">'
            . '<strong>Environment:</strong> ' . $this->escapeHtml($env->getDistribution()) . ' '
            . $this->escapeHtml($env->getBaseVersion()) . ' (PHP ' . $this->escapeHtml($env->getPhpVersion()) . ')'
            . ' &middot; <strong>Scanned:</strong> ' . $this->escapeHtml($snapshot->getScannedAt()) . '</p>';

        $chunks[] = '<table style="width:100%;border-collapse:collapse;margin-bottom:16px;font-size:13px;"><tr>'
            . '<td style="padding:8px;border:1px solid #e5e7eb;"><strong>Critical:</strong> ' . $summary['active_critical_count'] . '</td>'
            . '<td style="padding:8px;border:1px solid #e5e7eb;"><strong>Important:</strong> ' . $summary['active_important_count'] . '</td>'
            . '<td style="padding:8px;border:1px solid #e5e7eb;"><strong>Mitigated:</strong> ' . $summary['mitigated_disabled_count'] . '</td>'
            . '<td style="padding:8px;border:1px solid #e5e7eb;"><strong>Posture Fail:</strong> ' . $summary['posture_failures_count'] . '</td>'
            . '</tr></table>';

        if ($activeFindings !== []) {
            $chunks[] = '<h3 style="margin:16px 0 8px;font-size:15px;">Active Exposures</h3>';
            foreach ($activeFindings as $finding) {
                $cves = $finding->getCves() !== [] ? implode(', ', $finding->getCves()) : 'N/A';
                $badgeColor = strtoupper($finding->getSeverity()) === Finding::SEVERITY_CRITICAL ? '#dc2626' : '#d97706';
                $chunks[] = '<div style="border:1px solid #e5e7eb;border-left:4px solid ' . $badgeColor
                    . ';padding:12px;margin-bottom:10px;border-radius:4px;">';
                $chunks[] = '<div style="font-weight:bold;font-size:14px;">'
                    . '#' . $finding->getSequenceOrder() . ' [' . $this->escapeHtml(strtoupper($finding->getSeverity())) . '] '
                    . $this->escapeHtml($finding->getAdvisoryId()) . ' &mdash; ' . $this->escapeHtml($finding->getTitle())
                    . ($finding->isActivelyExploited() ? ' <span style="color:#dc2626;">(ACTIVELY EXPLOITED)</span>' : '')
                    . '</div>';
                $chunks[] = '<div style="font-size:12px;color:#374151;margin-top:6px;">'
                    . '<strong>CVEs:</strong> ' . $this->escapeHtml($cves)
                    . ' | <strong>Components:</strong> ' . $this->escapeHtml($this->describeComponents($finding))
                    . ' | <strong>Remediation:</strong> ' . $this->escapeHtml($finding->getRemediationStatus())
                    . ' | <strong>Exposure Days:</strong> ' . (string) ($finding->getExposureDays() ?? 0)
                    . '</div>';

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

    private function buildExecutiveHtml(ScanSnapshot $snapshot, string $eventType): string
    {
        $summary = $this->buildSummaryCounts($snapshot);
        $activeFindings = $this->getActiveFindings($snapshot);
        $postureAlerts = $this->getPostureAlerts($snapshot);
        $exploitedCount = $this->countActivelyExploited($activeFindings);
        $statusColor = $this->statusColor($snapshot->getOverallStatus());

        $chunks = [];
        $chunks[] = '<div style="font-family:Arial,Helvetica,sans-serif;max-width:640px;margin:0 auto;color:#111827;">';
        $chunks[] = '<div style="background:#0f172a;color:#f8fafc;padding:18px 22px;border-radius:8px 8px 0 0;">';
        $chunks[] = '<div style="font-size:12px;text-transform:uppercase;letter-spacing:0.06em;color:#94a3b8;">'
            . 'LockSonar Executive Brief &middot; ' . $this->escapeHtml($this->humanEventType($eventType)) . '</div>';
        $chunks[] = '<h2 style="margin:6px 0 0;font-size:20px;color:' . $statusColor . ';">'
            . $this->escapeHtml($this->humanStatus($snapshot->getOverallStatus())) . '</h2>';
        $chunks[] = '</div>';

        $chunks[] = '<div style="border:1px solid #e5e7eb;border-top:none;padding:20px;border-radius:0 0 8px 8px;">';
        $chunks[] = '<p style="margin:0 0 12px;font-size:14px;">'
            . 'Automated passive security monitoring completed at <strong>'
            . $this->escapeHtml($snapshot->getScannedAt()) . '</strong>.</p>';

        $chunks[] = '<ul style="margin:0 0 16px;padding-left:20px;font-size:14px;line-height:1.6;">';
        $chunks[] = '<li><strong>Critical active exposures:</strong> ' . $summary['active_critical_count'] . '</li>';
        $chunks[] = '<li><strong>Important active exposures:</strong> ' . $summary['active_important_count'] . '</li>';
        $chunks[] = '<li><strong>Confirmed active exploitation in the wild:</strong> ' . $exploitedCount . '</li>';
        $chunks[] = '<li><strong>PCI-DSS 4.0 defensive posture items needing review:</strong> ' . count($postureAlerts) . '</li>';
        $chunks[] = '</ul>';

        if ($exploitedCount > 0) {
            $chunks[] = '<div style="background:#fef2f2;border:1px solid #fecaca;color:#991b1b;padding:12px;border-radius:6px;font-size:13px;margin-bottom:14px;">'
                . '<strong>Immediate Business Risk:</strong> Active exploitation has been observed in the wild. '
                . 'Engage your engineering leadership immediately to schedule emergency remediation and incident hygiene review.</div>';
        } elseif ($summary['active_critical_count'] > 0) {
            $chunks[] = '<div style="background:#fffbeb;border:1px solid #fde68a;color:#92400e;padding:12px;border-radius:6px;font-size:13px;margin-bottom:14px;">'
                . '<strong>Urgent Action Needed:</strong> Critical security vulnerabilities require prioritized scheduling with your technical team.</div>';
        } else {
            $chunks[] = '<div style="background:#f0fdf4;border:1px solid #bbf7d0;color:#166534;padding:12px;border-radius:6px;font-size:13px;margin-bottom:14px;">'
                . '<strong>Status Update:</strong> Continue routine maintenance and compliance oversight with your technical team.</div>';
        }

        $chunks[] = '<p style="margin:0;font-size:12px;color:#6b7280;">'
            . 'This executive summary intentionally omits internal server paths and technical identifiers.</p>';
        $chunks[] = '</div></div>';

        return implode('', $chunks);
    }

    private function buildTechnicalTelegramHtml(ScanSnapshot $snapshot, string $eventType): string
    {
        $summary = $this->buildSummaryCounts($snapshot);
        $activeFindings = $this->getActiveFindings($snapshot);
        $postureAlerts = $this->getPostureAlerts($snapshot);
        $env = $snapshot->getEnvironment();

        $headerLines = [
            '<b>LockSonar Security Alert</b> (<code>' . $this->escapeHtml($this->sanitizeText($eventType)) . '</code>)',
            'Status: <b>' . $this->escapeHtml($snapshot->getOverallStatus()) . '</b>',
            'Stack: <code>' . $this->escapeHtml($this->truncateUtf8($this->sanitizeText($env->getDistribution() . ' ' . $env->getBaseVersion()), 120))
                . '</code> | PHP <code>' . $this->escapeHtml($this->truncateUtf8($env->getPhpVersion(), 32)) . '</code>',
            sprintf(
                'Critical: <b>%d</b> | Important: <b>%d</b> | Mitigated: <b>%d</b> | Posture Fail: <b>%d</b>',
                $summary['active_critical_count'],
                $summary['active_important_count'],
                $summary['mitigated_disabled_count'],
                $summary['posture_failures_count']
            ),
        ];

        $output = implode("\n", $headerLines);
        $omittedFindings = 0;

        if ($activeFindings !== []) {
            $sectionHeader = "\n\n<b>Active Findings</b>";
            $totalFindings = count($activeFindings);
            $includedFindings = 0;
            $output .= $sectionHeader;

            foreach ($activeFindings as $idx => $finding) {
                $cves = $finding->getCves() !== []
                    ? $this->truncateUtf8($this->sanitizeText(implode(', ', $finding->getCves())), 140)
                    : 'N/A';
                $exploitTag = $finding->isActivelyExploited() ? ' <b>[ACTIVELY EXPLOITED]</b>' : '';
                $blockLines = [
                    sprintf(
                        '• #%d [<b>%s</b>] <code>%s</code> — %s%s',
                        $finding->getSequenceOrder(),
                        $this->escapeHtml(strtoupper($finding->getSeverity())),
                        $this->escapeHtml($this->truncateUtf8($this->sanitizeText($finding->getAdvisoryId()), 64)),
                        $this->escapeHtml($this->truncateUtf8($this->sanitizeText($finding->getTitle()), 180)),
                        $exploitTag
                    ),
                    '  CVEs: <code>' . $this->escapeHtml($cves) . '</code> | Component: <code>'
                        . $this->escapeHtml($this->truncateUtf8($this->sanitizeText($this->describeComponents($finding)), 120)) . '</code>',
                ];

                if ($finding->getMitigations() !== []) {
                    $first = $finding->getMitigations()[0];
                    $blockLines[] = '  Mitigation [' . $this->escapeHtml($this->truncateUtf8($first['layer'], 32)) . ']: '
                        . $this->escapeHtml($this->truncateUtf8($this->sanitizeText($first['description']), 180));
                }
                if ($finding->getIneffectiveWorkarounds() !== []) {
                    $blockLines[] = '  Ineffective workaround: <i>'
                        . $this->escapeHtml($this->truncateUtf8($this->sanitizeText($finding->getIneffectiveWorkarounds()[0]), 180)) . '</i>';
                }

                $blockText = "\n" . implode("\n", $blockLines);
                $remainingAfterThis = $totalFindings - ($idx + 1);
                $reservedFooter = $remainingAfterThis > 0
                    ? "\n" . $this->buildTelegramOmissionLine($remainingAfterThis, 'findings')
                    : '';

                if (mb_strlen($output . $blockText . $reservedFooter, 'UTF-8') <= self::TELEGRAM_MAX_LENGTH) {
                    $output .= $blockText;
                    $includedFindings++;
                } else {
                    $omittedFindings = $totalFindings - $includedFindings;
                    $notice = "\n" . $this->buildTelegramOmissionLine($omittedFindings, 'findings');
                    if (mb_strlen($output . $notice, 'UTF-8') <= self::TELEGRAM_MAX_LENGTH) {
                        $output .= $notice;
                    }
                    break;
                }
            }
        }

        if ($omittedFindings === 0 && $postureAlerts !== []) {
            $postureHeader = "\n\n<b>Posture Alerts</b>";
            $totalPosture = count($postureAlerts);
            $includedPosture = 0;

            if (mb_strlen($output . $postureHeader, 'UTF-8') <= self::TELEGRAM_MAX_LENGTH) {
                $candidateOutput = $output . $postureHeader;
                foreach ($postureAlerts as $idx => $result) {
                    $line = "\n" . sprintf(
                        '• [<b>%s</b>] <code>%s</code>: %s',
                        $this->escapeHtml(strtoupper($result->getStatus())),
                        $this->escapeHtml($this->truncateUtf8($this->sanitizeText($result->getCheckId()), 64)),
                        $this->escapeHtml($this->truncateUtf8($this->sanitizeText($result->getSummary()), 180))
                    );
                    $remainingAfterThis = $totalPosture - ($idx + 1);
                    $reservedFooter = $remainingAfterThis > 0
                        ? "\n" . $this->buildTelegramOmissionLine($remainingAfterThis, 'posture alerts')
                        : '';

                    if (mb_strlen($candidateOutput . $line . $reservedFooter, 'UTF-8') <= self::TELEGRAM_MAX_LENGTH) {
                        $candidateOutput .= $line;
                        $includedPosture++;
                    } else {
                        $omittedPosture = $totalPosture - $includedPosture;
                        $notice = "\n" . $this->buildTelegramOmissionLine($omittedPosture, 'posture alerts');
                        if (mb_strlen($candidateOutput . $notice, 'UTF-8') <= self::TELEGRAM_MAX_LENGTH) {
                            $candidateOutput .= $notice;
                        }
                        break;
                    }
                }
                if ($includedPosture > 0) {
                    $output = $candidateOutput;
                }
            }
        }

        return $output;
    }

    private function buildExecutiveTelegramHtml(ScanSnapshot $snapshot, string $eventType): string
    {
        $summary = $this->buildSummaryCounts($snapshot);
        $activeFindings = $this->getActiveFindings($snapshot);
        $postureAlerts = $this->getPostureAlerts($snapshot);
        $exploitedCount = $this->countActivelyExploited($activeFindings);

        $lines = [
            '<b>LockSonar Executive Brief</b> (' . $this->escapeHtml($this->sanitizeText($this->humanEventType($eventType))) . ')',
            'Store Risk Status: <b>' . $this->escapeHtml($this->humanStatus($snapshot->getOverallStatus())) . '</b>',
            sprintf('Critical Exposures: <b>%d</b> | Important: <b>%d</b>', $summary['active_critical_count'], $summary['active_important_count']),
            sprintf('Active Exploitation in the Wild: <b>%d</b>', $exploitedCount),
            sprintf('PCI-DSS Posture Items to Review: <b>%d</b>', count($postureAlerts)),
        ];

        if ($exploitedCount > 0) {
            $lines[] = '';
            $lines[] = '<b>Action Required:</b> Escalate immediately to your engineering partner to coordinate emergency remediation.';
        } elseif ($summary['active_critical_count'] > 0) {
            $lines[] = '';
            $lines[] = '<b>Action Required:</b> Prioritize critical remediation with your technical team.';
        } else {
            $lines[] = '';
            $lines[] = 'Automated passive monitoring is active. Review with your technical team during planned maintenance.';
        }

        $assembled = '';
        foreach ($lines as $line) {
            $candidate = $assembled === '' ? $line : $assembled . "\n" . $line;
            if (mb_strlen($candidate, 'UTF-8') > self::TELEGRAM_MAX_LENGTH) {
                break;
            }
            $assembled = $candidate;
        }

        return $assembled;
    }

    private function buildTelegramOmissionLine(int $omittedCount, string $entityLabel): string
    {
        return sprintf(
            '... (+%d more %s; open LockSonar Dashboard for full details)',
            $omittedCount,
            $entityLabel
        );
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
        if ($finding->getComposerPackage() !== null && $finding->getComposerPackage() !== '') {
            $pkg = $finding->getComposerPackage();
            $installed = $finding->getInstalledVersion();
            $fixed = $finding->getFixedVersion();
            if ($installed !== null && $fixed !== null) {
                return sprintf('%s (%s -> %s)', $pkg, $installed, $fixed);
            }
            if ($installed !== null) {
                return sprintf('%s (%s)', $pkg, $installed);
            }
            return $pkg;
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
