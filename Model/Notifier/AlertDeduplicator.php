<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Notifier;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\StateStorageInterface;

class AlertDeduplicator
{
    public const EVENT_SECURITY_ALERT = 'security_alert';
    public const EVENT_WEEKLY_REMINDER = 'weekly_reminder';
    public const EVENT_CRON_HEARTBEAT = 'cron_heartbeat';
    public const EVENT_NONE = 'none';

    public const WEEKLY_INTERVAL_SECONDS = 604800; // 7 days

    private const SEVERITY_WEIGHT = [
        Finding::SEVERITY_CRITICAL => 5,
        'HIGH' => 4,
        Finding::SEVERITY_IMPORTANT => 3,
        Finding::SEVERITY_MODERATE => 2,
        'MEDIUM' => 2,
        Finding::SEVERITY_LOW => 1,
    ];

    public function __construct(
        private readonly StateStorageInterface $stateStorage,
        private readonly NotifierConfigProvider $configProvider
    ) {
    }

    /**
     * Compute a deterministic SHA-256 fingerprint of actionable findings (filtered by min_severity)
     * and non-passing posture results (FAIL/WARN including privileged account drift counters).
     */
    public function computeStateHash(ScanSnapshot $snapshot, ?string $minSeverity = null): string
    {
        $threshold = $minSeverity !== null
            ? strtoupper(trim($minSeverity))
            : $this->configProvider->getMinSeverity();

        $normalizedFindings = [];
        foreach ($this->filterActionableFindings($snapshot, $threshold) as $finding) {
            $normalizedFindings[] = [
                'id' => $finding->getId(),
                'severity' => strtoupper($finding->getSeverity()),
                'actively_exploited' => $finding->isActivelyExploited(),
                'remediation_status' => $finding->getRemediationStatus(),
            ];
        }

        usort(
            $normalizedFindings,
            static fn (array $a, array $b): int => strcmp((string) $a['id'], (string) $b['id'])
        );

        $normalizedPosture = [];
        foreach ($this->filterPostureAlerts($snapshot) as $result) {
            $entry = [
                'check_id' => $result->getCheckId(),
                'status' => strtoupper($result->getStatus()),
            ];

            $drift = $this->extractPrivilegedDrift($result);
            if ($drift !== null) {
                $entry['privileged_drift'] = $drift;
            }

            $normalizedPosture[] = $entry;
        }

        usort(
            $normalizedPosture,
            static fn (array $a, array $b): int => strcmp((string) $a['check_id'], (string) $b['check_id'])
        );

        $encoded = json_encode(
            [
                'findings' => $normalizedFindings,
                'posture' => $normalizedPosture,
            ],
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );

        return hash('sha256', $encoded);
    }

    /**
     * Check whether any previously seen active finding escalated from actively_exploited=false to true.
     */
    public function hasEscalatedToActivelyExploited(ScanSnapshot $snapshot): bool
    {
        $state = $this->stateStorage->getAlertState();
        $seenMap = is_array($state['seen_exploited_map'] ?? null) ? $state['seen_exploited_map'] : [];

        foreach ($snapshot->getFindings() as $finding) {
            if ($finding->getStatus() !== Finding::STATUS_ACTIVE_EXPOSURE) {
                continue;
            }

            $findingId = $finding->getId();
            if (array_key_exists($findingId, $seenMap)
                && $seenMap[$findingId] === false
                && $finding->isActivelyExploited()
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Determine which notification event should be dispatched for the given snapshot.
     */
    public function determineEvent(ScanSnapshot $snapshot, ?\DateTimeImmutable $now = null): string
    {
        $nowUtc = ($now ?? new \DateTimeImmutable('now', new \DateTimeZone('UTC')))
            ->setTimezone(new \DateTimeZone('UTC'));

        $state = $this->stateStorage->getAlertState();
        $lastHash = is_string($state['last_hash'] ?? null) && $state['last_hash'] !== ''
            ? $state['last_hash']
            : null;

        if ($this->hasEscalatedToActivelyExploited($snapshot)) {
            return self::EVENT_SECURITY_ALERT;
        }

        $minSeverity = $this->configProvider->getMinSeverity();
        $actionableFindings = $this->filterActionableFindings($snapshot, $minSeverity);
        $postureAlerts = $this->filterPostureAlerts($snapshot);
        $hasActionableIssues = $actionableFindings !== [] || $postureAlerts !== [];

        if ($hasActionableIssues) {
            $currentHash = $this->computeStateHash($snapshot, $minSeverity);
            if ($currentHash !== $lastHash) {
                return self::EVENT_SECURITY_ALERT;
            }
        }

        if ($this->configProvider->isWeeklyCriticalReminderEnabled() && $this->hasActiveCriticalFindings($snapshot)) {
            $lastAlertAt = $this->parseTimestamp($state['last_alert_at'] ?? null);
            if ($lastAlertAt === null || $this->isIntervalElapsed($lastAlertAt, $nowUtc, self::WEEKLY_INTERVAL_SECONDS)) {
                return self::EVENT_WEEKLY_REMINDER;
            }
        }

        if ($this->configProvider->isHeartbeatEnabled()) {
            $lastHeartbeatAt = $this->parseTimestamp($state['last_heartbeat_at'] ?? null);
            if ($lastHeartbeatAt === null
                || $this->isIntervalElapsed($lastHeartbeatAt, $nowUtc, self::WEEKLY_INTERVAL_SECONDS)
            ) {
                return self::EVENT_CRON_HEARTBEAT;
            }
        }

        return self::EVENT_NONE;
    }

    /**
     * Persist deduplication state after an event has been successfully delivered.
     */
    public function recordEvent(ScanSnapshot $snapshot, string $eventType, ?\DateTimeImmutable $now = null): void
    {
        if ($eventType === self::EVENT_NONE) {
            $this->syncResolvedState($snapshot);
            return;
        }

        $nowUtc = ($now ?? new \DateTimeImmutable('now', new \DateTimeZone('UTC')))
            ->setTimezone(new \DateTimeZone('UTC'));
        $nowIso = $nowUtc->format(\DateTimeInterface::ATOM);

        $state = $this->stateStorage->getAlertState();
        $minSeverity = $this->configProvider->getMinSeverity();
        $hasActionableIssues = $this->filterActionableFindings($snapshot, $minSeverity) !== []
            || $this->filterPostureAlerts($snapshot) !== [];

        $state['last_hash'] = $hasActionableIssues ? $this->computeStateHash($snapshot, $minSeverity) : null;
        $state['seen_exploited_map'] = $this->buildSeenExploitedMap($snapshot);
        $state['last_event_type'] = $eventType;

        if ($eventType === self::EVENT_SECURITY_ALERT || $eventType === self::EVENT_WEEKLY_REMINDER) {
            $state['last_alert_at'] = $nowIso;
        }

        if ($eventType === self::EVENT_CRON_HEARTBEAT) {
            $state['last_heartbeat_at'] = $nowIso;
        }

        $this->stateStorage->saveAlertState($state);
    }

    /**
     * When all previously alerted issues are resolved, clear last_hash and seen_exploited_map
     * so future regressions will trigger a fresh security_alert.
     */
    public function syncResolvedState(ScanSnapshot $snapshot): void
    {
        $minSeverity = $this->configProvider->getMinSeverity();
        $hasActionableIssues = $this->filterActionableFindings($snapshot, $minSeverity) !== []
            || $this->filterPostureAlerts($snapshot) !== [];

        if ($hasActionableIssues) {
            return;
        }

        $state = $this->stateStorage->getAlertState();
        $hadHash = is_string($state['last_hash'] ?? null) && $state['last_hash'] !== '';
        $hadSeenMap = is_array($state['seen_exploited_map'] ?? null) && $state['seen_exploited_map'] !== [];

        if (!$hadHash && !$hadSeenMap) {
            return;
        }

        $state['last_hash'] = null;
        $state['seen_exploited_map'] = [];
        $this->stateStorage->saveAlertState($state);
    }

    /**
     * @return list<Finding>
     */
    public function filterActionableFindings(ScanSnapshot $snapshot, ?string $minSeverity = null): array
    {
        $threshold = $minSeverity !== null
            ? strtoupper(trim($minSeverity))
            : $this->configProvider->getMinSeverity();
        $minWeight = $this->severityWeight($threshold);

        $filtered = [];
        foreach ($snapshot->getFindings() as $finding) {
            if ($finding->getStatus() !== Finding::STATUS_ACTIVE_EXPOSURE) {
                continue;
            }

            if ($this->severityWeight($finding->getSeverity()) >= $minWeight) {
                $filtered[] = $finding;
            }
        }

        return $filtered;
    }

    /**
     * @return list<PostureResult>
     */
    public function filterPostureAlerts(ScanSnapshot $snapshot): array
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

    private function hasActiveCriticalFindings(ScanSnapshot $snapshot): bool
    {
        foreach ($snapshot->getFindings() as $finding) {
            if ($finding->getStatus() !== Finding::STATUS_ACTIVE_EXPOSURE) {
                continue;
            }
            if (strtoupper($finding->getSeverity()) === Finding::SEVERITY_CRITICAL || $finding->isActivelyExploited()) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<string, bool>
     */
    private function buildSeenExploitedMap(ScanSnapshot $snapshot): array
    {
        $map = [];
        foreach ($snapshot->getFindings() as $finding) {
            if ($finding->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE) {
                $map[$finding->getId()] = $finding->isActivelyExploited();
            }
        }

        ksort($map);
        return $map;
    }

    /**
     * @return array<string, int>|null
     */
    private function extractPrivilegedDrift(PostureResult $result): ?array
    {
        $metadata = $result->getMetadata();
        if ($result->getCheckId() !== 'privileged_accounts_metadata'
            && !array_key_exists('admin_count', $metadata)
            && !array_key_exists('wildcard_integration_count', $metadata)
        ) {
            return null;
        }

        return [
            'admin_count' => (int) ($metadata['admin_count'] ?? 0),
            'baseline_admin_count' => (int) ($metadata['baseline_admin_count'] ?? 0),
            'wildcard_integration_count' => (int) ($metadata['wildcard_integration_count'] ?? 0),
            'baseline_wildcard_integration_count' => (int) ($metadata['baseline_wildcard_integration_count'] ?? 0),
        ];
    }

    private function severityWeight(string $severity): int
    {
        return self::SEVERITY_WEIGHT[strtoupper(trim($severity))] ?? 0;
    }

    private function parseTimestamp(mixed $raw): ?\DateTimeImmutable
    {
        if (!is_string($raw) || trim($raw) === '') {
            return null;
        }

        try {
            return (new \DateTimeImmutable($raw))->setTimezone(new \DateTimeZone('UTC'));
        } catch (\Throwable) {
            return null;
        }
    }

    private function isIntervalElapsed(
        \DateTimeImmutable $previous,
        \DateTimeImmutable $now,
        int $intervalSeconds
    ): bool {
        return ($now->getTimestamp() - $previous->getTimestamp()) >= $intervalSeconds;
    }
}
