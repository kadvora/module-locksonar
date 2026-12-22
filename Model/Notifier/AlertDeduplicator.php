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
    private const RETRY_DELAYS_SECONDS = [3600, 86400];
    private const EVENT_PRIORITY = [
        self::EVENT_SECURITY_ALERT,
        self::EVENT_WEEKLY_REMINDER,
        self::EVENT_CRON_HEARTBEAT,
    ];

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

        return $this->stateHash($snapshot, $threshold, false);
    }

    private function stateHash(ScanSnapshot $snapshot, string $threshold, bool $legacy): string
    {
        return hash('sha256', json_encode(
            $this->alertComponents($snapshot, $threshold, $legacy),
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        ));
    }

    /** @return array{findings:list<array<string,mixed>>,posture:list<array<string,mixed>>} */
    private function alertComponents(ScanSnapshot $snapshot, string $threshold, bool $legacy): array
    {
        $normalizedFindings = [];
        foreach ($this->filterActionableFindings($snapshot, $threshold) as $finding) {
            $normalizedFindings[] = [
                'id' => $legacy ? $finding->getId() : $finding->getObservationKey(),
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

        return ['findings' => $normalizedFindings, 'posture' => $normalizedPosture];
    }

    /** @return list<string> */
    private function componentHashes(ScanSnapshot $snapshot, bool $legacy = false): array
    {
        $entries = $this->alertComponents($snapshot, $this->configProvider->getMinSeverity(), $legacy);
        return array_map(
            static fn (array $entry): string => hash('sha256', json_encode($entry, JSON_THROW_ON_ERROR)),
            array_merge($entries['findings'], $entries['posture'])
        );
    }

    /**
     * A partial subset cannot supersede the original event. A new finding, changed
     * severity, escalation or new posture alert can still open a new event.
     * @param array<string,mixed> $state
     */
    private function shouldPauseFindingAlerts(ScanSnapshot $snapshot, array $state): bool
    {
        $seen = $state['seen_exploited_map'] ?? [];
        $legacy = !isset($state['identity_version']);
        $pending = $snapshot->getUnobserved();
        if ($legacy) {
            $pending = array_column($pending, null, 'id');
        }
        if (!is_array($seen) || !array_intersect_key($pending, $seen)
            || $this->hasEscalated($snapshot, $state)
        ) {
            return false;
        }
        $prior = $state['component_hashes'] ?? [];
        return is_array($prior) && array_diff($this->componentHashes($snapshot, $legacy), $prior) === [];
    }

    /**
     * Check whether any previously seen active finding escalated from actively_exploited=false to true.
     */
    public function hasEscalatedToActivelyExploited(ScanSnapshot $snapshot): bool
    {
        return $this->hasEscalated($snapshot, $this->stateStorage->getAlertState());
    }

    /** @param array<string, mixed> $state */
    private function hasEscalated(ScanSnapshot $snapshot, array $state): bool
    {
        $seenMap = is_array($state['seen_exploited_map'] ?? null) ? $state['seen_exploited_map'] : [];

        foreach ($snapshot->getFindings() as $finding) {
            if ($finding->getStatus() !== Finding::STATUS_ACTIVE_EXPOSURE) {
                continue;
            }

            $findingId = isset($state['identity_version']) ? $finding->getObservationKey() : $finding->getId();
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
        return $this->determineEventFromState(
            $snapshot,
            $this->upgradeIdentity($snapshot, $this->stateStorage->getAlertState()),
            $now ?? new \DateTimeImmutable('now')
        );
    }

    /** @param array<string, mixed> $state */
    private function determineEventFromState(ScanSnapshot $snapshot, array $state, \DateTimeImmutable $now): string
    {
        $lastHash = is_string($state['last_hash'] ?? null) && $state['last_hash'] !== ''
            ? $state['last_hash']
            : null;

        if ($this->shouldPauseFindingAlerts($snapshot, $state)) {
            return $this->heartbeatEvent($state, $now);
        }
        if ($this->hasEscalated($snapshot, $state)) {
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
            if ($lastAlertAt === null || $this->isIntervalElapsed($lastAlertAt, $now, self::WEEKLY_INTERVAL_SECONDS)) {
                return self::EVENT_WEEKLY_REMINDER;
            }
        }

        return $this->heartbeatEvent($state, $now);
    }

    /** @param array<string,mixed> $state */
    private function heartbeatEvent(array $state, \DateTimeImmutable $now): string
    {
        if ($this->configProvider->isHeartbeatEnabled()) {
            $lastHeartbeatAt = $this->parseTimestamp($state['last_heartbeat_at'] ?? null);
            if ($lastHeartbeatAt === null
                || $this->isIntervalElapsed($lastHeartbeatAt, $now, self::WEEKLY_INTERVAL_SECONDS)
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

        $this->stateStorage->saveAlertState($this->withEventRecorded(
            $this->stateStorage->getAlertState(),
            $snapshot,
            $eventType,
            $now ?? new \DateTimeImmutable('now')
        ));
    }

    /**
     * @param array<string, mixed> $state
     * @return array<string, mixed>
     */
    private function withEventRecorded(
        array $state,
        ScanSnapshot $snapshot,
        string $eventType,
        \DateTimeImmutable $now
    ): array {
        $nowIso = $this->formatTimestamp($now);
        if ($eventType === self::EVENT_CRON_HEARTBEAT && $this->shouldPauseFindingAlerts($snapshot, $state)) {
            $state['last_heartbeat_at'] = $nowIso;
            $state['last_event_type'] = $eventType;
            return $state;
        }
        $minSeverity = $this->configProvider->getMinSeverity();
        $hasActionableIssues = $this->filterActionableFindings($snapshot, $minSeverity) !== []
            || $this->filterPostureAlerts($snapshot) !== [];

        $state['last_hash'] = $hasActionableIssues ? $this->computeStateHash($snapshot, $minSeverity) : null;
        $state['identity_version'] = 2;
        $state['seen_exploited_map'] = $this->buildSeenExploitedMap($snapshot);
        $state['component_hashes'] = $this->componentHashes($snapshot);
        $state['last_event_type'] = $eventType;

        if ($eventType === self::EVENT_SECURITY_ALERT || $eventType === self::EVENT_WEEKLY_REMINDER) {
            $state['last_alert_at'] = $nowIso;
        }

        if ($eventType === self::EVENT_CRON_HEARTBEAT) {
            $state['last_heartbeat_at'] = $nowIso;
        }

        return $state;
    }

    /**
     * Existing flags supply the cadence baseline. Receipts start with the next newly scheduled event.
     *
     * @param list<string> $enabledChannels
     * @return array<string, string>
     */
    public function planDeliveries(
        ScanSnapshot $snapshot,
        array $enabledChannels,
        \DateTimeImmutable $now,
        bool $scheduled = false
    ): array
    {
        $originalState = $this->stateStorage->getAlertState();
        $state = $this->upgradeIdentity($snapshot, $originalState);
        $paused = $this->shouldPauseFindingAlerts($snapshot, $state);
        $storedEvents = is_array($state['delivery_events'] ?? null) ? $state['delivery_events'] : [];
        $events = $storedEvents;
        $eventType = $enabledChannels === []
            ? self::EVENT_NONE : $this->determineEventFromState($snapshot, $state, $now);
        $recipients = $enabledChannels;
        if ($eventType === self::EVENT_CRON_HEARTBEAT) {
            $recipients = $scheduled ? array_filter($enabledChannels, fn (string $code): bool =>
                !$this->recentlyNotified($state, $code, $now)
            ) : [];
            if ($recipients === []) {
                $eventType = self::EVENT_NONE;
            }
        }
        $securityFingerprint = null;
        if (!$paused && (isset($events[self::EVENT_SECURITY_ALERT]) || $eventType === self::EVENT_SECURITY_ALERT)) {
            $securityFingerprint = $this->securityFingerprint($snapshot);
            if (($events[self::EVENT_SECURITY_ALERT]['fingerprint'] ?? null) !== $securityFingerprint) {
                unset($events[self::EVENT_SECURITY_ALERT]);
            }
        }
        if (!$paused && ($eventType === self::EVENT_SECURITY_ALERT || !$this->hasActiveCriticalFindings($snapshot))) {
            unset($events[self::EVENT_WEEKLY_REMINDER]);
        }

        if ($eventType !== self::EVENT_NONE) {
            $events[$eventType] = [
                'scheduled_at' => $this->formatTimestamp($now),
                'fingerprint' => $eventType === self::EVENT_SECURITY_ALERT ? $securityFingerprint : null,
                'channels' => array_fill_keys($recipients, ['attempts' => 0]),
            ];
            $state = $this->withEventRecorded($state, $snapshot, $eventType, $now);
        } elseif (!isset($events[self::EVENT_SECURITY_ALERT])) {
            $state = $this->withResolvedState($snapshot, $state);
        }

        if ($events !== $storedEvents) {
            $state['delivery_events'] = $events;
        }
        if ($state !== $originalState) {
            $this->stateStorage->saveAlertState($state);
        }

        $plan = [];
        // A heartbeat can describe the gap. A retry must still include its original subject.
        $eligible = $paused ? [self::EVENT_CRON_HEARTBEAT] : self::EVENT_PRIORITY;
        foreach ($eligible as $type) {
            if (($type === self::EVENT_WEEKLY_REMINDER && !$this->configProvider->isWeeklyCriticalReminderEnabled())
                || ($type === self::EVENT_CRON_HEARTBEAT && (!$scheduled || !$this->configProvider->isHeartbeatEnabled()))
            ) {
                continue;
            }
            $event = $events[$type] ?? null;
            $scheduledAt = $this->parseTimestamp($event['scheduled_at'] ?? null);
            if ($scheduledAt === null || $now < $scheduledAt
                || $this->isIntervalElapsed($scheduledAt, $now, self::WEEKLY_INTERVAL_SECONDS)
            ) {
                continue;
            }
            foreach ($enabledChannels as $code) {
                if ($type === self::EVENT_CRON_HEARTBEAT && $this->recentlyNotified($state, $code, $now)) {
                    continue;
                }
                $receipt = $event['channels'][$code] ?? null;
                if (!isset($plan[$code]) && is_array($receipt) && $this->isAttemptDue($receipt, $now)) {
                    $plan[$code] = $type;
                }
            }
        }

        return $plan;
    }

    /**
     * Reserve an attempt before transport I/O so an interrupted run still observes the retry limit.
     */
    public function beginAttempt(string $eventType, string $code, \DateTimeImmutable $now): void
    {
        $state = $this->stateStorage->getAlertState();
        $receipt = $state['delivery_events'][$eventType]['channels'][$code];
        $delay = self::RETRY_DELAYS_SECONDS[$receipt['attempts']] ?? null;
        $receipt['attempts']++;
        $receipt['last_attempt_at'] = $this->formatTimestamp($now);
        $receipt['next_attempt_at'] = $delay === null
            ? null
            : $this->formatTimestamp($now->setTimestamp($now->getTimestamp() + $delay));
        $state['delivery_events'][$eventType]['channels'][$code] = $receipt;
        $this->stateStorage->saveAlertState($state);
    }

    public function acknowledgeAttempt(string $eventType, string $code, \DateTimeImmutable $now): void
    {
        $state = $this->stateStorage->getAlertState();
        if ($eventType === self::EVENT_SECURITY_ALERT || $eventType === self::EVENT_WEEKLY_REMINDER) {
            $state['last_alert_by_channel'][$code] = $this->formatTimestamp($now);
        }
        $state['delivery_events'][$eventType]['channels'][$code]['acknowledged_at'] = $this->formatTimestamp($now);
        $state['delivery_events'][$eventType]['channels'][$code]['next_attempt_at'] = null;
        $this->stateStorage->saveAlertState($state);
    }

    /** @param array<string,mixed> $state */
    private function recentlyNotified(array $state, string $code, \DateTimeImmutable $now): bool
    {
        // Older installations only have receipts for the current delivery events.
        foreach ([
            $state['last_alert_by_channel'][$code] ?? null,
            $state['delivery_events'][self::EVENT_SECURITY_ALERT]['channels'][$code]['acknowledged_at'] ?? null,
            $state['delivery_events'][self::EVENT_WEEKLY_REMINDER]['channels'][$code]['acknowledged_at'] ?? null,
        ] as $value) {
            $sent = $this->parseTimestamp($value);
            if ($sent !== null && !$this->isIntervalElapsed($sent, $now, self::WEEKLY_INTERVAL_SECONDS)) {
                return true;
            }
        }
        return false;
    }

    /** @param array<string, mixed> $receipt */
    private function isAttemptDue(array $receipt, \DateTimeImmutable $now): bool
    {
        if (isset($receipt['acknowledged_at'])) {
            return false;
        }

        $nextAttemptAt = $this->parseTimestamp($receipt['next_attempt_at'] ?? null);
        return ($receipt['attempts'] ?? null) === 0 || ($nextAttemptAt !== null && $now >= $nextAttemptAt);
    }

    /**
     * Only re-key receipts when the full legacy event can be reconstructed.
     * During gaps keep its original hashes until the same subjects return.
     * @param array<string,mixed> $state
     * @return array<string,mixed>
     */
    private function upgradeIdentity(ScanSnapshot $snapshot, array $state): array
    {
        if (isset($state['identity_version']) || !is_string($state['last_hash'] ?? null)
            || $this->shouldPauseFindingAlerts($snapshot, $state)
        ) {
            return $state;
        }
        $min = $this->configProvider->getMinSeverity();
        if ($state['last_hash'] !== $this->stateHash($snapshot, $min, true)) {
            return $state;
        }
        $legacy = [];
        foreach ($snapshot->getFindings() as $finding) {
            if ($finding->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE) {
                // A shared legacy ID is safe only when both subjects contributed
                // the same exploited flag to the original, otherwise lossy, map.
                if (isset($legacy[$finding->getId()]) && $legacy[$finding->getId()] !== $finding->isActivelyExploited()) {
                    return $state;
                }
                $legacy[$finding->getId()] = $finding->isActivelyExploited();
            }
        }
        ksort($legacy);
        if ($legacy !== ($state['seen_exploited_map'] ?? [])) {
            return $state;
        }
        $fingerprint = hash('sha256', json_encode([
            $state['last_hash'], array_keys(array_filter($legacy)),
        ], JSON_THROW_ON_ERROR));
        if (($state['delivery_events'][self::EVENT_SECURITY_ALERT]['fingerprint'] ?? null) === $fingerprint) {
            $state['delivery_events'][self::EVENT_SECURITY_ALERT]['fingerprint'] = $this->securityFingerprint($snapshot);
        }
        $state['identity_version'] = 2;
        $state['last_hash'] = $this->computeStateHash($snapshot, $min);
        $state['seen_exploited_map'] = $this->buildSeenExploitedMap($snapshot);
        $state['component_hashes'] = $this->componentHashes($snapshot);
        return $state;
    }

    private function securityFingerprint(ScanSnapshot $snapshot): string
    {
        return hash('sha256', json_encode(
            [$this->computeStateHash($snapshot), array_keys(array_filter($this->buildSeenExploitedMap($snapshot)))],
            JSON_THROW_ON_ERROR
        ));
    }

    /**
     * When all previously alerted issues are resolved, clear last_hash and seen_exploited_map
     * so future regressions will trigger a fresh security_alert.
     */
    public function syncResolvedState(ScanSnapshot $snapshot): void
    {
        $state = $this->stateStorage->getAlertState();
        $resolved = $this->withResolvedState($snapshot, $state);
        if ($resolved !== $state) {
            $this->stateStorage->saveAlertState($resolved);
        }
    }

    /**
     * @param array<string, mixed> $state
     * @return array<string, mixed>
     */
    private function withResolvedState(ScanSnapshot $snapshot, array $state): array
    {
        $minSeverity = $this->configProvider->getMinSeverity();
        $hasActionableIssues = $this->filterActionableFindings($snapshot, $minSeverity) !== []
            || $this->filterPostureAlerts($snapshot) !== [];

        if ($hasActionableIssues || $this->shouldPauseFindingAlerts($snapshot, $state)) {
            return $state;
        }

        $hadHash = is_string($state['last_hash'] ?? null) && $state['last_hash'] !== '';
        $hadSeenMap = is_array($state['seen_exploited_map'] ?? null) && $state['seen_exploited_map'] !== [];

        if (!$hadHash && !$hadSeenMap) {
            return $state;
        }

        $state['last_hash'] = null;
        $state['seen_exploited_map'] = [];
        unset($state['component_hashes']);
        return $state;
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
                $map[$finding->getObservationKey()] = $finding->isActivelyExploited();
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

    private function formatTimestamp(\DateTimeImmutable $date): string
    {
        return $date->setTimezone(new \DateTimeZone('UTC'))->format(\DateTimeInterface::ATOM);
    }
}
