<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Cron;

use Kadvora\LockSonar\Api\ScanRunnerInterface;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Config\ConfigProvider;
use Kadvora\LockSonar\Model\Security\SecretRedactor;
use Psr\Log\LoggerInterface;

class ScanJob
{
    public const CRON_GRACE_SECONDS = 60;

    private const FREQUENCY_SECONDS_MAP = [
        '1h' => 3600,
        '6h' => 21600,
        '12h' => 43200,
        '24h' => 86400,
    ];

    private const DEFAULT_INTERVAL_SECONDS = 21600;

    private readonly SecretRedactor $secretRedactor;

    public function __construct(
        private readonly ConfigProvider $configProvider,
        private readonly ScanRunnerInterface $scanRunner,
        private readonly LoggerInterface $logger,
        private readonly StateStorageInterface $stateStorage,
        ?SecretRedactor $secretRedactor = null
    ) {
        $this->secretRedactor = $secretRedactor ?? new SecretRedactor();
    }

    public function execute(): void
    {
        if (!$this->configProvider->isEnabled()) {
            $this->logger->debug('[LockSonar] Scheduled scan skipped because module is disabled.');
            return;
        }

        try {
            $nowUtc = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
            if (!$this->isDue($nowUtc)) {
                return;
            }

            $snapshot = $this->scanRunner->run(false);
            $this->logger->info(
                sprintf(
                    '[LockSonar] Scheduled scan finished: overall_status=%s findings=%d',
                    $snapshot->getOverallStatus(),
                    count($snapshot->getFindings())
                )
            );
        } catch (\Kadvora\LockSonar\Model\Detector\ScanInProgress) {
            $this->logger->info('[LockSonar] Cron skipped because a scan is already running.');
        } catch (\Throwable $exception) {
            $this->logger->error(
                '[LockSonar] Scheduled scan encountered an unexpected error: '
                . $this->secretRedactor->redact($exception->getMessage())
            );
        }
    }

    /**
     * Evaluate whether a scheduled scan is due according to locksonar/general/cron_frequency
     * with a 60-second grace buffer to prevent hourly cron tick drift from skipping a cycle.
     */
    public function isDue(?\DateTimeImmutable $now = null): bool
    {
        $lastSnapshot = $this->stateStorage->getLastSnapshot();
        if ($lastSnapshot === null) {
            return true;
        }

        $rawAttemptAt = trim($lastSnapshot->getFailedAttemptAt() ?? $lastSnapshot->getScannedAt());
        if ($rawAttemptAt === '') {
            return true;
        }

        try {
            $lastAttemptAt = (new \DateTimeImmutable($rawAttemptAt))->setTimezone(new \DateTimeZone('UTC'));
        } catch (\Throwable) {
            return true;
        }

        $nowUtc = ($now ?? new \DateTimeImmutable('now', new \DateTimeZone('UTC')))
            ->setTimezone(new \DateTimeZone('UTC'));

        $frequency = $this->configProvider->getCronFrequency();
        $intervalSeconds = $this->resolveIntervalSeconds($frequency);
        $thresholdSeconds = max(0, $intervalSeconds - self::CRON_GRACE_SECONDS);
        $elapsedSeconds = $nowUtc->getTimestamp() - $lastAttemptAt->getTimestamp();

        if ($elapsedSeconds < $thresholdSeconds) {
            $this->logger->debug(
                sprintf(
                    '[LockSonar] Scheduled scan skipped by cron_frequency=%s: elapsed=%ds threshold=%ds last_attempt_at=%s',
                    $frequency,
                    $elapsedSeconds,
                    $thresholdSeconds,
                    $lastAttemptAt->format(\DateTimeInterface::ATOM)
                )
            );
            return false;
        }

        return true;
    }

    public function resolveIntervalSeconds(string $frequency): int
    {
        $normalized = strtolower(trim($frequency));
        return self::FREQUENCY_SECONDS_MAP[$normalized] ?? self::DEFAULT_INTERVAL_SECONDS;
    }
}
