<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Cron;

use Kadvora\LockSonar\Api\Data\EnvironmentProfile;
use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\ScanRunnerInterface;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Cron\ScanJob;
use Kadvora\LockSonar\Model\Config\ConfigProvider;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Encryption\EncryptorInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;

final class ScanJobTest extends TestCase
{
    public function testSkipsWhenModuleDisabled(): void
    {
        $config = $this->createConfigProvider(false, '1h');
        $scanRunner = $this->createMock(ScanRunnerInterface::class);
        $scanRunner->expects(self::never())->method('run');

        $storage = $this->createMock(StateStorageInterface::class);
        $storage->expects(self::never())->method('getLastSnapshot');

        $logger = $this->createMemoryLogger();
        $job = new ScanJob($config, $scanRunner, $logger, $storage);
        $job->execute();

        self::assertStringContainsString('module is disabled', implode("\n", $logger->messages));
    }

    public function testRunsImmediatelyWhenNoPreviousSnapshotExists(): void
    {
        $config = $this->createConfigProvider(true, '24h');
        $snapshot = $this->makeSnapshot('2026-12-16T14:00:00+00:00');

        $scanRunner = $this->createMock(ScanRunnerInterface::class);
        $scanRunner->expects(self::once())
            ->method('run')
            ->with(false)
            ->willReturn($snapshot);

        $storage = $this->createStub(StateStorageInterface::class);
        $storage->method('getLastSnapshot')->willReturn(null);

        $logger = $this->createMemoryLogger();
        $job = new ScanJob($config, $scanRunner, $logger, $storage);
        $job->execute();

        self::assertStringContainsString('Scheduled scan finished', implode("\n", $logger->messages));
    }

    public function testSkipsScanWhenElapsedTimeIsBelowConfiguredCadenceMinusGraceBuffer(): void
    {
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $twoHoursAgo = $now->modify('-2 hours')->format(\DateTimeInterface::ATOM);

        $config = $this->createConfigProvider(true, '6h');
        $scanRunner = $this->createMock(ScanRunnerInterface::class);
        $scanRunner->expects(self::never())->method('run');

        $storage = $this->createStub(StateStorageInterface::class);
        $storage->method('getLastSnapshot')->willReturn($this->makeSnapshot($twoHoursAgo));

        $logger = $this->createMemoryLogger();
        $job = new ScanJob($config, $scanRunner, $logger, $storage);
        $job->execute();

        self::assertStringContainsString('skipped by cron_frequency=6h', implode("\n", $logger->messages));
    }

    public function testRunsScanWhenElapsedTimeMeetsConfiguredCadenceWithGraceBuffer(): void
    {
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        // 59m 10s ago => 3550s >= (3600 - 60 = 3540s) for 1h cadence
        $withinGrace = $now->modify('-3550 seconds')->format(\DateTimeInterface::ATOM);

        $config = $this->createConfigProvider(true, '1h');
        $resultSnapshot = $this->makeSnapshot($now->format(\DateTimeInterface::ATOM));

        $scanRunner = $this->createMock(ScanRunnerInterface::class);
        $scanRunner->expects(self::once())
            ->method('run')
            ->with(false)
            ->willReturn($resultSnapshot);

        $storage = $this->createStub(StateStorageInterface::class);
        $storage->method('getLastSnapshot')->willReturn($this->makeSnapshot($withinGrace));

        $logger = $this->createMemoryLogger();
        $job = new ScanJob($config, $scanRunner, $logger, $storage);
        $job->execute();

        self::assertStringContainsString('Scheduled scan finished', implode("\n", $logger->messages));
    }

    public function testIsDueHonorsAllFrequencyCadencesAndExactGraceBoundary(): void
    {
        $fixedNow = new \DateTimeImmutable('2026-12-16T12:00:00+00:00');
        $cases = [
            '1h' => 3600,
            '6h' => 21600,
            '12h' => 43200,
            '24h' => 86400,
            'unknown' => 21600,
        ];

        foreach ($cases as $frequency => $expectedSeconds) {
            $config = $this->createConfigProvider(true, $frequency);
            $scanRunner = $this->createStub(ScanRunnerInterface::class);
            $threshold = $expectedSeconds - ScanJob::CRON_GRACE_SECONDS;

            // 1 second before threshold => NOT due
            $tooRecentStorage = $this->createStub(StateStorageInterface::class);
            $tooRecentStorage->method('getLastSnapshot')->willReturn(
                $this->makeSnapshot($fixedNow->modify('-' . ($threshold - 1) . ' seconds')->format(\DateTimeInterface::ATOM))
            );
            $jobTooRecent = new ScanJob($config, $scanRunner, $this->createMemoryLogger(), $tooRecentStorage);
            self::assertSame($expectedSeconds, $jobTooRecent->resolveIntervalSeconds($frequency));
            self::assertFalse(
                $jobTooRecent->isDue($fixedNow),
                sprintf('Cadence %s must NOT be due at %d seconds elapsed.', $frequency, $threshold - 1)
            );

            // Exactly at threshold (interval - 60s) => DUE
            $atBoundaryStorage = $this->createStub(StateStorageInterface::class);
            $atBoundaryStorage->method('getLastSnapshot')->willReturn(
                $this->makeSnapshot($fixedNow->modify('-' . $threshold . ' seconds')->format(\DateTimeInterface::ATOM))
            );
            $jobAtBoundary = new ScanJob($config, $scanRunner, $this->createMemoryLogger(), $atBoundaryStorage);
            self::assertTrue(
                $jobAtBoundary->isDue($fixedNow),
                sprintf('Cadence %s MUST be due at %d seconds elapsed.', $frequency, $threshold)
            );
        }
    }

    public function testCadenceUsesFailedAttemptInsteadOfRetainedAssessmentDate(): void
    {
        $previous = $this->makeSnapshot('2026-12-10T12:00:00+00:00');
        $failed = ScanSnapshot::failedAttempt(
            '2026-12-16T12:00:00+00:00',
            'Feed unavailable',
            $previous->getEnvironment(),
            $previous->getFeed(),
            $previous
        );
        $storage = $this->createStub(StateStorageInterface::class);
        $storage->method('getLastSnapshot')->willReturn($failed);
        $job = new ScanJob(
            $this->createConfigProvider(true, '6h'),
            $this->createStub(ScanRunnerInterface::class),
            $this->createMemoryLogger(),
            $storage
        );
        self::assertFalse($job->isDue(new \DateTimeImmutable('2026-12-16T13:00:00+00:00')));
        self::assertTrue($job->isDue(new \DateTimeImmutable('2026-12-16T18:00:00+00:00')));
    }

    public function testRunsWhenLastSnapshotTimestampIsEmptyOrCorrupt(): void
    {
        $config = $this->createConfigProvider(true, '24h');
        $scanRunner = $this->createStub(ScanRunnerInterface::class);

        foreach (['', 'not-a-valid-timestamp'] as $badTimestamp) {
            $storage = $this->createStub(StateStorageInterface::class);
            $storage->method('getLastSnapshot')->willReturn($this->makeSnapshot($badTimestamp));

            $job = new ScanJob($config, $scanRunner, $this->createMemoryLogger(), $storage);
            self::assertTrue($job->isDue(new \DateTimeImmutable('2026-12-16T12:00:00+00:00')));
        }
    }

    public function testRedactsSecretsFromUnexpectedExceptionMessages(): void
    {
        $config = $this->createConfigProvider(true, '1h');
        $storage = $this->createStub(StateStorageInterface::class);
        $storage->method('getLastSnapshot')->willReturn(null);

        $scanRunner = $this->createStub(ScanRunnerInterface::class);
        $scanRunner->method('run')->willThrowException(
            new \RuntimeException('Failed connecting to https://api.telegram.org/bot123456:AAH_SECRET_CRON_TOKEN/sendMessage')
        );

        $logger = $this->createMemoryLogger();
        $job = new ScanJob($config, $scanRunner, $logger, $storage);
        $job->execute();

        $logged = implode("\n", $logger->messages);
        self::assertStringContainsString('Scheduled scan encountered an unexpected error', $logged);
        self::assertStringNotContainsString('AAH_SECRET_CRON_TOKEN', $logged);
        self::assertStringContainsString('[REDACTED_BOT_TOKEN]', $logged);
    }

    private function createConfigProvider(bool $enabled, string $cronFrequency): ConfigProvider
    {
        $scopeConfig = $this->createStub(ScopeConfigInterface::class);
        $scopeConfig->method('isSetFlag')->willReturnCallback(
            static fn (string $path): bool => $path === ConfigProvider::XML_PATH_ENABLED ? $enabled : false
        );
        $scopeConfig->method('getValue')->willReturnCallback(
            static fn (string $path): mixed => $path === ConfigProvider::XML_PATH_CRON_FREQUENCY ? $cronFrequency : null
        );

        $encryptor = $this->createStub(EncryptorInterface::class);
        $encryptor->method('decrypt')->willReturnArgument(0);

        return new ConfigProvider($scopeConfig, $encryptor);
    }

    private function makeSnapshot(string $scannedAt): ScanSnapshot
    {
        return new ScanSnapshot(
            $scannedAt,
            ScanSnapshot::STATUS_PROTECTED,
            new EnvironmentProfile(EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE, '2.4.9', '2.4.9', '8.4.28'),
            new FeedMetadata('1.0', 'locksonar-community', '2026-12-16T00:00:00+00:00', 100, true, false, $scannedAt),
            [],
            []
        );
    }

    /**
     * @return AbstractLogger&object{messages: list<string>}
     */
    private function createMemoryLogger(): AbstractLogger
    {
        return new class () extends AbstractLogger {
            /** @var list<string> */
            public array $messages = [];

            /**
             * @param mixed $level
             * @param string|\Stringable $message
             * @param array<mixed> $context
             */
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $this->messages[] = (string) $message;
            }
        };
    }
}
