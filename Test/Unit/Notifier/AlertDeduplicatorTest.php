<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Notifier;

use Kadvora\LockSonar\Api\Data\EnvironmentProfile;
use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Notifier\AlertDeduplicator;
use Kadvora\LockSonar\Model\Notifier\NotifierConfigProvider;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Store\Model\StoreManagerInterface;
use PHPUnit\Framework\TestCase;

final class AlertDeduplicatorTest extends TestCase
{
    public function testDeterministicHashIgnoresOrderAndRespectsMinSeverity(): void
    {
        $storage = $this->createInMemoryStorage();
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_MIN_SEVERITY => 'IMPORTANT',
        ]);
        $deduplicator = new AlertDeduplicator($storage, $config);

        $findingA = $this->makeFinding('APSB25-01', Finding::SEVERITY_CRITICAL, Finding::STATUS_ACTIVE_EXPOSURE, false);
        $findingB = $this->makeFinding('APSB25-02', Finding::SEVERITY_IMPORTANT, Finding::STATUS_ACTIVE_EXPOSURE, false);
        $findingLow = $this->makeFinding('APSB25-03', Finding::SEVERITY_LOW, Finding::STATUS_ACTIVE_EXPOSURE, false);
        $findingMitigated = $this->makeFinding(
            'APSB25-04',
            Finding::SEVERITY_CRITICAL,
            Finding::STATUS_MITIGATED_BY_DISABLED_MODULE,
            false
        );

        $postureA = $this->makePosture('deploy_mode', PostureResult::STATUS_FAIL);
        $postureB = $this->makePosture('admin_access_hardening', PostureResult::STATUS_WARN);
        $posturePass = $this->makePosture('env_file_hygiene', PostureResult::STATUS_PASS);

        $snapshot1 = $this->makeSnapshot(
            [$findingA, $findingB, $findingLow, $findingMitigated],
            [$postureA, $postureB, $posturePass]
        );
        $snapshot2 = $this->makeSnapshot(
            [$findingB, $findingA],
            [$postureB, $postureA]
        );

        $hash1 = $deduplicator->computeStateHash($snapshot1);
        $hash2 = $deduplicator->computeStateHash($snapshot2);

        self::assertSame(64, strlen($hash1));
        self::assertSame($hash1, $hash2);
    }

    public function testDeduplicatesIdenticalSnapshotAndAlertsOnPrivilegedDriftChange(): void
    {
        $storage = $this->createInMemoryStorage();
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_MIN_SEVERITY => 'IMPORTANT',
            NotifierConfigProvider::XML_PATH_HEARTBEAT_ENABLED => '0',
            NotifierConfigProvider::XML_PATH_WEEKLY_CRITICAL_REMINDER => '1',
        ]);
        $deduplicator = new AlertDeduplicator($storage, $config);

        $t0 = new \DateTimeImmutable('2026-12-01T10:00:00+00:00');
        $postureWarn1 = $this->makePosture('privileged_accounts_metadata', PostureResult::STATUS_WARN, [
            'admin_count' => 3,
            'baseline_admin_count' => 2,
            'wildcard_integration_count' => 0,
            'baseline_wildcard_integration_count' => 0,
        ]);
        $snapshot1 = $this->makeSnapshot([], [$postureWarn1]);

        self::assertSame(AlertDeduplicator::EVENT_SECURITY_ALERT, $deduplicator->determineEvent($snapshot1, $t0));
        $deduplicator->recordEvent($snapshot1, AlertDeduplicator::EVENT_SECURITY_ALERT, $t0);

        // Same snapshot 1 hour later -> deduplicated
        $t1 = new \DateTimeImmutable('2026-12-01T11:00:00+00:00');
        self::assertSame(AlertDeduplicator::EVENT_NONE, $deduplicator->determineEvent($snapshot1, $t1));

        // Another rogue admin added (admin_count 3 -> 4) while still WARN -> triggers new alert
        $postureWarn2 = $this->makePosture('privileged_accounts_metadata', PostureResult::STATUS_WARN, [
            'admin_count' => 4,
            'baseline_admin_count' => 2,
            'wildcard_integration_count' => 0,
            'baseline_wildcard_integration_count' => 0,
        ]);
        $snapshot2 = $this->makeSnapshot([], [$postureWarn2]);

        self::assertSame(AlertDeduplicator::EVENT_SECURITY_ALERT, $deduplicator->determineEvent($snapshot2, $t1));
    }

    public function testTriggersSecurityAlertWhenActivelyExploitedEscalatesFromFalseToTrue(): void
    {
        $storage = $this->createInMemoryStorage();
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_MIN_SEVERITY => 'CRITICAL',
            NotifierConfigProvider::XML_PATH_HEARTBEAT_ENABLED => '0',
        ]);
        $deduplicator = new AlertDeduplicator($storage, $config);

        $t0 = new \DateTimeImmutable('2026-12-01T10:00:00+00:00');
        $initialFinding = $this->makeFinding(
            'APSB25-10',
            Finding::SEVERITY_IMPORTANT,
            Finding::STATUS_ACTIVE_EXPOSURE,
            false
        );
        $criticalFinding = $this->makeFinding(
            'APSB25-01',
            Finding::SEVERITY_CRITICAL,
            Finding::STATUS_ACTIVE_EXPOSURE,
            false
        );

        $snapshot1 = $this->makeSnapshot([$criticalFinding, $initialFinding], []);
        self::assertSame(AlertDeduplicator::EVENT_SECURITY_ALERT, $deduplicator->determineEvent($snapshot1, $t0));
        $deduplicator->recordEvent($snapshot1, AlertDeduplicator::EVENT_SECURITY_ALERT, $t0);

        $t1 = new \DateTimeImmutable('2026-12-01T16:00:00+00:00');
        self::assertSame(AlertDeduplicator::EVENT_NONE, $deduplicator->determineEvent($snapshot1, $t1));

        // IMPORTANT finding (below CRITICAL min_severity!) escalates to actively_exploited=true
        $escalatedFinding = $this->makeFinding(
            'APSB25-10',
            Finding::SEVERITY_IMPORTANT,
            Finding::STATUS_ACTIVE_EXPOSURE,
            true
        );
        $snapshot2 = $this->makeSnapshot([$criticalFinding, $escalatedFinding], []);

        self::assertTrue($deduplicator->hasEscalatedToActivelyExploited($snapshot2));
        self::assertSame(AlertDeduplicator::EVENT_SECURITY_ALERT, $deduplicator->determineEvent($snapshot2, $t1));
    }

    public function testPartialSubsetPausesReceiptsButNewEvidenceStillAlerts(): void
    {
        $storage = $this->createInMemoryStorage();
        $dedup = new AlertDeduplicator($storage, $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_MIN_SEVERITY => 'CRITICAL',
            NotifierConfigProvider::XML_PATH_HEARTBEAT_ENABLED => '0',
        ]));
        $now = new \DateTimeImmutable('2026-01-01T10:00:00Z');
        $active = fn (string $id) => $this->makeFinding($id, 'CRITICAL', Finding::STATUS_ACTIVE_EXPOSURE, true);
        $full = $this->makeSnapshot([$active('A'), $active('B')], []);
        $partial = fn (array $rows) => new ScanSnapshot(
            $full->getScannedAt(), ScanSnapshot::STATUS_CRITICAL_EXPOSURE,
            $full->getEnvironment(), $full->getFeed(), $rows, [],
            coverageIssues: ['Unknown branch'],
            unobserved: ['A' => ['domain' => 'core', 'first' => null]]
        );
        $plan = ['email' => 'security_alert'];
        self::assertSame($plan, $dedup->planDeliveries($full, ['email'], $now));
        $dedup->beginAttempt('security_alert', 'email', $now);
        $later = $now->modify('+2 hours');
        self::assertSame([], $dedup->planDeliveries($partial([$active('B')]), ['email'], $later));
        self::assertSame($plan, $dedup->planDeliveries($partial([$active('B'), $active('C')]), ['email'], $later));
    }

    public function testCoincidentIdsCannotSwapDomainsOrEscalation(): void
    {
        $dedup = new AlertDeduplicator($this->createInMemoryStorage(), $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_MIN_SEVERITY => 'CRITICAL',
        ]));
        $core = $this->makeFinding('A', 'CRITICAL', Finding::STATUS_ACTIVE_EXPOSURE, true);
        $extension = Finding::fromArray(['target_type' => 'third_party'] + $core->toArray());
        self::assertNotSame($dedup->computeStateHash($this->makeSnapshot([$core], [])),
            $dedup->computeStateHash($this->makeSnapshot([$extension], [])));
        $initial = Finding::fromArray(['actively_exploited' => false] + $extension->toArray());
        $dedup->recordEvent($this->makeSnapshot([$initial, $core], []), 'security_alert', new \DateTimeImmutable());
        self::assertTrue($dedup->hasEscalatedToActivelyExploited($this->makeSnapshot([$core, $extension], [])));
    }

    public function testLegacyReceiptKeepsAcknowledgementAndRetryWindow(): void
    {
        $this->assertLegacyReceipt(false);
    }

    public function testLegacyReceiptForTheSamePairSurvivesAChangeOfKeyFormat(): void
    {
        $this->assertLegacyReceipt(true);
    }

    private function assertLegacyReceipt(bool $pair): void
    {
        $storage = $this->createInMemoryStorage();
        $dedup = new AlertDeduplicator($storage, $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_MIN_SEVERITY => 'CRITICAL',
            NotifierConfigProvider::XML_PATH_HEARTBEAT_ENABLED => '0',
        ]));
        $now = new \DateTimeImmutable('2026-01-01T10:00:00Z');
        $finding = $this->makeFinding('A', 'CRITICAL', Finding::STATUS_ACTIVE_EXPOSURE, true);
        $extension = Finding::fromArray(['target_type' => 'third_party'] + $finding->toArray());
        $snapshot = $this->makeSnapshot($pair ? [$finding, $extension] : [$finding], []);
        $component = ['id' => 'A', 'severity' => 'CRITICAL', 'actively_exploited' => true,
            'remediation_status' => $finding->getRemediationStatus()];
        $hash = hash('sha256', json_encode(['findings' => $pair ? [$component, $component] : [$component], 'posture' => []]));
        $storage->saveAlertState([
            'last_hash' => $hash, 'seen_exploited_map' => ['A' => true],
            'component_hashes' => [hash('sha256', json_encode($component))],
            'delivery_events' => ['security_alert' => [
                'scheduled_at' => $now->format('c'),
                'fingerprint' => hash('sha256', json_encode([$hash, ['A']])),
                'channels' => [
                    'email' => ['attempts' => 1, 'acknowledged_at' => $now->format('c')],
                    'telegram' => ['attempts' => 1, 'next_attempt_at' => $now->modify('+1 hour')->format('c')],
                ],
            ]],
        ]);
        $channels = ['email', 'telegram'];
        self::assertSame([], $dedup->planDeliveries($snapshot, $channels, $now));
        self::assertSame(['telegram' => 'security_alert'], $dedup->planDeliveries($snapshot, $channels, $now->modify('+1 hour')));
        self::assertSame($pair ? ['core:A' => true, 'third_party:A' => true] : ['core:A' => true],
            $storage->getAlertState()['seen_exploited_map']);
    }

    public function testWeeklyCriticalReminderAfterSevenDays(): void
    {
        $storage = $this->createInMemoryStorage();
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_MIN_SEVERITY => 'IMPORTANT',
            NotifierConfigProvider::XML_PATH_HEARTBEAT_ENABLED => '0',
            NotifierConfigProvider::XML_PATH_WEEKLY_CRITICAL_REMINDER => '1',
        ]);
        $deduplicator = new AlertDeduplicator($storage, $config);

        $criticalFinding = $this->makeFinding(
            'APSB25-99',
            Finding::SEVERITY_CRITICAL,
            Finding::STATUS_ACTIVE_EXPOSURE,
            false
        );
        $snapshot = $this->makeSnapshot([$criticalFinding], []);

        $day0 = new \DateTimeImmutable('2026-12-01T08:00:00+00:00');
        self::assertSame(AlertDeduplicator::EVENT_SECURITY_ALERT, $deduplicator->determineEvent($snapshot, $day0));
        $deduplicator->recordEvent($snapshot, AlertDeduplicator::EVENT_SECURITY_ALERT, $day0);

        // Day 6 -> still deduplicated
        $day6 = new \DateTimeImmutable('2026-12-07T07:59:59+00:00');
        self::assertSame(AlertDeduplicator::EVENT_NONE, $deduplicator->determineEvent($snapshot, $day6));

        // Day 7 -> weekly reminder triggers
        $day7 = new \DateTimeImmutable('2026-12-08T08:00:00+00:00');
        self::assertSame(AlertDeduplicator::EVENT_WEEKLY_REMINDER, $deduplicator->determineEvent($snapshot, $day7));
        $deduplicator->recordEvent($snapshot, AlertDeduplicator::EVENT_WEEKLY_REMINDER, $day7);

        // Day 8 -> suppressed again until next 7-day cycle
        $day8 = new \DateTimeImmutable('2026-12-09T08:00:00+00:00');
        self::assertSame(AlertDeduplicator::EVENT_NONE, $deduplicator->determineEvent($snapshot, $day8));
    }

    public function testWeeklyCronHeartbeatWhenProtected(): void
    {
        $storage = $this->createInMemoryStorage();
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_MIN_SEVERITY => 'IMPORTANT',
            NotifierConfigProvider::XML_PATH_HEARTBEAT_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_WEEKLY_CRITICAL_REMINDER => '1',
        ]);
        $deduplicator = new AlertDeduplicator($storage, $config);

        $healthySnapshot = $this->makeSnapshot(
            [],
            [$this->makePosture('deploy_mode', PostureResult::STATUS_PASS)],
            ScanSnapshot::STATUS_PROTECTED
        );

        $day0 = new \DateTimeImmutable('2026-12-01T00:00:00+00:00');
        self::assertSame(AlertDeduplicator::EVENT_CRON_HEARTBEAT, $deduplicator->determineEvent($healthySnapshot, $day0));
        $deduplicator->recordEvent($healthySnapshot, AlertDeduplicator::EVENT_CRON_HEARTBEAT, $day0);

        $day3 = new \DateTimeImmutable('2026-12-04T00:00:00+00:00');
        self::assertSame(AlertDeduplicator::EVENT_NONE, $deduplicator->determineEvent($healthySnapshot, $day3));

        $day7 = new \DateTimeImmutable('2026-12-08T00:00:00+00:00');
        self::assertSame(AlertDeduplicator::EVENT_CRON_HEARTBEAT, $deduplicator->determineEvent($healthySnapshot, $day7));
    }

    public function testSyncResolvedStateAllowsFreshAlertOnRegression(): void
    {
        $storage = $this->createInMemoryStorage();
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_MIN_SEVERITY => 'IMPORTANT',
            NotifierConfigProvider::XML_PATH_HEARTBEAT_ENABLED => '0',
        ]);
        $deduplicator = new AlertDeduplicator($storage, $config);

        $finding = $this->makeFinding('APSB25-50', Finding::SEVERITY_CRITICAL, Finding::STATUS_ACTIVE_EXPOSURE, false);
        $exposedSnapshot = $this->makeSnapshot([$finding], []);
        $cleanSnapshot = $this->makeSnapshot([], [], ScanSnapshot::STATUS_PROTECTED);

        $t0 = new \DateTimeImmutable('2026-12-01T10:00:00+00:00');
        self::assertSame(AlertDeduplicator::EVENT_SECURITY_ALERT, $deduplicator->determineEvent($exposedSnapshot, $t0));
        $deduplicator->recordEvent($exposedSnapshot, AlertDeduplicator::EVENT_SECURITY_ALERT, $t0);

        $t1 = new \DateTimeImmutable('2026-12-02T10:00:00+00:00');
        self::assertSame(AlertDeduplicator::EVENT_NONE, $deduplicator->determineEvent($cleanSnapshot, $t1));
        $deduplicator->syncResolvedState($cleanSnapshot);

        // Regression re-introduces the exact same finding -> triggers alert again!
        $t2 = new \DateTimeImmutable('2026-12-03T10:00:00+00:00');
        self::assertSame(AlertDeduplicator::EVENT_SECURITY_ALERT, $deduplicator->determineEvent($exposedSnapshot, $t2));
    }

    /**
     * @param array<string, mixed> $values
     */
    private function createConfigProvider(array $values): NotifierConfigProvider
    {
        $scopeConfig = $this->createStub(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')->willReturnCallback(
            static fn (string $path): mixed => $values[$path] ?? null
        );
        $scopeConfig->method('isSetFlag')->willReturnCallback(
            static fn (string $path): bool => !empty($values[$path]) && $values[$path] !== '0'
        );

        $encryptor = $this->createStub(EncryptorInterface::class);
        $encryptor->method('decrypt')->willReturnArgument(0);

        $storeManager = $this->createStub(StoreManagerInterface::class);

        return new NotifierConfigProvider($scopeConfig, $encryptor, $storeManager);
    }

    private function createInMemoryStorage(): StateStorageInterface
    {
        return new class () implements StateStorageInterface {
            /** @var array<string, mixed> */
            private array $alertState = [];

            public function getLastSnapshot(): ?ScanSnapshot
            {
                return null;
            }

            public function saveLastSnapshot(ScanSnapshot $snapshot): void
            {
            }

            public function getLastSequence(): int
            {
                return 0;
            }

            public function saveLastSequence(int $sequence, bool $allowReset = false): void
            {
            }

            public function getExposureWindows(): array
            {
                return [];
            }

            public function saveExposureWindows(array $windows): void
            {
            }

            public function getPrivilegedBaseline(): ?array
            {
                return null;
            }

            public function savePrivilegedBaseline(array $baseline): void
            {
            }

            public function getAlertState(): array
            {
                return $this->alertState;
            }

            public function saveAlertState(array $state): void
            {
                $this->alertState = $state;
            }
        };
    }

    /**
     * @param list<Finding> $findings
     * @param list<PostureResult> $posture
     */
    private function makeSnapshot(
        array $findings,
        array $posture,
        string $overallStatus = ScanSnapshot::STATUS_CRITICAL_EXPOSURE
    ): ScanSnapshot {
        return new ScanSnapshot(
            '2026-12-01T10:00:00+00:00',
            $overallStatus,
            new EnvironmentProfile(
                EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE,
                '2.4.9',
                '2.4.9',
                '8.4.28'
            ),
            new FeedMetadata('1.0', 'locksonar-community', '2026-12-01T09:00:00+00:00', 42, true, false, '2026-12-01T10:00:00+00:00'),
            $findings,
            $posture
        );
    }

    private function makeFinding(
        string $id,
        string $severity,
        string $status,
        bool $activelyExploited
    ): Finding {
        return new Finding(
            $id,
            $id,
            'Security Advisory ' . $id,
            'core',
            $severity,
            9.8,
            'P1',
            ['CVE-2025-54236'],
            $status,
            $activelyExploited,
            $activelyExploited ? '2025-10-01' : null,
            $activelyExploited,
            $activelyExploited,
            'available',
            1,
            ['VULN-32437'],
            [],
            ['Magento_Webapi'],
            [],
            [],
            false,
            [],
            [],
            'code-fingerprint',
            '2026-11-28T10:00:00+00:00',
            3
        );
    }

    /**
     * @param array<string, int|float|string|bool|null> $metadata
     */
    private function makePosture(string $checkId, string $status, array $metadata = []): PostureResult
    {
        return new PostureResult(
            $checkId,
            'Check ' . $checkId,
            $status,
            'PCI-DSS 4.0',
            'Summary for ' . $checkId,
            'Remediation for ' . $checkId,
            $metadata
        );
    }
}
