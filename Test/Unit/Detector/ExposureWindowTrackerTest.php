<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Detector;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Detector\ExposureWindowTracker;
use PHPUnit\Framework\TestCase;

final class ExposureWindowTrackerTest extends TestCase
{
    public function testTracksExposureWindowUsesActivelyExploitedSinceAndAttachesHygiene(): void
    {
        $storage = new InMemoryStateStorage();
        $tracker = new ExposureWindowTracker($storage);

        $finding = $this->makeFinding(
            id: 'APSB25-94',
            activelyExploited: true,
            activelyExploitedSince: '2025-10-10T00:00:00+00:00',
            hygieneSteps: ['Rotate session keys and audit Admin users.']
        );

        $now = new \DateTimeImmutable('2025-10-15T12:00:00+00:00');
        $tracked = $tracker->track([$finding], $now);

        self::assertCount(1, $tracked);
        self::assertSame('2025-10-10T00:00:00+00:00', $tracked[0]->getFirstExposedAt());
        self::assertSame(5, $tracked[0]->getExposureDays());
        self::assertTrue($tracked[0]->isPostPatchHygieneRequired());
        self::assertSame(['Rotate session keys and audit Admin users.'], $tracked[0]->getPostPatchHygieneSteps());

        // Subsequent scan 3 days later preserves first_exposed_at and increments exposure_days
        $later = new \DateTimeImmutable('2025-10-18T12:00:00+00:00');
        $trackedLater = $tracker->track([$finding], $later);
        self::assertSame('2025-10-10T00:00:00+00:00', $trackedLater[0]->getFirstExposedAt());
        self::assertSame(8, $trackedLater[0]->getExposureDays());
    }

    public function testAssignsDefaultHygieneStepsAndPrunesResolvedWindows(): void
    {
        $storage = new InMemoryStateStorage();
        $tracker = new ExposureWindowTracker($storage);

        $finding = $this->makeFinding(
            id: 'APSB26-01',
            activelyExploited: true,
            activelyExploitedSince: null,
            hygieneSteps: []
        );

        $t0 = new \DateTimeImmutable('2026-01-01T00:00:00+00:00');
        $tracked = $tracker->track([$finding], $t0);

        self::assertSame('2026-01-01T00:00:00+00:00', $tracked[0]->getFirstExposedAt());
        self::assertSame(0, $tracked[0]->getExposureDays());
        self::assertTrue($tracked[0]->isPostPatchHygieneRequired());
        self::assertNotEmpty($tracked[0]->getPostPatchHygieneSteps());
        self::assertArrayHasKey('APSB26-01', $storage->getExposureWindows());

        // When finding is gone (patched), exposure window is pruned
        $tracker->track([], new \DateTimeImmutable('2026-01-02T00:00:00+00:00'));
        self::assertSame([], $storage->getExposureWindows());
    }

    /**
     * @param list<string> $hygieneSteps
     */
    private function makeFinding(
        string $id,
        bool $activelyExploited,
        ?string $activelyExploitedSince,
        array $hygieneSteps
    ): Finding {
        return new Finding(
            $id,
            $id,
            'Critical Actively Exploited Vulnerability',
            'core',
            Finding::SEVERITY_CRITICAL,
            9.8,
            'P1',
            ['CVE-2025-54236'],
            Finding::STATUS_ACTIVE_EXPOSURE,
            $activelyExploited,
            $activelyExploitedSince,
            true,
            true,
            'available',
            1,
            ['ACSD-12345'],
            [],
            [],
            [],
            [],
            $hygieneSteps !== [],
            $hygieneSteps,
            ['https://helpx.adobe.com/security/products/magento.html'],
            'branch-rule'
        );
    }
}

final class InMemoryStateStorage implements StateStorageInterface
{
    private ?ScanSnapshot $snapshot = null;
    private int $sequence = 0;

    /** @var array<string, string> */
    private array $exposureWindows = [];

    /** @var array{admin_count: int, wildcard_integration_count: int, updated_at: string}|null */
    private ?array $baseline = null;

    /** @var array<string, mixed> */
    private array $alertState = [];

    public function getLastSnapshot(): ?ScanSnapshot
    {
        return $this->snapshot;
    }

    public function saveLastSnapshot(ScanSnapshot $snapshot): void
    {
        $this->snapshot = $snapshot;
    }

    public function getLastSequence(): int
    {
        return $this->sequence;
    }

    public function saveLastSequence(int $sequence, bool $allowReset = false): void
    {
        $this->sequence = $sequence;
    }

    public function getExposureWindows(): array
    {
        return $this->exposureWindows;
    }

    public function saveExposureWindows(array $windows): void
    {
        $this->exposureWindows = $windows;
    }

    public function getPrivilegedBaseline(): ?array
    {
        return $this->baseline;
    }

    public function savePrivilegedBaseline(array $baseline): void
    {
        $this->baseline = $baseline;
    }

    public function getAlertState(): array
    {
        return $this->alertState;
    }

    public function saveAlertState(array $state): void
    {
        $this->alertState = $state;
    }
}
