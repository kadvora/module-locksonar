<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Detector;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\Data\EnvironmentProfile;
use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Model\Detector\ExposureWindowTracker;
use PHPUnit\Framework\TestCase;

final class ExposureWindowTrackerTest extends TestCase
{
    public function testObservesOtherFindingsWithoutAddingHygieneAndMarksFailedAttemptGap(): void
    {
        $tracker = new ExposureWindowTracker();
        $now = new \DateTimeImmutable('2026-02-01T00:00:00Z');
        $finding = $this->makeFinding('CASE', false, null, []);
        [$tracked] = $tracker->track([$finding], $now);
        self::assertSame(0, $tracked[0]->getExposureDays());
        self::assertSame([], $tracked[0]->getPostPatchHygieneSteps());
        $snapshot = $this->snapshot($tracked);
        $failed = ScanSnapshot::failedAttempt('2026-02-02', 'Offline', $snapshot->getEnvironment(),
            $snapshot->getFeed(), new ScanSnapshot('2026-02-01', 'MAINTENANCE_NEEDED',
                $snapshot->getEnvironment(), FeedMetadata::fromArray(['signature_valid' => true]), $tracked, []));
        [$again] = $tracker->track([$finding], $now->modify('+3 days'), $failed);
        self::assertSame($tracked[0]->getFirstExposedAt(), $again[0]->getFirstExposedAt());
        self::assertTrue($again[0]->hasObservationGap());
    }

    public function testTracksExposureWindowSeparatesPublicAndLocalDatesAndAttachesHygiene(): void
    {
        $tracker = new ExposureWindowTracker();

        $finding = $this->makeFinding(
            id: 'APSB25-94',
            activelyExploited: true,
            activelyExploitedSince: '2025-10-10T00:00:00+00:00',
            hygieneSteps: ['Rotate session keys and audit Admin users.']
        );

        $now = new \DateTimeImmutable('2025-10-15T12:00:00+00:00');
        [$tracked] = $tracker->track([$finding], $now);

        self::assertCount(1, $tracked);
        self::assertSame('2025-10-15T12:00:00+00:00', $tracked[0]->getFirstExposedAt());
        self::assertSame(0, $tracked[0]->getExposureDays());
        self::assertTrue($tracked[0]->isPostPatchHygieneRequired());
        self::assertSame(['Rotate session keys and audit Admin users.'], $tracked[0]->getPostPatchHygieneSteps());

        self::assertSame('2025-10-10T00:00:00+00:00', $tracked[0]->getActivelyExploitedSince());
        self::assertSame('2025-10-15T12:00:00+00:00', $tracked[0]->toArray()['first_observed_at']);
        // Subsequent scan 3 days later preserves first_exposed_at and increments exposure_days
        $later = new \DateTimeImmutable('2025-10-18T12:00:00+00:00');
        $previous = $this->snapshot($tracked);
        [$trackedLater] = $tracker->track([$finding], $later, $previous);
        self::assertSame('2025-10-15T12:00:00+00:00', $trackedLater[0]->getFirstExposedAt());
        self::assertSame(3, $trackedLater[0]->getExposureDays());
    }

    public function testFuturePublicDateAndLegacyDataCannotEstablishLocalHistory(): void
    {
        $finding = $this->makeFinding('CASE', true, '2027-01-01', []);
        $now = new \DateTimeImmutable('2026-01-01T00:00:00Z');
        [$tracked] = (new ExposureWindowTracker())->track([$finding], $now);
        self::assertSame(0, $tracked[0]->getExposureDays());
        $legacy = $finding->toArray();
        unset($legacy['first_observed_at']);
        $legacy['first_exposed_at'] = '2025-01-01';
        $legacy['exposure_days'] = 365;
        self::assertNull(Finding::fromArray($legacy)->getExposureDays());
    }

    public function testAssignsDefaultHygieneStepsAndPrunesResolvedWindows(): void
    {
        $tracker = new ExposureWindowTracker();

        $finding = $this->makeFinding(
            id: 'APSB26-01',
            activelyExploited: true,
            activelyExploitedSince: null,
            hygieneSteps: []
        );

        $t0 = new \DateTimeImmutable('2026-01-01T00:00:00+00:00');
        [$tracked] = $tracker->track([$finding], $t0);

        self::assertSame('2026-01-01T00:00:00+00:00', $tracked[0]->getFirstExposedAt());
        self::assertSame(0, $tracked[0]->getExposureDays());
        self::assertTrue($tracked[0]->isPostPatchHygieneRequired());
        self::assertNotEmpty($tracked[0]->getPostPatchHygieneSteps());
        $previous = $this->snapshot($tracked);
        self::assertArrayHasKey('APSB26-01', $previous->getExposureWindows());

        // When finding is gone (patched), exposure window is pruned
        [$current, $pending] = $tracker->track([], new \DateTimeImmutable('2026-01-02T00:00:00+00:00'), $previous);
        self::assertSame([], $current);
        self::assertSame([], $pending);
    }

    public function testIncompleteDomainDoesNotPreserveResolvedObservationsInAnotherDomain(): void
    {
        $now = new \DateTimeImmutable('2026-01-02T00:00:00Z');
        $tracker = new ExposureWindowTracker();
        $core = $this->makeFinding('CORE', true, null, []);
        $package = Finding::fromArray(['target_type' => 'third_party'] + $this->makeFinding('PACKAGE', true, null, [])->toArray());
        [$both] = $tracker->track([$core, $package], $now);
        $previous = $this->snapshot($both);
        foreach (['core' => 'CORE', 'third_party' => 'PACKAGE'] as $domain => $id) {
            [, $pending] = $tracker->track([], $now, $previous, [$domain]);
            $key = $domain . ':' . $id;
            self::assertSame([$key], array_keys($pending));
            self::assertSame('2026-01-02T00:00:00+00:00', $pending[$key]['first']);
        }
    }

    /** @param list<Finding> $findings */
    private function snapshot(array $findings): ScanSnapshot
    {
        return new ScanSnapshot(
            '2026-01-01', ScanSnapshot::STATUS_CRITICAL_EXPOSURE,
            EnvironmentProfile::fromArray([]), FeedMetadata::fromArray([]), $findings, []
        );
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
