<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Detector;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\StateStorageInterface;

class ExposureWindowTracker
{
    private const DEFAULT_HYGIENE_STEPS = [
        'Rotate all Magento Admin passwords, active API tokens, and OAuth integration secrets.',
        'Audit active Admin users and third-party integrations for unauthorized accounts or privilege changes.',
        'Review web server, PHP-FPM, and WAF access logs around the exposure window for indicators of compromise.',
        'Verify integrity of static assets, layout updates, and CMS blocks/templates for unauthorized scripts.',
    ];

    public function __construct(
        private readonly StateStorageInterface $stateStorage
    ) {
    }

    /**
     * Tracks first exposure timestamps for actively exploited findings, computes exposure_days,
     * and attaches post-patch hygiene checklists.
     *
     * @param list<Finding> $findings
     * @return list<Finding>
     */
    public function track(array $findings, ?\DateTimeImmutable $now = null): array
    {
        $currentTime = ($now ?? new \DateTimeImmutable('now', new \DateTimeZone('UTC')))
            ->setTimezone(new \DateTimeZone('UTC'));
        $nowIso = $currentTime->format(\DateTimeInterface::ATOM);

        $existingWindows = $this->stateStorage->getExposureWindows();
        $updatedWindows = [];
        $trackedFindings = [];

        foreach ($findings as $finding) {
            $isActivelyExposed = $finding->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE
                && $finding->isActivelyExploited();

            if (!$isActivelyExposed) {
                $trackedFindings[] = $finding;
                continue;
            }

            $id = $finding->getId();
            $firstExposedAt = $existingWindows[$id] ?? null;

            if ($firstExposedAt === null) {
                $feedReference = $this->parseDate($finding->getActivelyExploitedSince());
                if ($feedReference !== null && $feedReference->getTimestamp() <= $currentTime->getTimestamp()) {
                    $firstExposedAt = $feedReference->format(\DateTimeInterface::ATOM);
                } else {
                    $firstExposedAt = $nowIso;
                }
            }

            $updatedWindows[$id] = $firstExposedAt;

            $referenceTime = $this->parseDate($firstExposedAt) ?? $currentTime;
            $exposureDays = max(0, (int) floor(($currentTime->getTimestamp() - $referenceTime->getTimestamp()) / 86400));

            $hygieneSteps = $finding->getPostPatchHygieneSteps();
            $hygieneRequired = $finding->isPostPatchHygieneRequired() || $exposureDays >= 0;
            if ($hygieneSteps === []) {
                $hygieneSteps = self::DEFAULT_HYGIENE_STEPS;
            }

            $trackedFindings[] = $finding->withExposureWindow(
                $firstExposedAt,
                $exposureDays,
                $hygieneRequired,
                $hygieneSteps
            );
        }

        $this->stateStorage->saveExposureWindows($updatedWindows);

        return $trackedFindings;
    }

    private function parseDate(?string $value): ?\DateTimeImmutable
    {
        if ($value === null || trim($value) === '') {
            return null;
        }

        try {
            return (new \DateTimeImmutable(trim($value)))->setTimezone(new \DateTimeZone('UTC'));
        } catch (\Throwable) {
            return null;
        }
    }
}
