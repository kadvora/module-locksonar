<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Detector;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;

class ExposureWindowTracker
{
    private const DEFAULT_HYGIENE_STEPS = [
        'Rotate all Magento Admin passwords, active API tokens, and OAuth integration secrets.',
        'Audit active Admin users and third-party integrations for unauthorized accounts or privilege changes.',
        'Review web server, PHP-FPM, and WAF access logs around the exposure window for indicators of compromise.',
        'Verify integrity of static assets, layout updates, and CMS blocks/templates for unauthorized scripts.',
    ];

    /**
     * Project from the last committed assessment. The caller saves the result once.
     * @param list<Finding> $findings
     * @param list<string> $uncertainDomains
     * @param array<string,string> $unmeasured Observation key to original evidence digest, empty if unknown.
     * @return array{list<Finding>,array<string,array{domain:string,first:?string,last?:string,id:string,basis?:string}>}
     */
    public function track(
        array $findings,
        \DateTimeImmutable $now,
        ?ScanSnapshot $previous = null,
        array $uncertainDomains = [],
        array $unmeasured = []
    ): array {
        $currentTime = $now->setTimezone(new \DateTimeZone('UTC'));
        $pending = $previous?->getUnobserved() ?? [];
        $prior = [];
        foreach ($previous?->getFindings() ?? [] as $old) {
            $prior[$old->getObservationKey()] = $old;
        }
        $trackedFindings = [];

        foreach ($findings as $finding) {
            $key = $finding->getObservationKey();
            $old = $prior[$key] ?? null;
            $missing = $pending[$key] ?? null;
            unset($pending[$key], $prior[$key]);
            $isActivelyExposed = $finding->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE
                && $finding->isActivelyExploited();

            $referenceTime = $this->parseDate($missing['first'] ?? $old?->getFirstExposedAt());
            $interrupted = $missing !== null || $old?->hasObservationGap()
                || $previous?->getFailedAttemptAt() !== null
                || ($old !== null && (isset($unmeasured[$key]) || $old->getStatus() !== $finding->getStatus()));
            if ($referenceTime === null || $referenceTime > $currentTime) {
                $referenceTime = $currentTime;
                $interrupted = $missing !== null || $old !== null;
            }
            $firstExposedAt = $referenceTime->format(\DateTimeInterface::ATOM);
            $exposureDays = $interrupted ? null : max(0, (int) floor(($currentTime->getTimestamp() - $referenceTime->getTimestamp()) / 86400));

            $hygieneSteps = $finding->getPostPatchHygieneSteps();
            if ($isActivelyExposed && $hygieneSteps === []) {
                $hygieneSteps = self::DEFAULT_HYGIENE_STEPS;
            }

            $trackedFindings[] = $finding->withExposureWindow(
                $firstExposedAt,
                $exposureDays,
                $isActivelyExposed || $finding->isPostPatchHygieneRequired(),
                $hygieneSteps
            );
        }

        foreach ($prior as $key => $old) {
            $pending[$key] = [
                'id' => $old->getId(),
                'domain' => $old->getObservationDomain(),
                'basis' => $unmeasured[$key] ?? '',
                'first' => $old->getFirstExposedAt(),
                'last' => $previous->getScannedAt(),
            ];
        }
        foreach ($pending as $key => $entry) {
            if (!isset($unmeasured[$key]) && !in_array($entry['domain'], $uncertainDomains, true)) {
                unset($pending[$key]);
            }
        }
        return [$trackedFindings, $pending];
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
