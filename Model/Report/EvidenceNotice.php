<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Report;

use Kadvora\LockSonar\Api\Data\ScanSnapshot;

final class EvidenceNotice
{
    public static function forAssessment(ScanSnapshot $snapshot): ?string
    {
        return match (true) {
            !$snapshot->hasAssessment() => 'No assessment available. Check the feed settings and try again.',
            $snapshot->getFailedAttemptAt() !== null => 'Counts and signature refer to the previous assessment. Keep unchecked findings open.',
            $snapshot->getCoverage()['status'] !== 'complete' =>
                'Keep unchecked findings open even when the count is zero. Ask the monitoring owner to verify the missing evidence.',
            default => null,
        };
    }
}
