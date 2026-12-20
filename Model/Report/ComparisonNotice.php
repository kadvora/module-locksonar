<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Report;

use Kadvora\LockSonar\Api\Data\ScanSnapshot;

final class ComparisonNotice
{
    public static function unavailable(ScanSnapshot $snapshot): string
    {
        return match (true) {
            $snapshot->getFailedAttemptAt() !== null => 'Comparison unavailable because the latest refresh failed.',
            $snapshot->hasOversizedComparison() => 'Comparison unavailable. The summary exceeded 128 KiB. Current findings are still available.',
            default => 'Comparison unavailable. A recent comparable assessment is required.',
        };
    }
}
