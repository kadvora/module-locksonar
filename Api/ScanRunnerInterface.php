<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Api;

use Kadvora\LockSonar\Api\Data\ScanSnapshot;

interface ScanRunnerInterface
{
    public function run(bool $allowFeedReset = false): ScanSnapshot;
}
