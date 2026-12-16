<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Api;

use Kadvora\LockSonar\Model\Feed\FeedFetchResult;

interface FeedClientInterface
{
    public function fetch(bool $allowFeedReset = false): FeedFetchResult;
}
