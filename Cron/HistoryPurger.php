<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Cron;

use Kadvora\LockSonar\Model\Feed\StateStorage;
use Magento\Framework\Lock\LockManagerInterface;

final class HistoryPurger
{
    public function __construct(
        private readonly StateStorage $storage,
        private readonly LockManagerInterface $lockManager
    ) {
    }

    public function execute(): void
    {
        $this->purge(false);
    }

    public function purge(bool $manual): bool
    {
        if (!$this->lockManager->lock('locksonar_scan', 0)) {
            return false;
        }
        try {
            $this->storage->purgeComparison($manual);
            return true;
        } finally {
            $this->lockManager->unlock('locksonar_scan');
        }
    }
}
