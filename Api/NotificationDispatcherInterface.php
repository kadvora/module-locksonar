<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Api;

use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Model\Notifier\DeliveryResult;

interface NotificationDispatcherInterface
{
    /**
     * Evaluate deduplication rules and dispatch notifications across enabled channels.
     *
     * @param ScanSnapshot $snapshot
     * @param \DateTimeImmutable|null $now
     * @return array<string, DeliveryResult>
     */
    public function dispatchSnapshot(ScanSnapshot $snapshot, ?\DateTimeImmutable $now = null): array;

    /**
     * Send a connectivity test alert to a specific channel code.
     */
    public function sendTestAlert(string $channelCode): DeliveryResult;
}
