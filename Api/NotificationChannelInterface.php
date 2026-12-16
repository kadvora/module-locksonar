<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Api;

use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Model\Notifier\DeliveryResult;

interface NotificationChannelInterface
{
    public const PROFILE_TECHNICAL = 'technical';
    public const PROFILE_EXECUTIVE = 'executive';

    /**
     * Unique channel code (email, telegram, webhook, cloud_relay).
     */
    public function getCode(): string;

    /**
     * Whether this channel is enabled and has minimum required configuration.
     */
    public function isEnabled(): bool;

    /**
     * Recipient profile for message formatting (technical | executive).
     */
    public function getRecipientProfile(): string;

    /**
     * Dispatch a notification for a scan snapshot event.
     */
    public function send(ScanSnapshot $snapshot, string $eventType, string $recipientProfile): DeliveryResult;

    /**
     * Dispatch a synthetic connectivity test alert through this channel.
     */
    public function sendTest(): DeliveryResult;
}
