<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Notifier;

final class DeliveryResult
{
    public const EVENT_SECURITY_ALERT = 'security_alert';
    public const EVENT_WEEKLY_REMINDER = 'weekly_reminder';
    public const EVENT_CRON_HEARTBEAT = 'cron_heartbeat';
    public const EVENT_TEST_ALERT = 'test_alert';

    public function __construct(
        private readonly string $channel,
        private readonly bool $success,
        private readonly string $message,
        private readonly ?int $httpStatus = null,
        private readonly string $eventType = self::EVENT_SECURITY_ALERT
    ) {
    }

    public function getChannel(): string
    {
        return $this->channel;
    }

    public function isSuccess(): bool
    {
        return $this->success;
    }

    public function getMessage(): string
    {
        return $this->message;
    }

    public function getHttpStatus(): ?int
    {
        return $this->httpStatus;
    }

    public function getEventType(): string
    {
        return $this->eventType;
    }

    /**
     * @return array{
     *     channel: string,
     *     success: bool,
     *     message: string,
     *     http_status: int|null,
     *     event_type: string
     * }
     */
    public function toArray(): array
    {
        return [
            'channel' => $this->channel,
            'success' => $this->success,
            'message' => $this->message,
            'http_status' => $this->httpStatus,
            'event_type' => $this->eventType,
        ];
    }
}
