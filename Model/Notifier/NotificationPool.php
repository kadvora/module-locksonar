<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Notifier;

use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\NotificationChannelInterface;
use Kadvora\LockSonar\Api\NotificationDispatcherInterface;
use Kadvora\LockSonar\Model\Security\SecretRedactor;
use Psr\Log\LoggerInterface;

class NotificationPool implements NotificationDispatcherInterface
{
    /** @var array<string, NotificationChannelInterface> */
    private array $channels = [];

    private readonly SecretRedactor $secretRedactor;

    /**
     * @param AlertDeduplicator $deduplicator
     * @param LoggerInterface $logger
     * @param array<int|string, NotificationChannelInterface> $channels
     * @param SecretRedactor|null $secretRedactor
     */
    public function __construct(
        private readonly AlertDeduplicator $deduplicator,
        private readonly LoggerInterface $logger,
        array $channels = [],
        ?SecretRedactor $secretRedactor = null,
        private readonly bool $scheduled = false
    ) {
        $this->secretRedactor = $secretRedactor ?? new SecretRedactor();
        foreach ($channels as $channel) {
            if ($channel instanceof NotificationChannelInterface) {
                $this->channels[strtolower($channel->getCode())] = $channel;
            }
        }
    }

    /**
     * @inheritDoc
     */
    public function dispatchSnapshot(ScanSnapshot $snapshot, ?\DateTimeImmutable $now = null): array
    {
        // The scan lock encloses planning, transport and persistence of all receipts.
        $now ??= new \DateTimeImmutable('now');
        $enabledChannels = [];

        foreach ($this->channels as $code => $channel) {
            if ($channel->isEnabled()) {
                $enabledChannels[] = $code;
            }
        }

        $results = [];
        foreach ($this->deduplicator->planDeliveries($snapshot, $enabledChannels, $now, $this->scheduled) as $code => $eventType) {
            $channel = $this->channels[$code];
            $this->deduplicator->beginAttempt($eventType, $code, $now);

            try {
                $result = $channel->send($snapshot, $eventType, $channel->getRecipientProfile());
            } catch (\Throwable $exception) {
                $safeMessage = $this->secretRedactor->redact($exception->getMessage());
                $this->logger->error(
                    sprintf(
                        '[LockSonar] Unhandled exception in notification channel "%s": %s',
                        $code,
                        $safeMessage
                    )
                );
                $result = new DeliveryResult(
                    $code,
                    false,
                    'Channel threw an unexpected exception: ' . $safeMessage,
                    null,
                    $eventType
                );
            }

            $results[$code] = $result;
            if ($result->isSuccess()) {
                $this->deduplicator->acknowledgeAttempt($eventType, $code, $now);
            }

            $this->logger->info(
                sprintf(
                    '[LockSonar] Notification channel=%s event=%s success=%s http_status=%s',
                    $code,
                    $eventType,
                    $result->isSuccess() ? 'true' : 'false',
                    $result->getHttpStatus() !== null ? (string) $result->getHttpStatus() : 'n/a'
                )
            );
        }

        return $results;
    }

    public function sendTestAlert(string $channelCode): DeliveryResult
    {
        $normalizedCode = strtolower(trim($channelCode));
        if (!isset($this->channels[$normalizedCode])) {
            return new DeliveryResult(
                $normalizedCode,
                false,
                sprintf('Unknown notification channel "%s".', $normalizedCode),
                null,
                DeliveryResult::EVENT_TEST_ALERT
            );
        }

        try {
            $result = $this->channels[$normalizedCode]->sendTest();
        } catch (\Throwable $exception) {
            $safeMessage = $this->secretRedactor->redact($exception->getMessage());
            $this->logger->error(
                sprintf(
                    '[LockSonar] Test alert failed on channel "%s": %s',
                    $normalizedCode,
                    $safeMessage
                )
            );

            return new DeliveryResult(
                $normalizedCode,
                false,
                'Test alert failed with an unexpected error: ' . $safeMessage,
                null,
                DeliveryResult::EVENT_TEST_ALERT
            );
        }

        $this->logger->info(
            sprintf(
                '[LockSonar] Test alert channel=%s success=%s http_status=%s',
                $normalizedCode,
                $result->isSuccess() ? 'true' : 'false',
                $result->getHttpStatus() !== null ? (string) $result->getHttpStatus() : 'n/a'
            )
        );

        return $result;
    }
}
