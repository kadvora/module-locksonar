<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Notifier\Channel;

use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\NotificationChannelInterface;
use Kadvora\LockSonar\Model\Notifier\DeliveryResult;
use Kadvora\LockSonar\Model\Notifier\HttpPostClientInterface;
use Kadvora\LockSonar\Model\Notifier\MessageFormatter;
use Kadvora\LockSonar\Model\Notifier\NotifierConfigProvider;
use Psr\Log\LoggerInterface;

class WebhookChannel implements NotificationChannelInterface
{
    public const CODE = 'webhook';

    public function __construct(
        private readonly NotifierConfigProvider $configProvider,
        private readonly MessageFormatter $messageFormatter,
        private readonly HttpPostClientInterface $httpPostClient,
        private readonly LoggerInterface $logger
    ) {
    }

    public function getCode(): string
    {
        return self::CODE;
    }

    public function isEnabled(): bool
    {
        return $this->configProvider->isWebhookEnabled()
            && $this->isValidHttpsUrl($this->configProvider->getWebhookEndpointUrl());
    }

    public function getRecipientProfile(): string
    {
        return $this->configProvider->getWebhookRecipientProfile();
    }

    public function send(ScanSnapshot $snapshot, string $eventType, string $recipientProfile): DeliveryResult
    {
        $payload = $this->messageFormatter->buildWebhookPayload(
            $snapshot,
            $eventType,
            $recipientProfile,
            $this->configProvider->getStoreLabel(),
            $this->configProvider->getBaseUrlHost()
        );

        return $this->dispatchPayload($payload, $eventType);
    }

    public function sendTest(): DeliveryResult
    {
        $payload = $this->messageFormatter->buildTestWebhookPayload(
            $this->configProvider->getStoreLabel(),
            $this->configProvider->getBaseUrlHost(),
            $this->getRecipientProfile()
        );

        return $this->dispatchPayload($payload, DeliveryResult::EVENT_TEST_ALERT);
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function dispatchPayload(array $payload, string $eventType): DeliveryResult
    {
        $endpointUrl = $this->configProvider->getWebhookEndpointUrl();
        if (!$this->isValidHttpsUrl($endpointUrl)) {
            return new DeliveryResult(
                self::CODE,
                false,
                'Webhook endpoint URL must be a valid HTTPS URL.',
                null,
                $eventType
            );
        }

        try {
            $jsonBody = json_encode(
                $payload,
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
            );
        } catch (\Throwable) {
            return new DeliveryResult(
                self::CODE,
                false,
                'Failed to serialize webhook JSON payload.',
                null,
                $eventType
            );
        }

        $headers = [
            'Content-Type' => 'application/json; charset=utf-8',
            'X-LockSonar-Event' => $eventType,
            'X-LockSonar-Schema-Version' => MessageFormatter::SCHEMA_VERSION,
        ];

        $hmacSecret = $this->configProvider->getWebhookHmacSecret();
        if ($hmacSecret !== null && $hmacSecret !== '') {
            $headers['X-LockSonar-Signature'] = 'sha256=' . hash_hmac('sha256', $jsonBody, $hmacSecret);
        }

        $response = $this->httpPostClient->postJson($endpointUrl, $jsonBody, $headers, 4);
        $statusCode = $response->getStatusCode() > 0 ? $response->getStatusCode() : null;

        if ($response->isSuccessful()) {
            return new DeliveryResult(
                self::CODE,
                true,
                'Webhook alert delivered successfully.',
                $statusCode,
                $eventType
            );
        }

        $error = $response->getError()
            ?? sprintf('Webhook endpoint returned HTTP %d.', $response->getStatusCode());
        $safeError = $hmacSecret !== null && $hmacSecret !== ''
            ? str_replace($hmacSecret, '[REDACTED]', $error)
            : $error;

        $this->logger->error(
            sprintf('[LockSonar] Webhook delivery failed: %s', $safeError)
        );

        return new DeliveryResult(
            self::CODE,
            false,
            $safeError,
            $statusCode,
            $eventType
        );
    }

    private function isValidHttpsUrl(string $url): bool
    {
        if ($url === '' || filter_var($url, FILTER_VALIDATE_URL) === false) {
            return false;
        }

        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        $host = trim((string) parse_url($url, PHP_URL_HOST));

        return $scheme === 'https' && $host !== '';
    }
}
