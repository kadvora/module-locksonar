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

class CloudRelayChannel implements NotificationChannelInterface
{
    public const CODE = 'cloud_relay';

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
        return $this->configProvider->isCloudRelayEnabled()
            && $this->isValidHttpsUrl($this->configProvider->getCloudRelayEndpointUrl())
            && $this->configProvider->getCloudRelayApiKey() !== null;
    }

    public function getRecipientProfile(): string
    {
        return $this->configProvider->getCloudRelayRecipientProfile();
    }

    public function send(ScanSnapshot $snapshot, string $eventType, string $recipientProfile): DeliveryResult
    {
        $basePayload = $this->messageFormatter->buildWebhookPayload(
            $snapshot,
            $eventType,
            $recipientProfile,
            $this->configProvider->getStoreLabel(),
            $this->configProvider->getBaseUrlHost()
        );
        $renderedMessage = $this->messageFormatter->formatPlainText($snapshot, $eventType, $recipientProfile);

        return $this->dispatchRelayPayload($basePayload, $renderedMessage, $eventType);
    }

    public function sendTest(): DeliveryResult
    {
        $storeLabel = $this->configProvider->getStoreLabel();
        $baseUrlHost = $this->configProvider->getBaseUrlHost();

        $basePayload = $this->messageFormatter->buildTestWebhookPayload(
            $storeLabel,
            $baseUrlHost,
            $this->getRecipientProfile()
        );
        $renderedMessage = $this->messageFormatter->formatTestPlainText(self::CODE, $storeLabel, $baseUrlHost);

        return $this->dispatchRelayPayload($basePayload, $renderedMessage, DeliveryResult::EVENT_TEST_ALERT);
    }

    /**
     * @param array<string, mixed> $basePayload
     */
    private function dispatchRelayPayload(
        array $basePayload,
        string $renderedMessage,
        string $eventType
    ): DeliveryResult {
        $endpointUrl = $this->configProvider->getCloudRelayEndpointUrl();
        if (!$this->isValidHttpsUrl($endpointUrl)) {
            return new DeliveryResult(
                self::CODE,
                false,
                'Cloud Relay endpoint URL must be a valid HTTPS URL.',
                null,
                $eventType
            );
        }

        $apiKey = $this->configProvider->getCloudRelayApiKey();
        if ($apiKey === null || $apiKey === '') {
            return new DeliveryResult(
                self::CODE,
                false,
                'Cloud Relay API key is not configured.',
                null,
                $eventType
            );
        }

        $storeIdentifier = $this->configProvider->getCloudRelayStoreIdentifier();
        $destinationPhone = $this->configProvider->getCloudRelayDestinationPhone();

        $payload = $basePayload;
        $payload['relay_metadata'] = [
            'store_identifier' => $storeIdentifier,
            'destination_phone' => $destinationPhone,
            'channel_hint' => $destinationPhone !== '' ? 'whatsapp' : 'agency_hub',
        ];
        $payload['rendered_message'] = $this->messageFormatter->sanitizeText($renderedMessage);

        try {
            $jsonBody = json_encode(
                $payload,
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
            );
        } catch (\Throwable) {
            return new DeliveryResult(
                self::CODE,
                false,
                'Failed to serialize Cloud Relay JSON payload.',
                null,
                $eventType
            );
        }

        $headers = [
            'Content-Type' => 'application/json; charset=utf-8',
            'Authorization' => 'Bearer ' . $apiKey,
            'X-LockSonar-Store-Id' => $storeIdentifier,
            'X-LockSonar-Event' => $eventType,
            'X-LockSonar-Schema-Version' => MessageFormatter::SCHEMA_VERSION,
            'X-LockSonar-Signature' => 'sha256=' . hash_hmac('sha256', $jsonBody, $apiKey),
        ];

        $response = $this->httpPostClient->postJson($endpointUrl, $jsonBody, $headers, 4);
        $statusCode = $response->getStatusCode() > 0 ? $response->getStatusCode() : null;

        if ($response->isSuccessful()) {
            return new DeliveryResult(
                self::CODE,
                true,
                'Cloud Relay alert delivered successfully.',
                $statusCode,
                $eventType
            );
        }

        $rawError = $response->getError()
            ?? sprintf('Cloud Relay endpoint returned HTTP %d.', $response->getStatusCode());
        $safeError = str_replace($apiKey, '[REDACTED]', $rawError);

        $this->logger->error(
            sprintf('[LockSonar] Cloud Relay delivery failed: %s', $safeError)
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
