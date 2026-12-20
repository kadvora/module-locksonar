<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Notifier\Channel;

use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\NotificationChannelInterface;
use Kadvora\LockSonar\Model\Notifier\DeliveryResult;
use Kadvora\LockSonar\Model\Notifier\HttpPostClientInterface;
use Kadvora\LockSonar\Model\Notifier\MessageFormatter;
use Kadvora\LockSonar\Model\Notifier\NotifierConfigProvider;
use Kadvora\LockSonar\Model\Security\OutboundUrlGuard;
use Kadvora\LockSonar\Model\Security\SecretRedactor;
use Psr\Log\LoggerInterface;

class CloudRelayChannel implements NotificationChannelInterface
{
    public const CODE = 'cloud_relay';

    private readonly OutboundUrlGuard $urlGuard;
    private readonly SecretRedactor $secretRedactor;

    public function __construct(
        private readonly NotifierConfigProvider $configProvider,
        private readonly MessageFormatter $messageFormatter,
        private readonly HttpPostClientInterface $httpPostClient,
        private readonly LoggerInterface $logger,
        ?OutboundUrlGuard $urlGuard = null,
        ?SecretRedactor $secretRedactor = null
    ) {
        $this->urlGuard = $urlGuard ?? new OutboundUrlGuard();
        $this->secretRedactor = $secretRedactor ?? new SecretRedactor();
    }

    public function getCode(): string
    {
        return self::CODE;
    }

    public function isEnabled(): bool
    {
        return $this->configProvider->isCloudRelayEnabled()
            && $this->urlGuard->isSyntacticallyAllowedUrl(
                $this->configProvider->getCloudRelayEndpointUrl(),
                ['https'],
                [443],
                false
            )
            && $this->configProvider->getCloudRelayApiKey() !== null;
    }

    public function getRecipientProfile(): string
    {
        return $this->configProvider->getCloudRelayRecipientProfile();
    }

    public function send(ScanSnapshot $snapshot, string $eventType, string $recipientProfile): DeliveryResult
    {
        $technical = strtolower(trim($recipientProfile)) !== MessageFormatter::PROFILE_EXECUTIVE;
        $storeLabel = $this->configProvider->getStoreLabel($technical);
        $basePayload = $this->messageFormatter->buildWebhookPayload(
            $snapshot,
            $eventType,
            $recipientProfile,
            $storeLabel,
            $technical ? $this->configProvider->getBaseUrlHost() : ''
        );
        $renderedMessage = $this->messageFormatter->formatPlainText(
            $snapshot,
            $eventType,
            $recipientProfile,
            $storeLabel,
            $technical ? $this->configProvider->getStoreBaseUrl() : ''
        );

        return $this->dispatchRelayPayload($basePayload, $renderedMessage, $eventType);
    }

    public function sendTest(): DeliveryResult
    {
        $profile = $this->getRecipientProfile();
        $technical = $profile !== MessageFormatter::PROFILE_EXECUTIVE;
        $storeLabel = $this->configProvider->getStoreLabel($technical);
        $baseUrlHost = $technical ? $this->configProvider->getBaseUrlHost() : '';

        $basePayload = $this->messageFormatter->buildTestWebhookPayload(
            $storeLabel,
            $baseUrlHost,
            $profile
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
        $validation = $this->urlGuard->validateUrl($endpointUrl, ['https'], [443], false);
        if (!$validation->isValid()) {
            return new DeliveryResult(
                self::CODE,
                false,
                'Cloud Relay endpoint URL must be a valid public HTTPS (port 443) URL: '
                    . ($validation->getError() ?? 'blocked by SSRF guardrails.'),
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
            'X-LockSonar-Schema-Version' => (string) $payload['schema_version'],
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
        $safeError = $this->secretRedactor->redact($rawError, [$apiKey], [$endpointUrl]);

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
}
