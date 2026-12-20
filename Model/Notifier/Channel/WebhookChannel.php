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

class WebhookChannel implements NotificationChannelInterface
{
    public const CODE = 'webhook';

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
        return $this->configProvider->isWebhookEnabled()
            && $this->urlGuard->isSyntacticallyAllowedUrl(
                $this->configProvider->getWebhookEndpointUrl(),
                ['https'],
                [443],
                false
            );
    }

    public function getRecipientProfile(): string
    {
        return $this->configProvider->getWebhookRecipientProfile();
    }

    public function send(ScanSnapshot $snapshot, string $eventType, string $recipientProfile): DeliveryResult
    {
        $technical = strtolower(trim($recipientProfile)) !== MessageFormatter::PROFILE_EXECUTIVE;
        $payload = $this->messageFormatter->buildWebhookPayload(
            $snapshot,
            $eventType,
            $recipientProfile,
            $this->configProvider->getStoreLabel($technical),
            $technical ? $this->configProvider->getBaseUrlHost() : ''
        );

        return $this->dispatchPayload($payload, $eventType);
    }

    public function sendTest(): DeliveryResult
    {
        $profile = $this->getRecipientProfile();
        $technical = $profile !== MessageFormatter::PROFILE_EXECUTIVE;
        $payload = $this->messageFormatter->buildTestWebhookPayload(
            $this->configProvider->getStoreLabel($technical),
            $technical ? $this->configProvider->getBaseUrlHost() : '',
            $profile
        );

        return $this->dispatchPayload($payload, DeliveryResult::EVENT_TEST_ALERT);
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function dispatchPayload(array $payload, string $eventType): DeliveryResult
    {
        $endpointUrl = $this->configProvider->getWebhookEndpointUrl();
        $validation = $this->urlGuard->validateUrl($endpointUrl, ['https'], [443], false);
        if (!$validation->isValid()) {
            return new DeliveryResult(
                self::CODE,
                false,
                'Webhook endpoint URL must be a valid public HTTPS (port 443) URL: '
                    . ($validation->getError() ?? 'blocked by SSRF guardrails.'),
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
            'X-LockSonar-Schema-Version' => (string) $payload['schema_version'],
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
        $safeError = $this->secretRedactor->redact($error, [$hmacSecret], [$endpointUrl]);

        $this->logger->error(
            sprintf(
                '[LockSonar] Webhook delivery failed (%s): %s',
                $this->secretRedactor->redactUrl($endpointUrl),
                $safeError
            )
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
