<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Notifier\Channel;

use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\NotificationChannelInterface;
use Kadvora\LockSonar\Model\Notifier\DeliveryResult;
use Kadvora\LockSonar\Model\Notifier\HttpPostClientInterface;
use Kadvora\LockSonar\Model\Notifier\MagentoNativeMailSender;
use Kadvora\LockSonar\Model\Notifier\MessageFormatter;
use Kadvora\LockSonar\Model\Notifier\NotifierConfigProvider;
use Kadvora\LockSonar\Model\Notifier\SmtpClient;
use Kadvora\LockSonar\Model\Security\OutboundUrlGuard;
use Kadvora\LockSonar\Model\Security\SecretRedactor;
use Psr\Log\LoggerInterface;

class EmailChannel implements NotificationChannelInterface
{
    public const CODE = 'email';

    private const PROVIDER_ENDPOINTS = [
        NotifierConfigProvider::API_PROVIDER_RESEND => 'https://api.resend.com/emails',
        NotifierConfigProvider::API_PROVIDER_POSTMARK => 'https://api.postmarkapp.com/email',
        NotifierConfigProvider::API_PROVIDER_SENDGRID => 'https://api.sendgrid.com/v3/mail/send',
        NotifierConfigProvider::API_PROVIDER_BREVO => 'https://api.brevo.com/v3/smtp/email',
    ];

    private readonly OutboundUrlGuard $urlGuard;
    private readonly SecretRedactor $secretRedactor;

    public function __construct(
        private readonly NotifierConfigProvider $configProvider,
        private readonly MessageFormatter $messageFormatter,
        private readonly HttpPostClientInterface $httpPostClient,
        private readonly SmtpClient $smtpClient,
        private readonly MagentoNativeMailSender $nativeMailSender,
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
        return $this->configProvider->isEmailEnabled()
            && $this->configProvider->getEmailRecipients() !== [];
    }

    public function getRecipientProfile(): string
    {
        return $this->configProvider->getEmailRecipientProfile();
    }

    public function send(ScanSnapshot $snapshot, string $eventType, string $recipientProfile): DeliveryResult
    {
        $storeLabel = $this->configProvider->getStoreLabel();
        $storeUrl = $this->configProvider->getStoreBaseUrl();
        $subject = $this->messageFormatter->formatSubject($snapshot, $eventType, $recipientProfile, $storeLabel);
        $plainBody = $this->messageFormatter->formatPlainText($snapshot, $eventType, $recipientProfile, $storeLabel, $storeUrl);
        $htmlBody = $this->messageFormatter->formatHtml($snapshot, $eventType, $recipientProfile, $storeLabel, $storeUrl);

        return $this->deliverEmail($subject, $plainBody, $htmlBody, $eventType);
    }

    public function sendTest(): DeliveryResult
    {
        $storeLabel = $this->configProvider->getStoreLabel();
        $baseUrlHost = $this->configProvider->getBaseUrlHost();
        $subject = $this->messageFormatter->sanitizeText(
            sprintf('[%s] LockSonar Connectivity Test Alert', $storeLabel)
        );
        $plainBody = $this->messageFormatter->formatTestPlainText(self::CODE, $storeLabel, $baseUrlHost);
        $htmlBody = $this->messageFormatter->formatTestHtml(self::CODE, $storeLabel, $baseUrlHost);

        return $this->deliverEmail($subject, $plainBody, $htmlBody, DeliveryResult::EVENT_TEST_ALERT);
    }

    private function deliverEmail(
        string $subject,
        string $plainBody,
        string $htmlBody,
        string $eventType
    ): DeliveryResult {
        $recipients = $this->configProvider->getEmailRecipients();
        if ($recipients === []) {
            return new DeliveryResult(
                self::CODE,
                false,
                'No valid email recipients configured.',
                null,
                $eventType
            );
        }

        $fromEmail = $this->configProvider->getEmailFromAddress();
        $fromName = $this->configProvider->getEmailFromName();
        $mode = $this->configProvider->getEmailTransportMode();

        return match ($mode) {
            NotifierConfigProvider::TRANSPORT_STANDALONE_API => $this->deliverViaStandaloneApi(
                $fromEmail,
                $fromName,
                $recipients,
                $subject,
                $plainBody,
                $htmlBody,
                $eventType
            ),
            NotifierConfigProvider::TRANSPORT_STANDALONE_SMTP => $this->deliverViaStandaloneSmtp(
                $fromEmail,
                $fromName,
                $recipients,
                $subject,
                $plainBody,
                $htmlBody,
                $eventType
            ),
            default => $this->deliverViaMagentoNative(
                $fromEmail,
                $fromName,
                $recipients,
                $subject,
                $plainBody,
                $htmlBody,
                $eventType
            ),
        };
    }

    /**
     * @param list<string> $recipients
     */
    private function deliverViaMagentoNative(
        string $fromEmail,
        string $fromName,
        array $recipients,
        string $subject,
        string $plainBody,
        string $htmlBody,
        string $eventType
    ): DeliveryResult {
        try {
            $this->nativeMailSender->send(
                $fromEmail,
                $fromName,
                $recipients,
                $subject,
                $plainBody,
                $htmlBody
            );

            return new DeliveryResult(
                self::CODE,
                true,
                sprintf('Email delivered via Magento native transport to %d recipient(s).', count($recipients)),
                null,
                $eventType
            );
        } catch (\Throwable $exception) {
            $safeMessage = $this->secretRedactor->redact($exception->getMessage());
            $this->logger->error(
                sprintf('[LockSonar] Email (magento_native) delivery failed: %s', $safeMessage)
            );

            return new DeliveryResult(
                self::CODE,
                false,
                'Magento native email transport failed: ' . $safeMessage,
                null,
                $eventType
            );
        }
    }

    /**
     * @param list<string> $recipients
     */
    private function deliverViaStandaloneApi(
        string $fromEmail,
        string $fromName,
        array $recipients,
        string $subject,
        string $plainBody,
        string $htmlBody,
        string $eventType
    ): DeliveryResult {
        $provider = $this->configProvider->getEmailApiProvider();
        $configuredEndpoint = $this->configProvider->getEmailApiEndpoint();

        $supportedProviders = [
            NotifierConfigProvider::API_PROVIDER_RESEND,
            NotifierConfigProvider::API_PROVIDER_POSTMARK,
            NotifierConfigProvider::API_PROVIDER_SENDGRID,
            NotifierConfigProvider::API_PROVIDER_BREVO,
            NotifierConfigProvider::API_PROVIDER_CUSTOM,
        ];
        if (!in_array($provider, $supportedProviders, true)) {
            return new DeliveryResult(
                self::CODE,
                false,
                'Unsupported or unconfigured standalone email API provider. No credentials were transmitted.',
                null,
                $eventType
            );
        }

        if ($provider === NotifierConfigProvider::API_PROVIDER_CUSTOM) {
            $endpoint = $configuredEndpoint;
        } else {
            $endpoint = $configuredEndpoint !== ''
                ? $configuredEndpoint
                : self::PROVIDER_ENDPOINTS[$provider];
        }

        $validation = $this->urlGuard->validateUrl($endpoint, ['https'], [443], false);
        if (!$validation->isValid()) {
            return new DeliveryResult(
                self::CODE,
                false,
                'Standalone Email API endpoint must be a valid public HTTPS (port 443) URL: '
                    . ($validation->getError() ?? 'blocked by SSRF guardrails.'),
                null,
                $eventType
            );
        }

        $apiKey = $this->configProvider->getEmailApiKey();
        if ($provider !== NotifierConfigProvider::API_PROVIDER_CUSTOM && ($apiKey === null || $apiKey === '')) {
            return new DeliveryResult(
                self::CODE,
                false,
                sprintf('Missing API key for email provider "%s".', $provider),
                null,
                $eventType
            );
        }

        $headers = ['Content-Type' => 'application/json; charset=utf-8'];
        $fromFormatted = sprintf('%s <%s>', $fromName, $fromEmail);

        if ($provider === NotifierConfigProvider::API_PROVIDER_RESEND) {
            $headers['Authorization'] = 'Bearer ' . (string) $apiKey;
            $payload = [
                'from' => $fromFormatted,
                'to' => $recipients,
                'subject' => $subject,
                'html' => $htmlBody,
                'text' => $plainBody,
            ];
        } elseif ($provider === NotifierConfigProvider::API_PROVIDER_POSTMARK) {
            $headers['X-Postmark-Server-Token'] = (string) $apiKey;
            $payload = [
                'From' => $fromFormatted,
                'To' => implode(', ', $recipients),
                'Subject' => $subject,
                'HtmlBody' => $htmlBody,
                'TextBody' => $plainBody,
                'MessageStream' => 'outbound',
            ];
        } elseif ($provider === NotifierConfigProvider::API_PROVIDER_SENDGRID) {
            $headers['Authorization'] = 'Bearer ' . (string) $apiKey;
            $payload = [
                'personalizations' => [
                    [
                        'to' => array_map(
                            static fn (string $email): array => ['email' => $email],
                            $recipients
                        ),
                    ],
                ],
                'from' => [
                    'email' => $fromEmail,
                    'name' => $fromName,
                ],
                'subject' => $subject,
                'content' => [
                    [
                        'type' => 'text/plain',
                        'value' => $plainBody,
                    ],
                    [
                        'type' => 'text/html',
                        'value' => $htmlBody,
                    ],
                ],
            ];
        } elseif ($provider === NotifierConfigProvider::API_PROVIDER_BREVO) {
            $headers['api-key'] = (string) $apiKey;
            $payload = [
                'sender' => [
                    'name' => $fromName,
                    'email' => $fromEmail,
                ],
                'to' => array_map(
                    static fn (string $email): array => ['email' => $email],
                    $recipients
                ),
                'subject' => $subject,
                'htmlContent' => $htmlBody,
                'textContent' => $plainBody,
            ];
        } elseif ($provider === NotifierConfigProvider::API_PROVIDER_CUSTOM) {
            if ($apiKey !== null && $apiKey !== '') {
                $headers['Authorization'] = 'Bearer ' . $apiKey;
            }
            $payload = [
                'from' => [
                    'name' => $fromName,
                    'email' => $fromEmail,
                ],
                'to' => $recipients,
                'subject' => $subject,
                'html' => $htmlBody,
                'text' => $plainBody,
            ];
        } else {
            return new DeliveryResult(
                self::CODE,
                false,
                'Unsupported standalone email API provider. No credentials were transmitted.',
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
                'Failed to serialize email API payload.',
                null,
                $eventType
            );
        }

        $response = $this->httpPostClient->postJson($endpoint, $jsonBody, $headers, 4);
        $statusCode = $response->getStatusCode() > 0 ? $response->getStatusCode() : null;

        if ($response->isSuccessful()) {
            return new DeliveryResult(
                self::CODE,
                true,
                sprintf('Email delivered via %s API to %d recipient(s).', $provider, count($recipients)),
                $statusCode,
                $eventType
            );
        }

        $errorMessage = $this->secretRedactor->redact(
            $response->getError() ?? sprintf('HTTP %d from %s API.', $response->getStatusCode(), $provider),
            [$apiKey],
            [$endpoint]
        );
        $this->logger->error(
            sprintf('[LockSonar] Email (standalone_api:%s) delivery failed: %s', $provider, $errorMessage)
        );

        return new DeliveryResult(
            self::CODE,
            false,
            $errorMessage,
            $statusCode,
            $eventType
        );
    }

    /**
     * @param list<string> $recipients
     */
    private function deliverViaStandaloneSmtp(
        string $fromEmail,
        string $fromName,
        array $recipients,
        string $subject,
        string $plainBody,
        string $htmlBody,
        string $eventType
    ): DeliveryResult {
        $dsn = $this->configProvider->getEmailSmtpDsn();
        if ($dsn === null || $dsn === '') {
            return new DeliveryResult(
                self::CODE,
                false,
                'Standalone SMTP DSN is not configured.',
                null,
                $eventType
            );
        }

        try {
            $this->smtpClient->send(
                $dsn,
                $fromEmail,
                $fromName,
                $recipients,
                $subject,
                $plainBody,
                $htmlBody
            );

            return new DeliveryResult(
                self::CODE,
                true,
                sprintf('Email delivered via standalone SMTP to %d recipient(s).', count($recipients)),
                null,
                $eventType
            );
        } catch (\Throwable $exception) {
            $safeMessage = $this->secretRedactor->redact(
                $exception->getMessage(),
                $this->secretRedactor->extractDsnSecrets($dsn)
            );
            $this->logger->error(
                sprintf('[LockSonar] Email (standalone_smtp) delivery failed: %s', $safeMessage)
            );

            return new DeliveryResult(
                self::CODE,
                false,
                'Standalone SMTP delivery failed: ' . $safeMessage,
                null,
                $eventType
            );
        }
    }
}
