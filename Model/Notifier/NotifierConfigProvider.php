<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Notifier;

use Kadvora\LockSonar\Api\NotificationChannelInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Store\Model\Store;
use Magento\Store\Model\StoreManagerInterface;

class NotifierConfigProvider
{
    public const XML_PATH_STORE_LABEL = 'locksonar/general/store_label';
    public const XML_PATH_MIN_SEVERITY = 'locksonar/general/min_severity';
    public const XML_PATH_HEARTBEAT_ENABLED = 'locksonar/general/heartbeat_enabled';
    public const XML_PATH_WEEKLY_CRITICAL_REMINDER = 'locksonar/general/weekly_critical_reminder';

    public const XML_PATH_EMAIL_ENABLED = 'locksonar/alerts_email/enabled';
    public const XML_PATH_EMAIL_RECIPIENT_PROFILE = 'locksonar/alerts_email/recipient_profile';
    public const XML_PATH_EMAIL_RECIPIENTS = 'locksonar/alerts_email/recipients';
    public const XML_PATH_EMAIL_FROM_EMAIL = 'locksonar/alerts_email/from_email';
    public const XML_PATH_EMAIL_FROM_NAME = 'locksonar/alerts_email/from_name';
    public const XML_PATH_EMAIL_TRANSPORT_MODE = 'locksonar/alerts_email/transport_mode';
    public const XML_PATH_EMAIL_API_PROVIDER = 'locksonar/alerts_email/api_provider';
    public const XML_PATH_EMAIL_API_ENDPOINT = 'locksonar/alerts_email/api_endpoint';
    public const XML_PATH_EMAIL_API_KEY = 'locksonar/alerts_email/api_key';
    public const XML_PATH_EMAIL_SMTP_DSN = 'locksonar/alerts_email/smtp_dsn';

    public const XML_PATH_TELEGRAM_ENABLED = 'locksonar/alerts_telegram/enabled';
    public const XML_PATH_TELEGRAM_RECIPIENT_PROFILE = 'locksonar/alerts_telegram/recipient_profile';
    public const XML_PATH_TELEGRAM_BOT_TOKEN = 'locksonar/alerts_telegram/bot_token';
    public const XML_PATH_TELEGRAM_CHAT_ID = 'locksonar/alerts_telegram/chat_id';

    public const XML_PATH_WEBHOOK_ENABLED = 'locksonar/alerts_webhook/enabled';
    public const XML_PATH_WEBHOOK_RECIPIENT_PROFILE = 'locksonar/alerts_webhook/recipient_profile';
    public const XML_PATH_WEBHOOK_ENDPOINT_URL = 'locksonar/alerts_webhook/endpoint_url';
    public const XML_PATH_WEBHOOK_HMAC_SECRET = 'locksonar/alerts_webhook/hmac_secret';

    public const XML_PATH_CLOUD_RELAY_ENABLED = 'locksonar/alerts_cloud_relay/enabled';
    public const XML_PATH_CLOUD_RELAY_RECIPIENT_PROFILE = 'locksonar/alerts_cloud_relay/recipient_profile';
    public const XML_PATH_CLOUD_RELAY_ENDPOINT_URL = 'locksonar/alerts_cloud_relay/endpoint_url';
    public const XML_PATH_CLOUD_RELAY_API_KEY = 'locksonar/alerts_cloud_relay/api_key';
    public const XML_PATH_CLOUD_RELAY_STORE_IDENTIFIER = 'locksonar/alerts_cloud_relay/store_identifier';
    public const XML_PATH_CLOUD_RELAY_DESTINATION_PHONE = 'locksonar/alerts_cloud_relay/destination_phone';

    public const TRANSPORT_MAGENTO_NATIVE = 'magento_native';
    public const TRANSPORT_STANDALONE_API = 'standalone_api';
    public const TRANSPORT_STANDALONE_SMTP = 'standalone_smtp';

    public const API_PROVIDER_RESEND = 'resend';
    public const API_PROVIDER_POSTMARK = 'postmark';
    public const API_PROVIDER_SENDGRID = 'sendgrid';
    public const API_PROVIDER_BREVO = 'brevo';
    public const API_PROVIDER_CUSTOM = 'custom';

    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly EncryptorInterface $encryptor,
        private readonly StoreManagerInterface $storeManager
    ) {
    }

    public function getStoreLabel(bool $allowHostFallback = true): string
    {
        $configured = $this->getStringValue(self::XML_PATH_STORE_LABEL);
        if ($configured !== '') {
            return $configured;
        }

        try {
            $store = $this->storeManager->getStore();
            $name = trim((string) $store->getName());
            if ($name !== '') {
                return $name;
            }
        } catch (\Throwable) {
            // Fall back to the base host when the transport permits it.
        }

        $host = $allowHostFallback ? $this->getBaseUrlHost() : '';
        return $host !== '' ? $host : 'Magento Store';
    }

    public function getBaseUrlHost(): string
    {
        $candidates = [];

        try {
            $store = $this->storeManager->getStore();
            if ($store instanceof Store) {
                $url = $store->getBaseUrl();
                if (is_string($url) && trim($url) !== '') {
                    $candidates[] = trim($url);
                }
            }
        } catch (\Throwable) {
            // Fall back to scopeConfig URLs below
        }

        foreach (['web/secure/base_url', 'web/unsecure/base_url'] as $path) {
            $url = $this->getStringValue($path);
            if ($url !== '') {
                $candidates[] = $url;
            }
        }

        foreach ($candidates as $url) {
            $host = parse_url($url, PHP_URL_HOST);
            if (is_string($host) && trim($host) !== '') {
                return strtolower(trim($host));
            }
        }

        return 'localhost';
    }

    /**
     * Return a clean, secret-free origin URL (scheme://host[:port]) identifying the store.
     */
    public function getStoreBaseUrl(): string
    {
        $candidates = [];

        try {
            $store = $this->storeManager->getStore();
            if ($store instanceof Store) {
                $url = $store->getBaseUrl();
                if (is_string($url) && trim($url) !== '') {
                    $candidates[] = trim($url);
                }
            }
        } catch (\Throwable) {
            // Fall back to scopeConfig URLs below
        }

        foreach (['web/secure/base_url', 'web/unsecure/base_url'] as $path) {
            $url = $this->getStringValue($path);
            if ($url !== '') {
                $candidates[] = $url;
            }
        }

        foreach ($candidates as $url) {
            $parts = parse_url($url);
            if (!is_array($parts)) {
                continue;
            }
            $host = is_string($parts['host'] ?? null) ? strtolower(trim($parts['host'])) : '';
            if ($host === '') {
                continue;
            }
            $scheme = is_string($parts['scheme'] ?? null) ? strtolower(trim($parts['scheme'])) : 'https';
            if (!in_array($scheme, ['http', 'https'], true)) {
                $scheme = 'https';
            }
            $port = isset($parts['port']) ? (int) $parts['port'] : null;
            $portSuffix = ($port !== null && !(($scheme === 'https' && $port === 443) || ($scheme === 'http' && $port === 80)))
                ? ':' . $port
                : '';

            return $scheme . '://' . $host . $portSuffix;
        }

        return $this->getBaseUrlHost();
    }

    public function getMinSeverity(): string
    {
        $value = strtoupper($this->getStringValue(self::XML_PATH_MIN_SEVERITY));
        return in_array($value, ['CRITICAL', 'HIGH', 'IMPORTANT', 'MODERATE', 'LOW'], true)
            ? $value
            : 'IMPORTANT';
    }

    public function isHeartbeatEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_HEARTBEAT_ENABLED);
    }

    public function isWeeklyCriticalReminderEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_WEEKLY_CRITICAL_REMINDER);
    }

    public function isEmailEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_EMAIL_ENABLED);
    }

    public function getEmailRecipientProfile(): string
    {
        return $this->normalizeProfile($this->getStringValue(self::XML_PATH_EMAIL_RECIPIENT_PROFILE));
    }

    /**
     * @return list<string>
     */
    public function getEmailRecipients(): array
    {
        $raw = $this->getStringValue(self::XML_PATH_EMAIL_RECIPIENTS);
        if ($raw === '') {
            return [];
        }

        $parts = preg_split('/[\s,;]+/', $raw);
        if (!is_array($parts)) {
            return [];
        }

        $recipients = [];
        foreach ($parts as $part) {
            $email = trim($part);
            if ($email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL) !== false) {
                $recipients[] = $email;
            }
        }

        return array_values(array_unique($recipients));
    }

    public function getEmailFromAddress(): string
    {
        $configured = $this->getStringValue(self::XML_PATH_EMAIL_FROM_EMAIL);
        if ($configured !== '' && filter_var($configured, FILTER_VALIDATE_EMAIL) !== false) {
            return $configured;
        }

        $storeGeneral = $this->getStringValue('trans_email/ident_general/email');
        if ($storeGeneral !== '' && filter_var($storeGeneral, FILTER_VALIDATE_EMAIL) !== false) {
            return $storeGeneral;
        }

        $host = $this->getBaseUrlHost();
        if (!str_contains($host, '.')) {
            $host = 'localhost.localdomain';
        }

        return 'locksonar@' . $host;
    }

    public function getEmailFromName(): string
    {
        $configured = $this->getStringValue(self::XML_PATH_EMAIL_FROM_NAME);
        return $configured !== '' ? $configured : 'LockSonar Security';
    }

    public function getEmailTransportMode(): string
    {
        $mode = strtolower($this->getStringValue(self::XML_PATH_EMAIL_TRANSPORT_MODE));
        return in_array(
            $mode,
            [self::TRANSPORT_MAGENTO_NATIVE, self::TRANSPORT_STANDALONE_API, self::TRANSPORT_STANDALONE_SMTP],
            true
        ) ? $mode : self::TRANSPORT_MAGENTO_NATIVE;
    }

    public function getEmailApiProvider(): string
    {
        $provider = strtolower($this->getStringValue(self::XML_PATH_EMAIL_API_PROVIDER));
        if ($provider === '') {
            return '';
        }

        return in_array(
            $provider,
            [
                self::API_PROVIDER_RESEND,
                self::API_PROVIDER_POSTMARK,
                self::API_PROVIDER_SENDGRID,
                self::API_PROVIDER_BREVO,
                self::API_PROVIDER_CUSTOM,
            ],
            true
        ) ? $provider : '';
    }

    public function getEmailApiEndpoint(): string
    {
        return $this->getStringValue(self::XML_PATH_EMAIL_API_ENDPOINT);
    }

    public function getEmailApiKey(): ?string
    {
        return $this->getDecryptedValue(self::XML_PATH_EMAIL_API_KEY);
    }

    public function getEmailSmtpDsn(): ?string
    {
        return $this->getDecryptedValue(self::XML_PATH_EMAIL_SMTP_DSN);
    }

    public function isTelegramEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_TELEGRAM_ENABLED);
    }

    public function getTelegramRecipientProfile(): string
    {
        return $this->normalizeProfile($this->getStringValue(self::XML_PATH_TELEGRAM_RECIPIENT_PROFILE));
    }

    public function getTelegramBotToken(): ?string
    {
        return $this->getDecryptedValue(self::XML_PATH_TELEGRAM_BOT_TOKEN);
    }

    public function getTelegramChatId(): string
    {
        return $this->getStringValue(self::XML_PATH_TELEGRAM_CHAT_ID);
    }

    public function isWebhookEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_WEBHOOK_ENABLED);
    }

    public function getWebhookRecipientProfile(): string
    {
        return $this->normalizeProfile($this->getStringValue(self::XML_PATH_WEBHOOK_RECIPIENT_PROFILE));
    }

    public function getWebhookEndpointUrl(): string
    {
        return $this->decryptIfNeeded($this->getStringValue(self::XML_PATH_WEBHOOK_ENDPOINT_URL));
    }

    public function getWebhookHmacSecret(): ?string
    {
        return $this->getDecryptedValue(self::XML_PATH_WEBHOOK_HMAC_SECRET);
    }

    public function isCloudRelayEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_CLOUD_RELAY_ENABLED);
    }

    public function getCloudRelayRecipientProfile(): string
    {
        return $this->normalizeProfile($this->getStringValue(self::XML_PATH_CLOUD_RELAY_RECIPIENT_PROFILE));
    }

    public function getCloudRelayEndpointUrl(): string
    {
        return $this->getStringValue(self::XML_PATH_CLOUD_RELAY_ENDPOINT_URL);
    }

    public function getCloudRelayApiKey(): ?string
    {
        return $this->getDecryptedValue(self::XML_PATH_CLOUD_RELAY_API_KEY);
    }

    public function getCloudRelayStoreIdentifier(): string
    {
        $configured = $this->getStringValue(self::XML_PATH_CLOUD_RELAY_STORE_IDENTIFIER);
        return $configured !== '' ? $configured : $this->getBaseUrlHost();
    }

    public function getCloudRelayDestinationPhone(): string
    {
        return $this->getStringValue(self::XML_PATH_CLOUD_RELAY_DESTINATION_PHONE);
    }

    private function normalizeProfile(string $profile): string
    {
        $normalized = strtolower($profile);
        return $normalized === NotificationChannelInterface::PROFILE_EXECUTIVE
            ? NotificationChannelInterface::PROFILE_EXECUTIVE
            : NotificationChannelInterface::PROFILE_TECHNICAL;
    }

    private function getStringValue(string $xmlPath): string
    {
        $value = $this->scopeConfig->getValue($xmlPath);
        return is_scalar($value) ? trim((string) $value) : '';
    }

    private function decryptIfNeeded(string $raw): string
    {
        $trimmed = trim($raw);
        if ($trimmed === '') {
            return '';
        }

        if (str_starts_with(strtolower($trimmed), 'https://') || str_starts_with(strtolower($trimmed), 'http://')) {
            return $trimmed;
        }

        try {
            $decrypted = trim($this->encryptor->decrypt($trimmed));
            return $decrypted !== '' ? $decrypted : '';
        } catch (\Throwable) {
            return '';
        }
    }

    private function getDecryptedValue(string $xmlPath): ?string
    {
        $raw = $this->scopeConfig->getValue($xmlPath);
        if (!is_string($raw) || trim($raw) === '') {
            return null;
        }

        try {
            $decrypted = trim($this->encryptor->decrypt($raw));
            return $decrypted !== '' ? $decrypted : null;
        } catch (\Throwable) {
            return null;
        }
    }
}
