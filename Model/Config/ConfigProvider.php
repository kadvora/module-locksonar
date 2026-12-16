<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Config;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Encryption\EncryptorInterface;

class ConfigProvider
{
    public const XML_PATH_ENABLED = 'locksonar/general/enabled';
    public const XML_PATH_CRON_FREQUENCY = 'locksonar/general/cron_frequency';
    public const XML_PATH_MIN_SEVERITY = 'locksonar/general/min_severity';
    public const XML_PATH_HEARTBEAT_ENABLED = 'locksonar/general/heartbeat_enabled';

    public const XML_PATH_FEED_MODE = 'locksonar/feed/mode';
    public const XML_PATH_FEED_URL = 'locksonar/feed/feed_url';
    public const XML_PATH_SIGNATURE_URL = 'locksonar/feed/signature_url';
    public const XML_PATH_PUBLIC_KEY_HEX = 'locksonar/feed/public_key_hex';
    public const XML_PATH_BEARER_TOKEN = 'locksonar/feed/bearer_token';
    public const XML_PATH_STALE_THRESHOLD_HOURS = 'locksonar/feed/stale_threshold_hours';

    public const XML_PATH_ALERT_EMAIL_ENABLED = 'locksonar/alerts/email_enabled';
    public const XML_PATH_ALERT_EMAIL_RECIPIENTS = 'locksonar/alerts/email_recipients';
    public const XML_PATH_ALERT_SLACK_WEBHOOK = 'locksonar/alerts/slack_webhook_url';
    public const XML_PATH_ALERT_TEAMS_WEBHOOK = 'locksonar/alerts/teams_webhook_url';
    public const XML_PATH_ALERT_GENERIC_WEBHOOK = 'locksonar/alerts/webhook_url';

    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly EncryptorInterface $encryptor
    ) {
    }

    public function isEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_ENABLED);
    }

    public function getCronFrequency(): string
    {
        $value = $this->scopeConfig->getValue(self::XML_PATH_CRON_FREQUENCY);
        return is_string($value) && $value !== '' ? trim($value) : '6h';
    }

    public function getMinSeverity(): string
    {
        $value = $this->scopeConfig->getValue(self::XML_PATH_MIN_SEVERITY);
        return is_string($value) && $value !== '' ? strtoupper(trim($value)) : 'IMPORTANT';
    }

    public function isHeartbeatEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_HEARTBEAT_ENABLED);
    }

    public function getFeedMode(): string
    {
        $value = $this->scopeConfig->getValue(self::XML_PATH_FEED_MODE);
        return is_string($value) && $value !== '' ? trim($value) : 'community';
    }

    public function getFeedUrl(): string
    {
        $value = $this->scopeConfig->getValue(self::XML_PATH_FEED_URL);
        return is_string($value) && trim($value) !== '' ? trim($value) : 'http://feed/feed-v1.json';
    }

    public function getSignatureUrl(): string
    {
        $value = $this->scopeConfig->getValue(self::XML_PATH_SIGNATURE_URL);
        return is_string($value) && trim($value) !== '' ? trim($value) : 'http://feed/feed-v1.json.sig';
    }

    public function getPublicKeyHex(): string
    {
        $value = $this->scopeConfig->getValue(self::XML_PATH_PUBLIC_KEY_HEX);
        return is_string($value) ? trim($value) : '';
    }

    public function getBearerToken(): ?string
    {
        return $this->getDecryptedValue(self::XML_PATH_BEARER_TOKEN);
    }

    public function getStaleThresholdHours(): int
    {
        $value = $this->scopeConfig->getValue(self::XML_PATH_STALE_THRESHOLD_HOURS);
        $hours = is_numeric($value) ? (int) $value : 72;
        return $hours > 0 ? $hours : 72;
    }

    public function isEmailAlertEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_ALERT_EMAIL_ENABLED);
    }

    /**
     * @return list<string>
     */
    public function getEmailRecipients(): array
    {
        $value = $this->scopeConfig->getValue(self::XML_PATH_ALERT_EMAIL_RECIPIENTS);
        if (!is_string($value) || trim($value) === '') {
            return [];
        }

        $parts = preg_split('/[\s,;]+/', trim($value));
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

        return $recipients;
    }

    public function getSlackWebhookUrl(): ?string
    {
        return $this->getDecryptedValue(self::XML_PATH_ALERT_SLACK_WEBHOOK);
    }

    public function getTeamsWebhookUrl(): ?string
    {
        return $this->getDecryptedValue(self::XML_PATH_ALERT_TEAMS_WEBHOOK);
    }

    public function getGenericWebhookUrl(): ?string
    {
        return $this->getDecryptedValue(self::XML_PATH_ALERT_GENERIC_WEBHOOK);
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
