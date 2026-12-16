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

class TelegramChannel implements NotificationChannelInterface
{
    public const CODE = 'telegram';
    private const API_BASE_URL = 'https://api.telegram.org';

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
        return $this->configProvider->isTelegramEnabled()
            && $this->configProvider->getTelegramBotToken() !== null
            && $this->configProvider->getTelegramChatId() !== '';
    }

    public function getRecipientProfile(): string
    {
        return $this->configProvider->getTelegramRecipientProfile();
    }

    public function send(ScanSnapshot $snapshot, string $eventType, string $recipientProfile): DeliveryResult
    {
        $html = $this->messageFormatter->formatTelegramHtml($snapshot, $eventType, $recipientProfile);
        return $this->postMessage($html, $eventType);
    }

    public function sendTest(): DeliveryResult
    {
        $html = $this->messageFormatter->formatTestTelegramHtml(
            self::CODE,
            $this->configProvider->getStoreLabel(),
            $this->configProvider->getBaseUrlHost()
        );
        return $this->postMessage($html, DeliveryResult::EVENT_TEST_ALERT);
    }

    private function postMessage(string $telegramHtml, string $eventType): DeliveryResult
    {
        $botToken = $this->configProvider->getTelegramBotToken();
        $chatId = $this->configProvider->getTelegramChatId();

        if ($botToken === null || $botToken === '' || $chatId === '') {
            return new DeliveryResult(
                self::CODE,
                false,
                'Telegram bot token or chat ID is not configured.',
                null,
                $eventType
            );
        }

        if (preg_match('/[\r\n\s\/]/', $botToken) === 1) {
            return new DeliveryResult(
                self::CODE,
                false,
                'Telegram bot token contains invalid characters.',
                null,
                $eventType
            );
        }

        $url = self::API_BASE_URL . '/bot' . $botToken . '/sendMessage';

        try {
            $jsonBody = json_encode(
                [
                    'chat_id' => $chatId,
                    'text' => $telegramHtml,
                    'parse_mode' => 'HTML',
                    'disable_web_page_preview' => true,
                ],
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
            );
        } catch (\Throwable) {
            return new DeliveryResult(
                self::CODE,
                false,
                'Failed to serialize Telegram message payload.',
                null,
                $eventType
            );
        }

        $response = $this->httpPostClient->postJson($url, $jsonBody, [], 4);
        $statusCode = $response->getStatusCode() > 0 ? $response->getStatusCode() : null;

        if ($response->isSuccessful()) {
            $decoded = json_decode($response->getBody(), true);
            if (is_array($decoded) && array_key_exists('ok', $decoded) && $decoded['ok'] === false) {
                $description = is_string($decoded['description'] ?? null)
                    ? $this->scrubToken($decoded['description'], $botToken)
                    : 'Telegram API rejected message.';
                $this->logger->error(
                    sprintf('[LockSonar] Telegram API rejected message: %s', $description)
                );

                return new DeliveryResult(self::CODE, false, $description, $statusCode, $eventType);
            }

            return new DeliveryResult(
                self::CODE,
                true,
                'Telegram alert delivered successfully.',
                $statusCode,
                $eventType
            );
        }

        $rawError = $response->getError()
            ?? sprintf('Telegram API returned HTTP %d.', $response->getStatusCode());
        $safeError = $this->scrubToken($rawError, $botToken);

        $this->logger->error(
            sprintf('[LockSonar] Telegram delivery failed: %s', $safeError)
        );

        return new DeliveryResult(
            self::CODE,
            false,
            $safeError,
            $statusCode,
            $eventType
        );
    }

    private function scrubToken(string $text, string $botToken): string
    {
        $scrubbed = str_replace($botToken, '[REDACTED]', $text);
        $replaced = preg_replace('/bot[0-9A-Za-z:_-]+/i', 'bot[REDACTED]', $scrubbed);
        return is_string($replaced) ? $replaced : $scrubbed;
    }
}
