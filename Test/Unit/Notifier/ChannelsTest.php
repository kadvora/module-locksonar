<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Notifier;

use Kadvora\LockSonar\Api\Data\EnvironmentProfile;
use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\NotificationChannelInterface;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Feed\HttpResponse;
use Kadvora\LockSonar\Model\Notifier\AlertDeduplicator;
use Kadvora\LockSonar\Model\Notifier\Channel\CloudRelayChannel;
use Kadvora\LockSonar\Model\Notifier\Channel\EmailChannel;
use Kadvora\LockSonar\Model\Notifier\Channel\TelegramChannel;
use Kadvora\LockSonar\Model\Notifier\Channel\WebhookChannel;
use Kadvora\LockSonar\Model\Notifier\DeliveryResult;
use Kadvora\LockSonar\Model\Notifier\HttpPostClientInterface;
use Kadvora\LockSonar\Model\Notifier\MagentoNativeMailSender;
use Kadvora\LockSonar\Model\Notifier\MessageFormatter;
use Kadvora\LockSonar\Model\Notifier\NotificationPool;
use Kadvora\LockSonar\Model\Notifier\NotifierConfigProvider;
use Kadvora\LockSonar\Model\Notifier\SmtpClient;
use Kadvora\LockSonar\Model\Security\OutboundUrlGuard;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Store\Model\StoreManagerInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Psr\Log\NullLogger;

final class ChannelsTest extends TestCase
{
    public function testEmailChannelMagentoNativeMode(): void
    {
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_STORE_LABEL => 'Store Alpha',
            NotifierConfigProvider::XML_PATH_EMAIL_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_EMAIL_RECIPIENTS => 'secops@example.com, ciso@example.com',
            NotifierConfigProvider::XML_PATH_EMAIL_FROM_EMAIL => 'alerts@example.com',
            NotifierConfigProvider::XML_PATH_EMAIL_FROM_NAME => 'LockSonar Bot',
            NotifierConfigProvider::XML_PATH_EMAIL_TRANSPORT_MODE => NotifierConfigProvider::TRANSPORT_MAGENTO_NATIVE,
        ]);

        $nativeSender = $this->createMock(MagentoNativeMailSender::class);
        $nativeSender->expects(self::once())
            ->method('send')
            ->with(
                'alerts@example.com',
                'LockSonar Bot',
                ['secops@example.com', 'ciso@example.com'],
                self::stringContains('Store Alpha'),
                self::stringContains('APSB25-94'),
                self::stringContains('APSB25-94')
            );

        $channel = new EmailChannel(
            $config,
            new MessageFormatter(),
            $this->createStub(HttpPostClientInterface::class),
            $this->createStub(SmtpClient::class),
            $nativeSender,
            new NullLogger()
        );

        self::assertTrue($channel->isEnabled());
        $result = $channel->send($this->makeSnapshot(), AlertDeduplicator::EVENT_SECURITY_ALERT, 'technical');
        self::assertTrue($result->isSuccess());
        self::assertSame('email', $result->getChannel());
        self::assertSame(AlertDeduplicator::EVENT_SECURITY_ALERT, $result->getEventType());
    }

    public function testEmailChannelStandaloneApiResendAndHttpsPort443Validation(): void
    {
        $apiKey = 're_live_SUPER_SECRET_KEY_12345';
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_STORE_LABEL => 'Store Beta',
            NotifierConfigProvider::XML_PATH_EMAIL_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_EMAIL_RECIPIENTS => 'ops@example.com',
            NotifierConfigProvider::XML_PATH_EMAIL_FROM_EMAIL => 'security@example.com',
            NotifierConfigProvider::XML_PATH_EMAIL_TRANSPORT_MODE => NotifierConfigProvider::TRANSPORT_STANDALONE_API,
            NotifierConfigProvider::XML_PATH_EMAIL_API_PROVIDER => NotifierConfigProvider::API_PROVIDER_RESEND,
            NotifierConfigProvider::XML_PATH_EMAIL_API_KEY => $apiKey,
        ]);

        $captured = [];
        $httpClient = $this->createStub(HttpPostClientInterface::class);
        $httpClient->method('postJson')->willReturnCallback(
            static function (string $url, string $jsonBody, array $headers, int $timeout) use (&$captured): HttpResponse {
                $captured = compact('url', 'jsonBody', 'headers', 'timeout');
                return new HttpResponse(200, '{"id":"msg_123"}');
            }
        );

        $channel = new EmailChannel(
            $config,
            new MessageFormatter(),
            $httpClient,
            $this->createStub(SmtpClient::class),
            $this->createStub(MagentoNativeMailSender::class),
            new NullLogger(),
            $this->createTestUrlGuard()
        );

        $result = $channel->send($this->makeSnapshot(), AlertDeduplicator::EVENT_SECURITY_ALERT, 'technical');
        self::assertTrue($result->isSuccess());
        self::assertSame(200, $result->getHttpStatus());
        self::assertSame('https://api.resend.com/emails', $captured['url']);
        self::assertSame('Bearer ' . $apiKey, $captured['headers']['Authorization']);
        self::assertSame(4, $captured['timeout']);

        $decoded = json_decode($captured['jsonBody'], true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(['ops@example.com'], $decoded['to']);
        self::assertArrayHasKey('html', $decoded);
        self::assertArrayHasKey('text', $decoded);

        // Non-HTTPS endpoint must be rejected
        $badConfig = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_EMAIL_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_EMAIL_RECIPIENTS => 'ops@example.com',
            NotifierConfigProvider::XML_PATH_EMAIL_TRANSPORT_MODE => NotifierConfigProvider::TRANSPORT_STANDALONE_API,
            NotifierConfigProvider::XML_PATH_EMAIL_API_PROVIDER => NotifierConfigProvider::API_PROVIDER_CUSTOM,
            NotifierConfigProvider::XML_PATH_EMAIL_API_ENDPOINT => 'http://insecure.example.com/mail',
        ]);
        $badChannel = new EmailChannel(
            $badConfig,
            new MessageFormatter(),
            $this->createStub(HttpPostClientInterface::class),
            $this->createStub(SmtpClient::class),
            $this->createStub(MagentoNativeMailSender::class),
            new NullLogger(),
            $this->createTestUrlGuard()
        );
        $badResult = $badChannel->sendTest();
        self::assertFalse($badResult->isSuccess());
        self::assertStringContainsString('HTTPS', $badResult->getMessage());
    }

    public function testEmailChannelSendGridSupportAndUnknownProviderFailsClosedWithoutResendFallback(): void
    {
        $sendgridKey = 'SG.secret_sendgrid_key_555';
        $sgConfig = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_EMAIL_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_EMAIL_RECIPIENTS => 'secops@example.com, lead@example.com',
            NotifierConfigProvider::XML_PATH_EMAIL_FROM_EMAIL => 'alerts@example.com',
            NotifierConfigProvider::XML_PATH_EMAIL_FROM_NAME => 'LockSonar SOC',
            NotifierConfigProvider::XML_PATH_EMAIL_TRANSPORT_MODE => NotifierConfigProvider::TRANSPORT_STANDALONE_API,
            NotifierConfigProvider::XML_PATH_EMAIL_API_PROVIDER => NotifierConfigProvider::API_PROVIDER_SENDGRID,
            NotifierConfigProvider::XML_PATH_EMAIL_API_KEY => $sendgridKey,
        ]);

        $capturedSg = [];
        $httpSg = $this->createStub(HttpPostClientInterface::class);
        $httpSg->method('postJson')->willReturnCallback(
            static function (string $url, string $jsonBody, array $headers) use (&$capturedSg): HttpResponse {
                $capturedSg = compact('url', 'jsonBody', 'headers');
                return new HttpResponse(202, '');
            }
        );

        $sgChannel = new EmailChannel(
            $sgConfig,
            new MessageFormatter(),
            $httpSg,
            $this->createStub(SmtpClient::class),
            $this->createStub(MagentoNativeMailSender::class),
            new NullLogger(),
            $this->createTestUrlGuard()
        );
        $sgResult = $sgChannel->sendTest();
        self::assertTrue($sgResult->isSuccess());
        self::assertSame(202, $sgResult->getHttpStatus());
        self::assertSame('https://api.sendgrid.com/v3/mail/send', $capturedSg['url']);
        self::assertSame('Bearer ' . $sendgridKey, $capturedSg['headers']['Authorization']);
        $sgBody = json_decode($capturedSg['jsonBody'], true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(
            [['email' => 'secops@example.com'], ['email' => 'lead@example.com']],
            $sgBody['personalizations'][0]['to']
        );
        self::assertSame('alerts@example.com', $sgBody['from']['email']);
        self::assertSame('LockSonar SOC', $sgBody['from']['name']);
        self::assertSame('text/plain', $sgBody['content'][0]['type']);
        self::assertSame('text/html', $sgBody['content'][1]['type']);

        // Unknown provider MUST fail closed and NEVER send credentials to Resend or any endpoint
        $unknownConfig = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_EMAIL_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_EMAIL_RECIPIENTS => 'secops@example.com',
            NotifierConfigProvider::XML_PATH_EMAIL_TRANSPORT_MODE => NotifierConfigProvider::TRANSPORT_STANDALONE_API,
            NotifierConfigProvider::XML_PATH_EMAIL_API_PROVIDER => 'unknown_provider_xyz',
            NotifierConfigProvider::XML_PATH_EMAIL_API_KEY => 'super_secret_key_must_not_leave',
        ]);
        self::assertSame('', $unknownConfig->getEmailApiProvider());

        $neverCalledHttp = $this->createMock(HttpPostClientInterface::class);
        $neverCalledHttp->expects(self::never())->method('postJson');

        $unknownChannel = new EmailChannel(
            $unknownConfig,
            new MessageFormatter(),
            $neverCalledHttp,
            $this->createStub(SmtpClient::class),
            $this->createStub(MagentoNativeMailSender::class),
            new NullLogger(),
            $this->createTestUrlGuard()
        );
        $unknownResult = $unknownChannel->sendTest();
        self::assertFalse($unknownResult->isSuccess());
        self::assertStringContainsString('Unsupported', $unknownResult->getMessage());
    }

    public function testEmailChannelStandaloneSmtpAndDsnParsing(): void
    {
        $secretDsn = 'smtps://mailer:TopSecretP%40ss@smtp.example.com:465';

        $smtpClientReal = new SmtpClient();
        $parsed = $smtpClientReal->parseDsn($secretDsn);
        self::assertSame('smtps', $parsed['scheme']);
        self::assertSame('smtp.example.com', $parsed['host']);
        self::assertSame(465, $parsed['port']);
        self::assertSame('mailer', $parsed['username']);
        self::assertSame('TopSecretP@ss', $parsed['password']);

        $parsedMailpit = $smtpClientReal->parseDsn('smtp://mailpit:1025');
        self::assertSame('smtp', $parsedMailpit['scheme']);
        self::assertSame('mailpit', $parsedMailpit['host']);
        self::assertSame(1025, $parsedMailpit['port']);
        self::assertNull($parsedMailpit['username']);

        // Plaintext smtp:// with credentials MUST be rejected (LOW-04)
        $plaintextAuthRejected = false;
        try {
            $smtpClientReal->parseDsn('smtp://user:pass@smtp.example.com:25');
        } catch (\InvalidArgumentException $exception) {
            $plaintextAuthRejected = true;
            self::assertStringContainsString('prohibited', $exception->getMessage());
        }
        self::assertTrue($plaintextAuthRejected, 'Plaintext smtp:// with user:pass must throw InvalidArgumentException.');

        // SSRF targets (disallowed ports & metadata/loopback hosts) MUST be rejected by SmtpClient::send()
        $guardedSmtp = new SmtpClient($this->createTestUrlGuard());
        foreach (['smtp://169.254.169.254:25', 'smtp://127.0.0.1:1025', 'smtp://mailpit:6379'] as $blockedDsn) {
            $blocked = false;
            try {
                $guardedSmtp->send($blockedDsn, 'a@example.com', 'LS', ['b@example.com'], 'sub', 'plain', '<p>html</p>');
            } catch (\InvalidArgumentException) {
                $blocked = true;
            }
            self::assertTrue($blocked, sprintf('SmtpClient must reject SSRF target DSN: %s', $blockedDsn));
        }

        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_EMAIL_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_EMAIL_RECIPIENTS => 'ops@example.com',
            NotifierConfigProvider::XML_PATH_EMAIL_FROM_EMAIL => 'locksonar@example.com',
            NotifierConfigProvider::XML_PATH_EMAIL_TRANSPORT_MODE => NotifierConfigProvider::TRANSPORT_STANDALONE_SMTP,
            NotifierConfigProvider::XML_PATH_EMAIL_SMTP_DSN => $secretDsn,
        ]);

        $smtpMock = $this->createMock(SmtpClient::class);
        $smtpMock->expects(self::once())
            ->method('send')
            ->with(
                $secretDsn,
                'locksonar@example.com',
                'LockSonar Security',
                ['ops@example.com'],
                self::callback('is_string'),
                self::callback('is_string'),
                self::callback('is_string')
            );

        $channel = new EmailChannel(
            $config,
            new MessageFormatter(),
            $this->createStub(HttpPostClientInterface::class),
            $smtpMock,
            $this->createStub(MagentoNativeMailSender::class),
            new NullLogger()
        );

        $result = $channel->sendTest();
        self::assertTrue($result->isSuccess());
        self::assertSame(DeliveryResult::EVENT_TEST_ALERT, $result->getEventType());

        // Verify SMTP failure never leaks raw DSN or password in DeliveryResult or logs
        $logger = $this->createMemoryLogger();
        $failingSmtp = $this->createStub(SmtpClient::class);
        $failingSmtp->method('send')->willThrowException(
            new \RuntimeException('Connection error for ' . $secretDsn)
        );
        $failingChannel = new EmailChannel(
            $config,
            new MessageFormatter(),
            $this->createStub(HttpPostClientInterface::class),
            $failingSmtp,
            $this->createStub(MagentoNativeMailSender::class),
            $logger
        );
        $failResult = $failingChannel->sendTest();
        self::assertFalse($failResult->isSuccess());
        self::assertStringNotContainsString($secretDsn, $failResult->getMessage());
        self::assertStringNotContainsString('TopSecret', $failResult->getMessage());
        self::assertStringNotContainsString($secretDsn, implode("\n", $logger->messages));
    }

    public function testEmailChannelStandaloneApiPostmarkAndBrevoHeaders(): void
    {
        $postmarkKey = 'pm-server-token-secret-111';
        $postmarkConfig = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_EMAIL_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_EMAIL_RECIPIENTS => 'a@example.com,b@example.com',
            NotifierConfigProvider::XML_PATH_EMAIL_FROM_EMAIL => 'from@example.com',
            NotifierConfigProvider::XML_PATH_EMAIL_TRANSPORT_MODE => NotifierConfigProvider::TRANSPORT_STANDALONE_API,
            NotifierConfigProvider::XML_PATH_EMAIL_API_PROVIDER => NotifierConfigProvider::API_PROVIDER_POSTMARK,
            NotifierConfigProvider::XML_PATH_EMAIL_API_KEY => $postmarkKey,
        ]);

        $capturedPostmark = [];
        $httpPostmark = $this->createStub(HttpPostClientInterface::class);
        $httpPostmark->method('postJson')->willReturnCallback(
            static function (string $url, string $jsonBody, array $headers) use (&$capturedPostmark): HttpResponse {
                $capturedPostmark = compact('url', 'jsonBody', 'headers');
                return new HttpResponse(200, '{"ErrorCode":0}');
            }
        );

        $pmChannel = new EmailChannel(
            $postmarkConfig,
            new MessageFormatter(),
            $httpPostmark,
            $this->createStub(SmtpClient::class),
            $this->createStub(MagentoNativeMailSender::class),
            new NullLogger(),
            $this->createTestUrlGuard()
        );
        self::assertTrue($pmChannel->sendTest()->isSuccess());
        self::assertSame('https://api.postmarkapp.com/email', $capturedPostmark['url']);
        self::assertSame($postmarkKey, $capturedPostmark['headers']['X-Postmark-Server-Token']);

        $brevoKey = 'xkeysib-secret-222';
        $brevoConfig = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_EMAIL_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_EMAIL_RECIPIENTS => 'a@example.com',
            NotifierConfigProvider::XML_PATH_EMAIL_FROM_EMAIL => 'from@example.com',
            NotifierConfigProvider::XML_PATH_EMAIL_TRANSPORT_MODE => NotifierConfigProvider::TRANSPORT_STANDALONE_API,
            NotifierConfigProvider::XML_PATH_EMAIL_API_PROVIDER => NotifierConfigProvider::API_PROVIDER_BREVO,
            NotifierConfigProvider::XML_PATH_EMAIL_API_KEY => $brevoKey,
        ]);

        $capturedBrevo = [];
        $httpBrevo = $this->createStub(HttpPostClientInterface::class);
        $httpBrevo->method('postJson')->willReturnCallback(
            static function (string $url, string $jsonBody, array $headers) use (&$capturedBrevo): HttpResponse {
                $capturedBrevo = compact('url', 'jsonBody', 'headers');
                return new HttpResponse(201, '{"messageId":"abc"}');
            }
        );

        $brevoChannel = new EmailChannel(
            $brevoConfig,
            new MessageFormatter(),
            $httpBrevo,
            $this->createStub(SmtpClient::class),
            $this->createStub(MagentoNativeMailSender::class),
            new NullLogger(),
            $this->createTestUrlGuard()
        );
        self::assertTrue($brevoChannel->sendTest()->isSuccess());
        self::assertSame('https://api.brevo.com/v3/smtp/email', $capturedBrevo['url']);
        self::assertSame($brevoKey, $capturedBrevo['headers']['api-key']);
    }

    public function testTelegramChannelUrlPayloadAndZeroTokenLeakOnError(): void
    {
        $botToken = '99887766:AAH_SUPER_SECRET_BOT_TOKEN_XYZ';
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_TELEGRAM_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_TELEGRAM_BOT_TOKEN => $botToken,
            NotifierConfigProvider::XML_PATH_TELEGRAM_CHAT_ID => '-1001234567890',
            NotifierConfigProvider::XML_PATH_TELEGRAM_RECIPIENT_PROFILE => 'technical',
        ]);

        $captured = [];
        $httpSuccess = $this->createStub(HttpPostClientInterface::class);
        $httpSuccess->method('postJson')->willReturnCallback(
            static function (string $url, string $jsonBody, array $headers, int $timeout) use (&$captured): HttpResponse {
                $captured = compact('url', 'jsonBody', 'headers', 'timeout');
                return new HttpResponse(200, '{"ok":true,"result":{"message_id":42}}');
            }
        );

        $channel = new TelegramChannel($config, new MessageFormatter(), $httpSuccess, new NullLogger());
        self::assertTrue($channel->isEnabled());
        $okResult = $channel->send($this->makeSnapshot(), AlertDeduplicator::EVENT_SECURITY_ALERT, 'technical');

        self::assertTrue($okResult->isSuccess());
        self::assertSame('https://api.telegram.org/bot' . $botToken . '/sendMessage', $captured['url']);
        self::assertSame(4, $captured['timeout']);

        $payload = json_decode($captured['jsonBody'], true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('-1001234567890', $payload['chat_id']);
        self::assertSame('HTML', $payload['parse_mode']);
        self::assertTrue($payload['disable_web_page_preview']);
        self::assertStringContainsString('CVE-2025-54236', $payload['text']);

        // Simulate cURL error containing the secret token URL -> MUST NOT leak into logs or DeliveryResult
        $logger = $this->createMemoryLogger();
        $httpFailure = $this->createStub(HttpPostClientInterface::class);
        $httpFailure->method('postJson')->willReturn(
            new HttpResponse(
                0,
                '',
                'Could not resolve host for https://api.telegram.org/bot' . $botToken . '/sendMessage'
            )
        );

        $failingChannel = new TelegramChannel($config, new MessageFormatter(), $httpFailure, $logger);
        $failResult = $failingChannel->sendTest();

        self::assertFalse($failResult->isSuccess());
        self::assertStringNotContainsString($botToken, $failResult->getMessage());
        self::assertStringNotContainsString($botToken, implode("\n", $logger->messages));

        // Telegram HTTP 200 with {"ok":false} must be treated as failed delivery
        $httpRejected = $this->createStub(HttpPostClientInterface::class);
        $httpRejected->method('postJson')->willReturn(
            new HttpResponse(200, '{"ok":false,"description":"Bad Request: chat not found"}')
        );
        $rejectedChannel = new TelegramChannel($config, new MessageFormatter(), $httpRejected, new NullLogger());
        $rejectedResult = $rejectedChannel->sendTest();
        self::assertFalse($rejectedResult->isSuccess());
        self::assertStringContainsString('chat not found', $rejectedResult->getMessage());

        // Malformed Telegram bot token format must be rejected before HTTP call
        $badTokenConfig = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_TELEGRAM_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_TELEGRAM_BOT_TOKEN => 'not_a_valid_telegram_token',
            NotifierConfigProvider::XML_PATH_TELEGRAM_CHAT_ID => '-1001234567890',
        ]);
        $neverHttp = $this->createMock(HttpPostClientInterface::class);
        $neverHttp->expects(self::never())->method('postJson');
        $badTokenChannel = new TelegramChannel($badTokenConfig, new MessageFormatter(), $neverHttp, new NullLogger());
        $badTokenResult = $badTokenChannel->sendTest();
        self::assertFalse($badTokenResult->isSuccess());
        self::assertStringContainsString('format is invalid', $badTokenResult->getMessage());
    }

    public function testTelegramExecutiveDeliveryOmitsTheStoreOriginAndFindingDetails(): void
    {
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_TELEGRAM_BOT_TOKEN => '12345:synthetic_token',
            NotifierConfigProvider::XML_PATH_TELEGRAM_CHAT_ID => '-1001234567890',
            'web/secure/base_url' => 'https://private-store.example/',
        ]);
        $payload = [];
        $httpClient = $this->createStub(HttpPostClientInterface::class);
        $httpClient->method('postJson')->willReturnCallback(
            static function (string $url, string $jsonBody) use (&$payload): HttpResponse {
                $payload = json_decode($jsonBody, true, 512, JSON_THROW_ON_ERROR);
                return new HttpResponse(200, '{"ok":true}');
            }
        );
        $channel = new TelegramChannel($config, new MessageFormatter(), $httpClient, new NullLogger());
        $result = $channel->send($this->makeSnapshot(), AlertDeduplicator::EVENT_SECURITY_ALERT, 'executive');

        self::assertTrue($result->isSuccess());
        self::assertStringContainsString('Magento Store', $payload['text']);
        self::assertStringNotContainsString('private-store.example', $payload['text']);
        self::assertStringNotContainsString('CVE-2025-54236', $payload['text']);
    }

    public function testWebhookChannelHmacSignatureVerifiedByteForByte(): void
    {
        $hmacSecret = 'whsec_super_secret_hmac_key_999';
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_STORE_LABEL => 'Store Gamma',
            NotifierConfigProvider::XML_PATH_WEBHOOK_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_WEBHOOK_ENDPOINT_URL => 'https://hooks.soc.example/locksonar',
            NotifierConfigProvider::XML_PATH_WEBHOOK_HMAC_SECRET => $hmacSecret,
            NotifierConfigProvider::XML_PATH_WEBHOOK_RECIPIENT_PROFILE => 'executive',
            'web/secure/base_url' => 'https://shop.gamma.example/',
        ]);

        $captured = [];
        $httpClient = $this->createStub(HttpPostClientInterface::class);
        $httpClient->method('postJson')->willReturnCallback(
            static function (string $url, string $jsonBody, array $headers, int $timeout) use (&$captured): HttpResponse {
                $captured = compact('url', 'jsonBody', 'headers', 'timeout');
                return new HttpResponse(202, '{"accepted":true}');
            }
        );

        $channel = new WebhookChannel(
            $config,
            new MessageFormatter(),
            $httpClient,
            new NullLogger(),
            $this->createTestUrlGuard()
        );
        self::assertTrue($channel->isEnabled());
        self::assertSame('executive', $channel->getRecipientProfile());

        $result = $channel->send($this->makeSnapshot(), AlertDeduplicator::EVENT_SECURITY_ALERT, 'executive');
        self::assertTrue($result->isSuccess());
        self::assertSame(202, $result->getHttpStatus());
        self::assertSame('https://hooks.soc.example/locksonar', $captured['url']);

        // Byte-for-byte HMAC-SHA256 verification over exact wire JSON bytes
        $expectedSignature = 'sha256=' . hash_hmac('sha256', $captured['jsonBody'], $hmacSecret);
        self::assertSame($expectedSignature, $captured['headers']['X-LockSonar-Signature']);
        self::assertSame('security_alert', $captured['headers']['X-LockSonar-Event']);
        self::assertSame('2.0', $captured['headers']['X-LockSonar-Schema-Version']);

        $decoded = json_decode($captured['jsonBody'], true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('Store Gamma', $decoded['store_context']['store_label']);
        self::assertSame(['store_label' => 'Store Gamma'], $decoded['store_context']);
        self::assertArrayNotHasKey('active_findings', $decoded);
        self::assertArrayNotHasKey('posture_alerts', $decoded);
        self::assertSame('executive', $decoded['recipient_profile']);

        // Webhook error redacts secret URL path/query and supports encrypted endpoint_url
        $secretWebhookUrl = 'https://hooks.soc.example/services/T111/B222/SUPERSECRETTOKEN?key=abc';
        $scopeEnc = $this->createStub(ScopeConfigInterface::class);
        $scopeEnc->method('getValue')->willReturnCallback(
            static fn (string $path): mixed => match ($path) {
                NotifierConfigProvider::XML_PATH_WEBHOOK_ENABLED => '1',
                NotifierConfigProvider::XML_PATH_WEBHOOK_ENDPOINT_URL => '0:3:ENCRYPTED_WEBHOOK_BLOB',
                NotifierConfigProvider::XML_PATH_WEBHOOK_HMAC_SECRET => '0:3:ENCRYPTED_HMAC',
                default => null,
            }
        );
        $scopeEnc->method('isSetFlag')->willReturnCallback(
            static fn (string $path): bool => $path === NotifierConfigProvider::XML_PATH_WEBHOOK_ENABLED
        );
        $encryptor = $this->createStub(EncryptorInterface::class);
        $encryptor->method('decrypt')->willReturnCallback(
            static fn (string $val): string => match ($val) {
                '0:3:ENCRYPTED_WEBHOOK_BLOB' => $secretWebhookUrl,
                '0:3:ENCRYPTED_HMAC' => $hmacSecret,
                default => $val,
            }
        );
        $encConfig = new NotifierConfigProvider($scopeEnc, $encryptor, $this->createStub(StoreManagerInterface::class));
        self::assertSame($secretWebhookUrl, $encConfig->getWebhookEndpointUrl());

        $webhookLogger = $this->createMemoryLogger();
        $failingWebhookHttp = $this->createStub(HttpPostClientInterface::class);
        $failingWebhookHttp->method('postJson')->willReturn(
            new HttpResponse(500, '', 'POST failed to ' . $secretWebhookUrl . ' with ' . $hmacSecret)
        );
        $encWebhookChannel = new WebhookChannel(
            $encConfig,
            new MessageFormatter(),
            $failingWebhookHttp,
            $webhookLogger,
            $this->createTestUrlGuard()
        );
        $failWebhookResult = $encWebhookChannel->sendTest();
        self::assertFalse($failWebhookResult->isSuccess());
        self::assertStringNotContainsString('SUPERSECRETTOKEN', $failWebhookResult->getMessage());
        self::assertStringNotContainsString($hmacSecret, $failWebhookResult->getMessage());
        self::assertStringContainsString('https://hooks.soc.example/[REDACTED]', $failWebhookResult->getMessage());
        self::assertStringNotContainsString('SUPERSECRETTOKEN', implode("\n", $webhookLogger->messages));

        // SSRF metadata target rejected by WebhookChannel before HTTP call
        $ssrfConfig = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_WEBHOOK_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_WEBHOOK_ENDPOINT_URL => 'https://169.254.169.254/latest/meta-data/',
        ]);
        $neverHttp = $this->createMock(HttpPostClientInterface::class);
        $neverHttp->expects(self::never())->method('postJson');
        $ssrfChannel = new WebhookChannel(
            $ssrfConfig,
            new MessageFormatter(),
            $neverHttp,
            new NullLogger(),
            $this->createTestUrlGuard()
        );
        self::assertFalse($ssrfChannel->isEnabled());
        self::assertFalse($ssrfChannel->sendTest()->isSuccess());
    }

    public function testCloudRelayChannelHttpContractAndHeaders(): void
    {
        $apiKey = 'lsk_relay_secret_api_key_888';
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_STORE_LABEL => 'Agency Client #42',
            NotifierConfigProvider::XML_PATH_CLOUD_RELAY_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_CLOUD_RELAY_ENDPOINT_URL => 'https://relay.kadvora.example/v1/alerts',
            NotifierConfigProvider::XML_PATH_CLOUD_RELAY_API_KEY => $apiKey,
            NotifierConfigProvider::XML_PATH_CLOUD_RELAY_STORE_IDENTIFIER => 'client-42-prod',
            NotifierConfigProvider::XML_PATH_CLOUD_RELAY_DESTINATION_PHONE => '+34600111222',
            NotifierConfigProvider::XML_PATH_CLOUD_RELAY_RECIPIENT_PROFILE => 'executive',
        ]);

        $captured = [];
        $httpClient = $this->createStub(HttpPostClientInterface::class);
        $httpClient->method('postJson')->willReturnCallback(
            static function (string $url, string $jsonBody, array $headers, int $timeout) use (&$captured): HttpResponse {
                $captured = compact('url', 'jsonBody', 'headers', 'timeout');
                return new HttpResponse(200, '{"queued":true}');
            }
        );

        $channel = new CloudRelayChannel(
            $config,
            new MessageFormatter(),
            $httpClient,
            new NullLogger(),
            $this->createTestUrlGuard()
        );
        self::assertTrue($channel->isEnabled());

        $result = $channel->send($this->makeSnapshot(), AlertDeduplicator::EVENT_SECURITY_ALERT, 'executive');
        self::assertTrue($result->isSuccess());
        self::assertSame('Bearer ' . $apiKey, $captured['headers']['Authorization']);
        self::assertSame('client-42-prod', $captured['headers']['X-LockSonar-Store-Id']);
        self::assertSame(
            'sha256=' . hash_hmac('sha256', $captured['jsonBody'], $apiKey),
            $captured['headers']['X-LockSonar-Signature']
        );

        $decoded = json_decode($captured['jsonBody'], true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('client-42-prod', $decoded['relay_metadata']['store_identifier']);
        self::assertSame('+34600111222', $decoded['relay_metadata']['destination_phone']);
        self::assertSame('whatsapp', $decoded['relay_metadata']['channel_hint']);
        self::assertNotEmpty($decoded['rendered_message']);
    }

    public function testNotificationPoolRetriesOnlyUnacknowledgedChannel(): void
    {
        $storage = $this->createInMemoryStorage();
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_MIN_SEVERITY => 'IMPORTANT',
            NotifierConfigProvider::XML_PATH_HEARTBEAT_ENABLED => '0',
        ]);
        $deduplicator = new AlertDeduplicator($storage, $config);

        $throwingTelegram = $this->createStub(NotificationChannelInterface::class);
        $throwingTelegram->method('getCode')->willReturn('telegram');
        $throwingTelegram->method('isEnabled')->willReturn(true);
        $throwingTelegram->method('getRecipientProfile')->willReturn('technical');
        $throwingTelegram->method('send')->willThrowException(new \RuntimeException('Telegram timeout 4s'));

        $workingEmail = $this->createMock(NotificationChannelInterface::class);
        $workingEmail->method('getCode')->willReturn('email');
        $workingEmail->method('isEnabled')->willReturn(true);
        $workingEmail->method('getRecipientProfile')->willReturn('executive');
        $workingEmail->expects(self::once())
            ->method('send')
            ->willReturn(new DeliveryResult('email', true, 'Sent', null, AlertDeduplicator::EVENT_SECURITY_ALERT));

        $workingWebhook = $this->createMock(NotificationChannelInterface::class);
        $workingWebhook->method('getCode')->willReturn('webhook');
        $workingWebhook->method('isEnabled')->willReturn(true);
        $workingWebhook->method('getRecipientProfile')->willReturn('technical');
        $workingWebhook->expects(self::once())
            ->method('send')
            ->willReturn(new DeliveryResult('webhook', true, 'OK', 200, AlertDeduplicator::EVENT_SECURITY_ALERT));

        $disabledCloud = $this->createMock(NotificationChannelInterface::class);
        $disabledCloud->method('getCode')->willReturn('cloud_relay');
        $disabledCloud->method('isEnabled')->willReturn(false);
        $disabledCloud->expects(self::never())->method('send');

        $pool = new NotificationPool(
            $deduplicator,
            new NullLogger(),
            [$throwingTelegram, $workingEmail, $workingWebhook, $disabledCloud]
        );

        $now = new \DateTimeImmutable('2026-12-16T02:00:00+00:00');
        $snapshot = $this->makeSnapshot();
        $results = $pool->dispatchSnapshot($snapshot, $now);

        self::assertArrayHasKey('telegram', $results);
        self::assertArrayHasKey('email', $results);
        self::assertArrayHasKey('webhook', $results);
        self::assertArrayNotHasKey('cloud_relay', $results);

        self::assertFalse($results['telegram']->isSuccess());
        self::assertTrue($results['email']->isSuccess());
        self::assertTrue($results['webhook']->isSuccess());

        // The two acknowledged channels keep their original receipts.
        $secondResults = $pool->dispatchSnapshot($snapshot, $now->modify('+1 hour'));
        self::assertSame(['telegram'], array_keys($secondResults));
        self::assertFalse($secondResults['telegram']->isSuccess());

        // Unknown channel test returns graceful failure
        $unknownTest = $pool->sendTestAlert('carrier_pigeon');
        self::assertFalse($unknownTest->isSuccess());
        self::assertSame('carrier_pigeon', $unknownTest->getChannel());
    }

    public function testNotificationPoolDoesNotSilenceAlertWhenAllChannelsFail(): void
    {
        $storage = $this->createInMemoryStorage();
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_MIN_SEVERITY => 'IMPORTANT',
        ]);
        $deduplicator = new AlertDeduplicator($storage, $config);

        $failingWebhook = $this->createStub(NotificationChannelInterface::class);
        $failingWebhook->method('getCode')->willReturn('webhook');
        $failingWebhook->method('isEnabled')->willReturn(true);
        $failingWebhook->method('getRecipientProfile')->willReturn('technical');
        $failingWebhook->method('send')->willReturn(
            new DeliveryResult('webhook', false, 'Connection timed out', null, AlertDeduplicator::EVENT_SECURITY_ALERT)
        );

        $pool = new NotificationPool($deduplicator, new NullLogger(), [$failingWebhook]);
        $snapshot = $this->makeSnapshot();
        $now = new \DateTimeImmutable('2026-12-16T02:00:00+00:00');

        $first = $pool->dispatchSnapshot($snapshot, $now);
        self::assertFalse($first['webhook']->isSuccess());
        $receipt = $storage->getAlertState()['delivery_events']['security_alert']['channels']['webhook'];
        self::assertSame(1, $receipt['attempts']);
        self::assertArrayNotHasKey('acknowledged_at', $receipt);
        self::assertSame([], $pool->dispatchSnapshot($snapshot, $now->modify('+5 minutes')));
        $retry = $pool->dispatchSnapshot($snapshot, $now->modify('+1 hour'));
        self::assertArrayHasKey('webhook', $retry);
    }

    public function testNotificationPoolRedactsSecretsFromUnhandledChannelExceptionsAndCloudRelayBlocksSsrf(): void
    {
        $storage = $this->createInMemoryStorage();
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_MIN_SEVERITY => 'IMPORTANT',
        ]);
        $deduplicator = new AlertDeduplicator($storage, $config);

        $leakyChannel = $this->createStub(NotificationChannelInterface::class);
        $leakyChannel->method('getCode')->willReturn('telegram');
        $leakyChannel->method('isEnabled')->willReturn(true);
        $leakyChannel->method('getRecipientProfile')->willReturn('technical');
        $leakyChannel->method('send')->willThrowException(
            new \RuntimeException('Failed on https://api.telegram.org/bot11223344:AAH_SECRET_LEAK/sendMessage and smtps://u:Pass123@h:465')
        );
        $leakyChannel->method('sendTest')->willThrowException(
            new \RuntimeException('Bearer sk_live_test_secret_999 failed on both routes')
        );

        $logger = $this->createMemoryLogger();
        $pool = new NotificationPool($deduplicator, $logger, [$leakyChannel]);
        $results = $pool->dispatchSnapshot($this->makeSnapshot(), new \DateTimeImmutable('2026-12-16T02:00:00+00:00'));

        self::assertFalse($results['telegram']->isSuccess());
        self::assertStringNotContainsString('AAH_SECRET_LEAK', $results['telegram']->getMessage());
        self::assertStringNotContainsString('Pass123', $results['telegram']->getMessage());
        self::assertStringNotContainsString('AAH_SECRET_LEAK', implode("\n", $logger->messages));

        $testResult = $pool->sendTestAlert('telegram');
        self::assertFalse($testResult->isSuccess());
        self::assertStringNotContainsString('sk_live_test_secret_999', $testResult->getMessage());
        self::assertStringContainsString('both routes', $testResult->getMessage());

        // CloudRelayChannel blocks SSRF metadata/private URLs before HTTP call
        $ssrfRelayConfig = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_CLOUD_RELAY_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_CLOUD_RELAY_ENDPOINT_URL => 'https://10.0.0.1/v1/alerts',
            NotifierConfigProvider::XML_PATH_CLOUD_RELAY_API_KEY => 'relay_secret_key',
        ]);
        $neverHttp = $this->createMock(HttpPostClientInterface::class);
        $neverHttp->expects(self::never())->method('postJson');

        $relayChannel = new CloudRelayChannel(
            $ssrfRelayConfig,
            new MessageFormatter(),
            $neverHttp,
            new NullLogger(),
            $this->createTestUrlGuard()
        );
        self::assertFalse($relayChannel->isEnabled());
        self::assertFalse($relayChannel->sendTest()->isSuccess());
    }

    /**
     * @param array<string, mixed> $values
     */
    private function createConfigProvider(array $values): NotifierConfigProvider
    {
        $scopeConfig = $this->createStub(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')->willReturnCallback(
            static fn (string $path): mixed => $values[$path] ?? null
        );
        $scopeConfig->method('isSetFlag')->willReturnCallback(
            static fn (string $path): bool => !empty($values[$path]) && $values[$path] !== '0'
        );

        $encryptor = $this->createStub(EncryptorInterface::class);
        $encryptor->method('decrypt')->willReturnArgument(0);

        $storeManager = $this->createStub(StoreManagerInterface::class);

        return new NotifierConfigProvider($scopeConfig, $encryptor, $storeManager);
    }

    private function createInMemoryStorage(): StateStorageInterface
    {
        return new class () implements StateStorageInterface {
            /** @var array<string, mixed> */
            private array $alertState = [];

            public function getLastSnapshot(): ?ScanSnapshot
            {
                return null;
            }

            public function saveLastSnapshot(ScanSnapshot $snapshot): void
            {
            }

            public function getLastSequence(): int
            {
                return 0;
            }

            public function saveLastSequence(int $sequence, bool $allowReset = false): void
            {
            }

            public function getExposureWindows(): array
            {
                return [];
            }

            public function saveExposureWindows(array $windows): void
            {
            }

            public function getPrivilegedBaseline(): ?array
            {
                return null;
            }

            public function savePrivilegedBaseline(array $baseline): void
            {
            }

            public function getAlertState(): array
            {
                return $this->alertState;
            }

            public function saveAlertState(array $state): void
            {
                $this->alertState = $state;
            }
        };
    }

    private function createTestUrlGuard(): OutboundUrlGuard
    {
        $dnsMap = [
            'api.resend.com' => ['93.184.216.34'],
            'api.postmarkapp.com' => ['93.184.216.34'],
            'api.sendgrid.com' => ['93.184.216.34'],
            'api.brevo.com' => ['93.184.216.34'],
            'hooks.soc.example' => ['93.184.216.34'],
            'relay.kadvora.example' => ['93.184.216.34'],
            'insecure.example.com' => ['93.184.216.34'],
            'mailpit' => ['172.18.0.6'],
            'smtp.example.com' => ['93.184.216.34'],
        ];

        return new OutboundUrlGuard(
            static fn (string $host): array => $dnsMap[$host] ?? []
        );
    }

    private function createMemoryLogger(): AbstractLogger
    {
        return new class () extends AbstractLogger {
            /** @var list<string> */
            public array $messages = [];

            /**
             * @param mixed $level
             * @param string|\Stringable $message
             * @param array<mixed> $context
             */
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $this->messages[] = (string) $message;
            }
        };
    }

    private function makeSnapshot(): ScanSnapshot
    {
        return new ScanSnapshot(
            '2026-12-16T02:00:00+00:00',
            ScanSnapshot::STATUS_CRITICAL_EXPOSURE,
            new EnvironmentProfile(EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE, '2.4.9', '2.4.9', '8.4.28'),
            new FeedMetadata('1.0', 'locksonar', '2026-12-16T01:00:00+00:00', 99, true, false, '2026-12-16T02:00:00+00:00'),
            [
                new Finding(
                    'APSB25-94',
                    'APSB25-94',
                    'SessionReaper Improper Input Validation',
                    'core',
                    Finding::SEVERITY_CRITICAL,
                    9.1,
                    'P1',
                    ['CVE-2025-54236'],
                    Finding::STATUS_ACTIVE_EXPOSURE,
                    true,
                    '2025-10-22',
                    true,
                    true,
                    'available',
                    1,
                    ['VULN-32437'],
                    [],
                    ['Magento_Webapi'],
                    [],
                    [],
                    false,
                    [],
                    [],
                    'code-fingerprint',
                    '2026-12-11T02:00:00+00:00',
                    5
                ),
            ],
            [
                new PostureResult(
                    'deploy_mode',
                    'Deploy Mode',
                    PostureResult::STATUS_FAIL,
                    'PCI-DSS 4.0',
                    'Store is running in developer mode.',
                    'Enable production mode.'
                ),
            ]
        );
    }
}
