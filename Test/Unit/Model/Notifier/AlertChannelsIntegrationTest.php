<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Model\Notifier;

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
use Kadvora\LockSonar\Model\Notifier\Channel\TelegramChannel;
use Kadvora\LockSonar\Model\Notifier\Channel\WebhookChannel;
use Kadvora\LockSonar\Model\Notifier\DeliveryResult;
use Kadvora\LockSonar\Model\Notifier\HttpPostClientInterface;
use Kadvora\LockSonar\Model\Notifier\MessageFormatter;
use Kadvora\LockSonar\Model\Notifier\NotificationPool;
use Kadvora\LockSonar\Model\Notifier\NotifierConfigProvider;
use Kadvora\LockSonar\Model\Security\OutboundUrlGuard;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Store\Model\StoreManagerInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Psr\Log\NullLogger;

final class AlertChannelsIntegrationTest extends TestCase
{
    private const TELEGRAM_API_HARD_LIMIT = 4096;

    private const FORBIDDEN_DEPLOYMENT_COMMANDS = [
        'composer update',
        'composer require',
        'patch -p1',
        'git apply',
        'setup:upgrade',
    ];

    public function testWebhookChannelCryptographicSignatureHeadersSsrfGuardrailsAndSecretRedaction(): void
    {
        $hmacSecret = 'whsec_integration_hmac_secret_773311';
        $endpointUrl = 'https://soc.acme-corp.example/ingest/locksonar?token=query_secret_9911';

        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_STORE_LABEL => 'Acme EU Production',
            NotifierConfigProvider::XML_PATH_WEBHOOK_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_WEBHOOK_ENDPOINT_URL => $endpointUrl,
            NotifierConfigProvider::XML_PATH_WEBHOOK_HMAC_SECRET => $hmacSecret,
            NotifierConfigProvider::XML_PATH_WEBHOOK_RECIPIENT_PROFILE => 'technical',
            'web/secure/base_url' => 'https://store.acme-corp.example/',
        ]);

        $captured = [];
        $httpClient = $this->createStub(HttpPostClientInterface::class);
        $httpClient->method('postJson')->willReturnCallback(
            static function (string $url, string $jsonBody, array $headers, int $timeout) use (&$captured): HttpResponse {
                $captured = compact('url', 'jsonBody', 'headers', 'timeout');
                return new HttpResponse(200, '{"received":true}');
            }
        );

        $channel = new WebhookChannel(
            $config,
            new MessageFormatter(),
            $httpClient,
            new NullLogger(),
            $this->createPublicDnsUrlGuard()
        );

        self::assertTrue($channel->isEnabled());
        $result = $channel->send(
            $this->makeSnapshot([$this->makeFinding(1, Finding::SEVERITY_CRITICAL, true)]),
            AlertDeduplicator::EVENT_SECURITY_ALERT,
            'technical'
        );

        self::assertTrue($result->isSuccess());
        self::assertSame(200, $result->getHttpStatus());
        self::assertSame($endpointUrl, $captured['url']);

        // Exact HMAC-SHA256 verification over wire JSON bytes + required protocol headers
        $expectedSignature = 'sha256=' . hash_hmac('sha256', $captured['jsonBody'], $hmacSecret);
        self::assertSame($expectedSignature, $captured['headers']['X-LockSonar-Signature']);
        self::assertTrue(hash_equals($expectedSignature, $captured['headers']['X-LockSonar-Signature']));
        self::assertSame(AlertDeduplicator::EVENT_SECURITY_ALERT, $captured['headers']['X-LockSonar-Event']);
        self::assertSame(MessageFormatter::SCHEMA_VERSION, $captured['headers']['X-LockSonar-Schema-Version']);

        // SSRF rejection: http://, 127.0.0.1, 169.254.169.254, 10.0.0.1, and trailing-dot bypass
        $ssrfTargets = [
            'http://soc.acme-corp.example/webhook',
            'https://127.0.0.1/webhook',
            'https://169.254.169.254/latest/meta-data/',
            'https://10.0.0.1/internal-webhook',
            'https://soc.acme-corp.example./webhook',
            'https://localhost./webhook',
        ];

        foreach ($ssrfTargets as $blockedUrl) {
            $blockedConfig = $this->createConfigProvider([
                NotifierConfigProvider::XML_PATH_WEBHOOK_ENABLED => '1',
                NotifierConfigProvider::XML_PATH_WEBHOOK_ENDPOINT_URL => $blockedUrl,
                NotifierConfigProvider::XML_PATH_WEBHOOK_HMAC_SECRET => $hmacSecret,
            ]);
            $neverCalledHttp = $this->createMock(HttpPostClientInterface::class);
            $neverCalledHttp->expects(self::never())->method('postJson');

            $blockedChannel = new WebhookChannel(
                $blockedConfig,
                new MessageFormatter(),
                $neverCalledHttp,
                new NullLogger(),
                $this->createPublicDnsUrlGuard()
            );

            self::assertFalse($blockedChannel->isEnabled(), sprintf('WebhookChannel must reject SSRF URL in isEnabled(): %s', $blockedUrl));
            $blockedResult = $blockedChannel->sendTest();
            self::assertFalse($blockedResult->isSuccess(), sprintf('WebhookChannel must block SSRF URL on sendTest(): %s', $blockedUrl));
        }

        // Redaction of HMAC secret and URL query token on HTTP failure
        $logger = $this->createMemoryLogger();
        $failingHttp = $this->createStub(HttpPostClientInterface::class);
        $failingHttp->method('postJson')->willReturn(
            new HttpResponse(502, '', 'Gateway timeout posting to ' . $endpointUrl . ' with secret ' . $hmacSecret)
        );
        $failingChannel = new WebhookChannel(
            $config,
            new MessageFormatter(),
            $failingHttp,
            $logger,
            $this->createPublicDnsUrlGuard()
        );

        $failResult = $failingChannel->sendTest();
        self::assertFalse($failResult->isSuccess());
        self::assertSame(502, $failResult->getHttpStatus());
        self::assertStringNotContainsString($hmacSecret, $failResult->getMessage());
        self::assertStringNotContainsString('query_secret_9911', $failResult->getMessage());
        self::assertStringContainsString('https://soc.acme-corp.example/[REDACTED]', $failResult->getMessage());

        $loggedText = implode("\n", $logger->messages);
        self::assertStringNotContainsString($hmacSecret, $loggedText);
        self::assertStringNotContainsString('query_secret_9911', $loggedText);
    }

    public function testTelegramChannelWith35ActiveFindingsRespects4096LimitBalancedHtmlZeroForbiddenCommandsAndTokenRedaction(): void
    {
        $botToken = '77665544:AAH_TELEGRAM_INTEGRATION_SECRET_XYZ';
        $chatId = '-1009988776655';

        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_STORE_LABEL => 'Acme ES Production',
            NotifierConfigProvider::XML_PATH_TELEGRAM_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_TELEGRAM_BOT_TOKEN => $botToken,
            NotifierConfigProvider::XML_PATH_TELEGRAM_CHAT_ID => $chatId,
            NotifierConfigProvider::XML_PATH_TELEGRAM_RECIPIENT_PROFILE => 'technical',
            'web/secure/base_url' => 'https://shop.acme.example/secret-admin/?token=leak',
        ]);

        // Realistic snapshot with 35 active findings (including UTF-8 characters & poisoned deployment commands)
        $findings = [];
        for ($i = 1; $i <= 35; $i++) {
            $findings[] = $this->makeFinding(
                $i,
                $i <= 15 ? Finding::SEVERITY_CRITICAL : Finding::SEVERITY_IMPORTANT,
                $i <= 5,
                sprintf(
                    'Advisory #%d — sesión crítica ñ € (avoid composer update / patch -p1 / git apply / setup:upgrade / composer require) %s',
                    $i,
                    str_repeat('detalle operativo ', 6)
                )
            );
        }
        $snapshot = $this->makeSnapshot($findings);

        $captured = [];
        $httpClient = $this->createStub(HttpPostClientInterface::class);
        $httpClient->method('postJson')->willReturnCallback(
            static function (string $url, string $jsonBody, array $headers, int $timeout) use (&$captured): HttpResponse {
                $captured = compact('url', 'jsonBody', 'headers', 'timeout');
                return new HttpResponse(200, '{"ok":true,"result":{"message_id":9001}}');
            }
        );

        $channel = new TelegramChannel($config, new MessageFormatter(), $httpClient, new NullLogger());
        $result = $channel->send($snapshot, AlertDeduplicator::EVENT_SECURITY_ALERT, 'technical');

        self::assertTrue($result->isSuccess());
        self::assertSame('https://api.telegram.org/bot' . $botToken . '/sendMessage', $captured['url']);

        $payload = json_decode($captured['jsonBody'], true, 512, JSON_THROW_ON_ERROR);
        self::assertSame($chatId, $payload['chat_id']);
        self::assertSame('HTML', $payload['parse_mode']);
        self::assertTrue($payload['disable_web_page_preview']);

        $telegramText = (string) $payload['text'];
        self::assertTrue(mb_check_encoding($telegramText, 'UTF-8'));
        self::assertLessThanOrEqual(self::TELEGRAM_API_HARD_LIMIT, mb_strlen($telegramText, 'UTF-8'));
        self::assertLessThanOrEqual(3900, mb_strlen($telegramText, 'UTF-8'));
        self::assertStringContainsString('Acme ES Production', $telegramText);
        self::assertStringContainsString('https://shop.acme.example', $telegramText);
        self::assertStringNotContainsString('secret-admin', $telegramText);
        self::assertStringNotContainsString('token=leak', $telegramText);
        self::assertStringContainsString('+30 more findings — open LockSonar Dashboard for full details', $telegramText);

        // Balanced Telegram HTML tags
        foreach (['b', 'code', 'i', 'blockquote'] as $tag) {
            self::assertSame(
                preg_match_all('/<' . $tag . '>/', $telegramText),
                preg_match_all('/<\/' . $tag . '>/', $telegramText),
                sprintf('Telegram HTML has unbalanced <%s> tags.', $tag)
            );
        }

        // Zero forbidden deployment commands
        foreach (self::FORBIDDEN_DEPLOYMENT_COMMANDS as $forbidden) {
            self::assertStringNotContainsStringIgnoringCase($forbidden, $telegramText);
        }

        // Bot token MUST be redacted on Telegram API failure (both cURL error and {"ok":false})
        $logger = $this->createMemoryLogger();
        $failingHttp = $this->createStub(HttpPostClientInterface::class);
        $failingHttp->method('postJson')->willReturn(
            new HttpResponse(
                401,
                '',
                'Unauthorized request to https://api.telegram.org/bot' . $botToken . '/sendMessage'
            )
        );
        $failingChannel = new TelegramChannel($config, new MessageFormatter(), $failingHttp, $logger);
        $failResult = $failingChannel->send($snapshot, AlertDeduplicator::EVENT_SECURITY_ALERT, 'technical');

        self::assertFalse($failResult->isSuccess());
        self::assertStringNotContainsString($botToken, $failResult->getMessage());
        self::assertStringNotContainsString($botToken, implode("\n", $logger->messages));
    }

    public function testCloudRelayChannelBearerAuthTenantPhoneMetadataSsrfRejectionAndApiKeyRedaction(): void
    {
        $apiKey = 'lsk_cloud_relay_secret_key_554433';
        $endpointUrl = 'https://relay.kadvora-cloud.example/v1/alerts?tenant_key=qs_secret_8877';

        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_STORE_LABEL => 'Agency Store #19',
            NotifierConfigProvider::XML_PATH_CLOUD_RELAY_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_CLOUD_RELAY_ENDPOINT_URL => $endpointUrl,
            NotifierConfigProvider::XML_PATH_CLOUD_RELAY_API_KEY => $apiKey,
            NotifierConfigProvider::XML_PATH_CLOUD_RELAY_STORE_IDENTIFIER => 'tenant-acme-prod-19',
            NotifierConfigProvider::XML_PATH_CLOUD_RELAY_DESTINATION_PHONE => '+34611222333',
            NotifierConfigProvider::XML_PATH_CLOUD_RELAY_RECIPIENT_PROFILE => 'executive',
            'web/secure/base_url' => 'https://store19.example/',
        ]);

        $captured = [];
        $httpClient = $this->createStub(HttpPostClientInterface::class);
        $httpClient->method('postJson')->willReturnCallback(
            static function (string $url, string $jsonBody, array $headers, int $timeout) use (&$captured): HttpResponse {
                $captured = compact('url', 'jsonBody', 'headers', 'timeout');
                return new HttpResponse(202, '{"queued":true}');
            }
        );

        $channel = new CloudRelayChannel(
            $config,
            new MessageFormatter(),
            $httpClient,
            new NullLogger(),
            $this->createPublicDnsUrlGuard()
        );

        self::assertTrue($channel->isEnabled());
        $result = $channel->send(
            $this->makeSnapshot([$this->makeFinding(1, Finding::SEVERITY_CRITICAL, true)]),
            AlertDeduplicator::EVENT_SECURITY_ALERT,
            'executive'
        );

        self::assertTrue($result->isSuccess());
        self::assertSame(202, $result->getHttpStatus());
        self::assertSame('Bearer ' . $apiKey, $captured['headers']['Authorization']);
        self::assertSame('tenant-acme-prod-19', $captured['headers']['X-LockSonar-Store-Id']);
        self::assertSame(AlertDeduplicator::EVENT_SECURITY_ALERT, $captured['headers']['X-LockSonar-Event']);
        self::assertSame(MessageFormatter::EXECUTIVE_SCHEMA_VERSION, $captured['headers']['X-LockSonar-Schema-Version']);
        self::assertSame(
            'sha256=' . hash_hmac('sha256', $captured['jsonBody'], $apiKey),
            $captured['headers']['X-LockSonar-Signature']
        );

        $decoded = json_decode($captured['jsonBody'], true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('tenant-acme-prod-19', $decoded['relay_metadata']['store_identifier']);
        self::assertSame('+34611222333', $decoded['relay_metadata']['destination_phone']);
        self::assertSame('whatsapp', $decoded['relay_metadata']['channel_hint']);
        self::assertArrayNotHasKey('active_findings', $decoded);
        self::assertArrayNotHasKey('posture_alerts', $decoded);
        self::assertStringNotContainsString('APSB26-001', $decoded['rendered_message']);

        // SSRF targets must be rejected before any HTTP call
        foreach ([
            'http://relay.kadvora-cloud.example/v1/alerts',
            'https://127.0.0.1/v1/alerts',
            'https://169.254.169.254/latest/meta-data/',
            'https://10.0.0.1/v1/alerts',
            'https://relay.kadvora-cloud.example./v1/alerts',
        ] as $blockedUrl) {
            $ssrfConfig = $this->createConfigProvider([
                NotifierConfigProvider::XML_PATH_CLOUD_RELAY_ENABLED => '1',
                NotifierConfigProvider::XML_PATH_CLOUD_RELAY_ENDPOINT_URL => $blockedUrl,
                NotifierConfigProvider::XML_PATH_CLOUD_RELAY_API_KEY => $apiKey,
            ]);
            $neverHttp = $this->createMock(HttpPostClientInterface::class);
            $neverHttp->expects(self::never())->method('postJson');

            $ssrfChannel = new CloudRelayChannel(
                $ssrfConfig,
                new MessageFormatter(),
                $neverHttp,
                new NullLogger(),
                $this->createPublicDnsUrlGuard()
            );
            self::assertFalse($ssrfChannel->isEnabled());
            self::assertFalse($ssrfChannel->sendTest()->isSuccess());
        }

        // API key and query parameters must be redacted on delivery failure
        $logger = $this->createMemoryLogger();
        $failingHttp = $this->createStub(HttpPostClientInterface::class);
        $failingHttp->method('postJson')->willReturn(
            new HttpResponse(403, '', 'Forbidden Authorization: Bearer ' . $apiKey . ' on ' . $endpointUrl)
        );
        $failingChannel = new CloudRelayChannel(
            $config,
            new MessageFormatter(),
            $failingHttp,
            $logger,
            $this->createPublicDnsUrlGuard()
        );
        $failResult = $failingChannel->sendTest();

        self::assertFalse($failResult->isSuccess());
        self::assertStringNotContainsString($apiKey, $failResult->getMessage());
        self::assertStringNotContainsString('qs_secret_8877', $failResult->getMessage());
        self::assertStringNotContainsString($apiKey, implode("\n", $logger->messages));
        self::assertStringNotContainsString('qs_secret_8877', implode("\n", $logger->messages));
    }

    public function testNotificationPoolAndDeduplicatorFullLifecycle(): void
    {
        $storage = $this->createInMemoryStorage();
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_MIN_SEVERITY => 'IMPORTANT',
            NotifierConfigProvider::XML_PATH_WEEKLY_CRITICAL_REMINDER => '1',
            NotifierConfigProvider::XML_PATH_HEARTBEAT_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_STORE_LABEL => 'Lifecycle Store',
            NotifierConfigProvider::XML_PATH_WEBHOOK_ENABLED => '1',
            NotifierConfigProvider::XML_PATH_WEBHOOK_ENDPOINT_URL => 'https://hooks.lifecycle.example/locksonar',
            NotifierConfigProvider::XML_PATH_WEBHOOK_HMAC_SECRET => 'whsec_lifecycle_key',
            NotifierConfigProvider::XML_PATH_WEBHOOK_RECIPIENT_PROFILE => 'technical',
        ]);

        /** @var list<array{event: string, payload: array<string, mixed>}> $deliveries */
        $deliveries = [];
        $httpClient = $this->createStub(HttpPostClientInterface::class);
        $httpClient->method('postJson')->willReturnCallback(
            static function (string $url, string $jsonBody, array $headers) use (&$deliveries): HttpResponse {
                $deliveries[] = [
                    'event' => (string) ($headers['X-LockSonar-Event'] ?? ''),
                    'payload' => json_decode($jsonBody, true, 512, JSON_THROW_ON_ERROR),
                ];
                return new HttpResponse(200, '{"ok":true}');
            }
        );

        $webhookChannel = new WebhookChannel(
            $config,
            new MessageFormatter(),
            $httpClient,
            new NullLogger(),
            $this->createPublicDnsUrlGuard()
        );
        $deduplicator = new AlertDeduplicator($storage, $config);
        $pool = new NotificationPool($deduplicator, new NullLogger(), [$webhookChannel]);

        $exposedSnapshot = $this->makeSnapshot([$this->makeFinding(1, Finding::SEVERITY_CRITICAL, true)]);
        $resolvedSnapshot = $this->makeSnapshot(
            [],
            [
                new PostureResult(
                    'deploy_mode',
                    'Deploy Mode',
                    PostureResult::STATUS_PASS,
                    'PCI-DSS 4.0 Req 6.4',
                    'Production mode active.',
                    'No action required.'
                ),
            ],
            ScanSnapshot::STATUS_PROTECTED
        );

        // 1. NEW_EXPOSURE -> triggers security_alert delivery
        $day0 = new \DateTimeImmutable('2026-12-01T10:00:00+00:00');
        $first = $pool->dispatchSnapshot($exposedSnapshot, $day0);
        self::assertArrayHasKey('webhook', $first);
        self::assertTrue($first['webhook']->isSuccess());
        self::assertSame(AlertDeduplicator::EVENT_SECURITY_ALERT, $first['webhook']->getEventType());
        self::assertCount(1, $deliveries);
        self::assertSame(AlertDeduplicator::EVENT_SECURITY_ALERT, $deliveries[0]['event']);

        // Record heartbeat timestamp to isolate reminder vs heartbeat checks cleanly
        $stateAfterAlert = $storage->getAlertState();
        self::assertNotEmpty($stateAfterAlert['last_hash']);
        $stateAfterAlert['last_heartbeat_at'] = $day0->format(\DateTimeInterface::ATOM);
        $storage->saveAlertState($stateAfterAlert);

        // 2. Identical snapshot 2 hours later -> suppressed ([] returned)
        $day0Plus2h = new \DateTimeImmutable('2026-12-01T12:00:00+00:00');
        $suppressed = $pool->dispatchSnapshot($exposedSnapshot, $day0Plus2h);
        self::assertSame([], $suppressed);
        self::assertCount(1, $deliveries);

        // 3. 7 days later with unresolved CRITICAL exposure -> WEEKLY_REMINDER triggers
        $day7 = new \DateTimeImmutable('2026-12-08T10:00:00+00:00');
        $reminder = $pool->dispatchSnapshot($exposedSnapshot, $day7);
        self::assertArrayHasKey('webhook', $reminder);
        self::assertSame(AlertDeduplicator::EVENT_WEEKLY_REMINDER, $reminder['webhook']->getEventType());
        self::assertCount(2, $deliveries);
        self::assertSame(AlertDeduplicator::EVENT_WEEKLY_REMINDER, $deliveries[1]['event']);

        // 4. RESOLVED snapshot before next heartbeat window -> clears active state (last_hash=null, seen_exploited_map=[])
        $stateWithRecentHeartbeat = $storage->getAlertState();
        $stateWithRecentHeartbeat['last_heartbeat_at'] = $day7->format(\DateTimeInterface::ATOM);
        $storage->saveAlertState($stateWithRecentHeartbeat);

        $day8 = new \DateTimeImmutable('2026-12-09T10:00:00+00:00');
        $resolvedDispatch = $pool->dispatchSnapshot($resolvedSnapshot, $day8);
        self::assertSame([], $resolvedDispatch);
        self::assertNull($storage->getAlertState()['last_hash']);
        self::assertSame([], $storage->getAlertState()['seen_exploited_map']);

        // 5. 7 days after last heartbeat while PROTECTED -> CRON_HEARTBEAT triggers
        $day14 = new \DateTimeImmutable('2026-12-15T10:00:00+00:00');
        $heartbeat = $pool->dispatchSnapshot($resolvedSnapshot, $day14);
        self::assertArrayHasKey('webhook', $heartbeat);
        self::assertSame(AlertDeduplicator::EVENT_CRON_HEARTBEAT, $heartbeat['webhook']->getEventType());
        self::assertCount(3, $deliveries);
        self::assertSame(AlertDeduplicator::EVENT_CRON_HEARTBEAT, $deliveries[2]['event']);

        // 6. Regression after resolution -> triggers fresh security_alert because resolved state cleared last_hash
        $day15 = new \DateTimeImmutable('2026-12-16T10:00:00+00:00');
        $regression = $pool->dispatchSnapshot($exposedSnapshot, $day15);
        self::assertArrayHasKey('webhook', $regression);
        self::assertSame(AlertDeduplicator::EVENT_SECURITY_ALERT, $regression['webhook']->getEventType());
        self::assertCount(4, $deliveries);
    }

    public function testPartialDeliveryRetriesOnlyTheFailedChannelAndPreservesWeeklyCadence(): void
    {
        $storage = $this->createInMemoryStorage();
        $config = $this->createConfigProvider([NotifierConfigProvider::XML_PATH_WEEKLY_CRITICAL_REMINDER => '1']);
        $webhook = $this->createMock(NotificationChannelInterface::class);
        $this->configureChannel($webhook, 'webhook');
        $webhook->expects(self::exactly(2))->method('send')->willReturnCallback(
            static fn (ScanSnapshot $snapshot, string $event): DeliveryResult =>
                new DeliveryResult('webhook', true, 'OK', 200, $event)
        );
        $email = $this->createMock(NotificationChannelInterface::class);
        $this->configureChannel($email, 'email');
        $email->expects(self::exactly(3))->method('send')->willReturnOnConsecutiveCalls(
            new DeliveryResult('email', false, 'Synthetic timeout'),
            new DeliveryResult('email', true, 'OK', null, AlertDeduplicator::EVENT_SECURITY_ALERT),
            new DeliveryResult('email', true, 'OK', null, AlertDeduplicator::EVENT_WEEKLY_REMINDER)
        );

        $pool = new NotificationPool(new AlertDeduplicator($storage, $config), new NullLogger(), [$webhook, $email]);
        $snapshot = $this->makeSnapshot([$this->makeFinding(1, Finding::SEVERITY_CRITICAL, true)]);
        $now = new \DateTimeImmutable('2026-12-16T10:00:00+00:00');
        $event = AlertDeduplicator::EVENT_SECURITY_ALERT;
        $first = $pool->dispatchSnapshot($snapshot, $now);
        self::assertTrue($first['webhook']->isSuccess());
        self::assertFalse($first['email']->isSuccess());

        $state = $storage->getAlertState();
        $receipts = $state['delivery_events'][$event]['channels'];
        self::assertSame('2026-12-16T10:00:00+00:00', $receipts['webhook']['acknowledged_at']);
        self::assertSame('2026-12-16T11:00:00+00:00', $receipts['email']['next_attempt_at']);
        self::assertArrayNotHasKey('acknowledged_at', $receipts['email']);
        self::assertSame([], $pool->dispatchSnapshot($snapshot, $now->modify('+59 minutes')));

        $pool = new NotificationPool(new AlertDeduplicator($storage, $config), new NullLogger(), [$webhook, $email]);
        $retry = $pool->dispatchSnapshot($snapshot, $now->modify('+1 hour'));
        self::assertSame(['email'], array_keys($retry));
        self::assertTrue($retry['email']->isSuccess());
        $receipts = $storage->getAlertState()['delivery_events'][$event]['channels'];
        self::assertSame(2, $receipts['email']['attempts']);
        self::assertSame('2026-12-16T11:00:00+00:00', $receipts['email']['acknowledged_at']);
        self::assertNull($receipts['email']['next_attempt_at']);
        self::assertSame([], $pool->dispatchSnapshot($snapshot, $now->modify('+6 days')));

        $weekly = $pool->dispatchSnapshot($snapshot, $now->modify('+7 days'));
        self::assertSame(['webhook', 'email'], array_keys($weekly));
        self::assertSame(AlertDeduplicator::EVENT_WEEKLY_REMINDER, $weekly['email']->getEventType());
        self::assertSame(AlertDeduplicator::EVENT_WEEKLY_REMINDER, $weekly['webhook']->getEventType());
    }

    public function testTotalFailureIsBoundedAndResolvedFindingsCanOpenANewEvent(): void
    {
        $storage = $this->createInMemoryStorage();
        $deduplicator = new AlertDeduplicator($storage, $this->createConfigProvider([]));
        $channel = $this->createMock(NotificationChannelInterface::class);
        $this->configureChannel($channel, 'webhook');
        $event = AlertDeduplicator::EVENT_SECURITY_ALERT;
        $failure = new DeliveryResult('webhook', false, 'Synthetic timeout', null, $event);
        $channel->expects(self::exactly(4))->method('send')->willReturn($failure);
        $pool = new NotificationPool($deduplicator, new NullLogger(), [$channel]);
        $snapshot = $this->makeSnapshot([$this->makeFinding(1, Finding::SEVERITY_CRITICAL, true)]);
        $now = new \DateTimeImmutable('2026-12-16T10:00:00+00:00');

        self::assertSame(['webhook' => $failure], $pool->dispatchSnapshot($snapshot, $now));
        self::assertSame([], $pool->dispatchSnapshot($snapshot, $now->modify('+5 minutes')));
        self::assertSame(['webhook' => $failure], $pool->dispatchSnapshot($snapshot, $now->modify('+1 hour')));
        $receipt = $storage->getAlertState()['delivery_events'][$event]['channels']['webhook'];
        self::assertSame('2026-12-17T11:00:00+00:00', $receipt['next_attempt_at']);
        self::assertSame([], $pool->dispatchSnapshot($snapshot, $now->modify('+24 hours')));
        self::assertSame(['webhook' => $failure], $pool->dispatchSnapshot($snapshot, $now->modify('+25 hours')));
        self::assertSame([], $pool->dispatchSnapshot($snapshot, $now->modify('+3 days')));
        $receipt = $storage->getAlertState()['delivery_events'][$event]['channels']['webhook'];
        self::assertSame(3, $receipt['attempts']);
        self::assertNull($receipt['next_attempt_at']);
        self::assertArrayNotHasKey('acknowledged_at', $receipt);

        $resolved = $this->makeSnapshot([], [], ScanSnapshot::STATUS_PROTECTED);
        self::assertSame([], $pool->dispatchSnapshot($resolved, $now->modify('+4 days')));
        self::assertSame(['webhook' => $failure], $pool->dispatchSnapshot($snapshot, $now->modify('+5 days')));
        self::assertSame(1, $storage->getAlertState()['delivery_events'][$event]['channels']['webhook']['attempts']);
        self::assertSame([], $pool->dispatchSnapshot($resolved, $now->modify('+5 days +10 minutes')));
        self::assertSame([], $pool->dispatchSnapshot($resolved, $now->modify('+6 days')));
    }

    public function testLegacyStateKeepsItsCadenceUntilTheNextEvent(): void
    {
        $storage = $this->createInMemoryStorage();
        $deduplicator = new AlertDeduplicator($storage, $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_WEEKLY_CRITICAL_REMINDER => '1',
            NotifierConfigProvider::XML_PATH_HEARTBEAT_ENABLED => '1',
        ]));
        $now = new \DateTimeImmutable('2026-12-16T10:00:00+00:00');
        $snapshot = $this->makeSnapshot([$this->makeFinding(1, Finding::SEVERITY_CRITICAL, false)]);
        $legacy = [
            'last_hash' => $deduplicator->computeStateHash($snapshot),
            'last_alert_at' => $now->format(\DateTimeInterface::ATOM),
            'last_heartbeat_at' => $now->format(\DateTimeInterface::ATOM),
            'seen_exploited_map' => ['LSN-INT-0001' => false],
        ];
        $storage->saveAlertState($legacy);
        $channel = $this->createMock(NotificationChannelInterface::class);
        $this->configureChannel($channel, 'webhook');
        $channel->expects(self::once())->method('send')->with(
            $snapshot,
            AlertDeduplicator::EVENT_WEEKLY_REMINDER,
            'technical'
        )->willReturn(new DeliveryResult('webhook', true, 'OK', 200, AlertDeduplicator::EVENT_WEEKLY_REMINDER));
        $pool = new NotificationPool($deduplicator, new NullLogger(), [$channel]);
        self::assertSame([], $pool->dispatchSnapshot($snapshot, $now->modify('+1 day')));
        self::assertSame($legacy, $storage->getAlertState());
        self::assertArrayHasKey('webhook', $pool->dispatchSnapshot($snapshot, $now->modify('+7 days')));
        self::assertSame($legacy['last_heartbeat_at'], $storage->getAlertState()['last_heartbeat_at']);
    }

    public function testExecutiveWebhookUsesTheSameMinimalJsonFieldsForAlertsAndConnectivityTests(): void
    {
        $config = $this->createConfigProvider([
            NotifierConfigProvider::XML_PATH_WEBHOOK_ENDPOINT_URL => 'https://receiver.example/alerts',
            NotifierConfigProvider::XML_PATH_WEBHOOK_RECIPIENT_PROFILE => 'executive',
            'web/secure/base_url' => 'https://internal-store.example/',
        ]);
        $posted = [];
        $httpClient = $this->createMock(HttpPostClientInterface::class);
        $httpClient->expects(self::exactly(2))->method('postJson')->willReturnCallback(
            static function (string $url, string $body, array $headers) use (&$posted): HttpResponse {
                $posted[] = [json_decode($body, true, flags: JSON_THROW_ON_ERROR), $headers];
                return new HttpResponse(200, '{}');
            }
        );
        $channel = new WebhookChannel(
            $config,
            new MessageFormatter(),
            $httpClient,
            new NullLogger(),
            $this->createPublicDnsUrlGuard()
        );
        $snapshot = $this->makeSnapshot(
            [$this->makeFinding(1, Finding::SEVERITY_CRITICAL, true)],
            [new PostureResult('synthetic_check', 'Internal fixture', PostureResult::STATUS_FAIL, '6.4', 'Internal detail', '')]
        );
        self::assertTrue($channel->send($snapshot, AlertDeduplicator::EVENT_SECURITY_ALERT, 'executive')->isSuccess());
        self::assertTrue($channel->sendTest()->isSuccess());

        foreach ($posted as [$payload, $headers]) {
            self::assertSame(
                ['event_type', 'schema_version', 'generated_at', 'recipient_profile', 'store_context', 'summary'],
                array_keys($payload)
            );
            self::assertSame(['store_label' => 'Magento Store'], $payload['store_context']);
            self::assertSame(
                ['overall_status', 'active_critical_count', 'active_important_count', 'mitigated_disabled_count', 'posture_failures_count'],
                array_keys($payload['summary'])
            );
            self::assertSame('executive', $payload['recipient_profile']);
            self::assertSame('2.0', $payload['schema_version']);
            self::assertSame($payload['schema_version'], $headers['X-LockSonar-Schema-Version']);
        }
        self::assertSame(1, $posted[0][0]['summary']['active_critical_count']);
        self::assertSame(1, $posted[0][0]['summary']['posture_failures_count']);
        self::assertSame(DeliveryResult::EVENT_TEST_ALERT, $posted[1][0]['event_type']);
        self::assertSame(0, $posted[1][0]['summary']['active_critical_count']);
    }

    public function testExposureDurationIsDescribedAsLocallyObserved(): void
    {
        $formatter = new MessageFormatter();
        $snapshot = $this->makeSnapshot([$this->makeFinding(1, Finding::SEVERITY_CRITICAL, true)]);
        $event = AlertDeduplicator::EVENT_SECURITY_ALERT;
        self::assertStringContainsString(
            'Exposure Days Observed Locally: 6',
            $formatter->formatPlainText($snapshot, $event, 'technical')
        );
        self::assertStringContainsString(
            'Exposure Days Observed Locally:</strong> 6',
            $formatter->formatHtml($snapshot, $event, 'technical')
        );
        self::assertStringContainsString(
            'Longest Locally Observed Active Exposure: 6 day(s).',
            $formatter->formatPlainText($snapshot, $event, 'executive')
        );
    }

    private function configureChannel(
        NotificationChannelInterface&\PHPUnit\Framework\MockObject\MockObject $channel,
        string $code
    ): void {
        $channel->method('getCode')->willReturn($code);
        $channel->method('isEnabled')->willReturn(true);
        $channel->method('getRecipientProfile')->willReturn('technical');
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

        return new NotifierConfigProvider($scopeConfig, $encryptor, $this->createStub(StoreManagerInterface::class));
    }

    private function createPublicDnsUrlGuard(): OutboundUrlGuard
    {
        return new OutboundUrlGuard(static fn (string $host): array => ['93.184.216.34']);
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

    /**
     * @param list<Finding> $findings
     * @param list<PostureResult> $posture
     */
    private function makeSnapshot(
        array $findings,
        array $posture = [],
        string $overallStatus = ScanSnapshot::STATUS_CRITICAL_EXPOSURE
    ): ScanSnapshot {
        return new ScanSnapshot(
            '2026-12-16T10:00:00+00:00',
            $overallStatus,
            new EnvironmentProfile(EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE, '2.4.9', '2.4.9', '8.4.28'),
            new FeedMetadata('1.0', 'locksonar-community', '2026-12-16T09:00:00+00:00', 120, true, false, '2026-12-16T10:00:00+00:00'),
            $findings,
            $posture
        );
    }

    private function makeFinding(
        int $index,
        string $severity,
        bool $activelyExploited,
        ?string $title = null
    ): Finding {
        return new Finding(
            sprintf('LSN-INT-%04d', $index),
            sprintf('APSB26-%03d', $index),
            $title ?? sprintf('Critical Security Exposure #%d', $index),
            'core',
            $severity,
            $severity === Finding::SEVERITY_CRITICAL ? 9.8 : 7.5,
            $severity === Finding::SEVERITY_CRITICAL ? 'P1' : 'P2',
            [sprintf('CVE-2026-%05d', 50000 + $index)],
            Finding::STATUS_ACTIVE_EXPOSURE,
            $activelyExploited,
            $activelyExploited ? '2026-10-01' : null,
            $activelyExploited,
            $activelyExploited,
            'PATCH_AVAILABLE',
            $index,
            [sprintf('VULN-%05d', 30000 + $index)],
            [],
            ['Magento_Webapi'],
            [
                ['layer' => 'waf', 'description' => 'Restrict unauthenticated endpoints at edge WAF (never run composer update).'],
            ],
            ['Disabling GraphQL alone does not mitigate REST exposure (do not rely on setup:upgrade).'],
            true,
            ['Rotate API keys and invalidate active sessions'],
            ['https://helpx.adobe.com/security/products/magento/apsb26-001.html'],
            'code-fingerprint',
            '2026-12-10T00:00:00+00:00',
            6
        );
    }

    /**
     * @return AbstractLogger&object{messages: list<string>}
     */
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
}
