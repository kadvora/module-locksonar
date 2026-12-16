<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Feed;

use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Config\ConfigProvider;
use Kadvora\LockSonar\Model\Feed\FeedClient;
use Kadvora\LockSonar\Model\Feed\HttpFetcherInterface;
use Kadvora\LockSonar\Model\Feed\HttpResponse;
use Kadvora\LockSonar\Model\Feed\SignatureVerifier;
use Kadvora\LockSonar\Model\Feed\StateStorage;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Framework\FlagManager;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

final class FeedClientTest extends TestCase
{
    public function testCommunityModeNeverTransmitsBearerTokenEvenWhenConfigured(): void
    {
        $keypair = sodium_crypto_sign_keypair();
        $secretKey = sodium_crypto_sign_secretkey($keypair);
        $publicKeyHex = bin2hex(sodium_crypto_sign_publickey($keypair));

        $payload = json_encode([
            'schema_version' => '1.0.0',
            'feed_id' => 'locksonar-community-v1',
            'generated_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'sequence_number' => 10,
            'branches' => [],
            'advisories' => [],
            'third_party_advisories' => [],
        ], JSON_THROW_ON_ERROR);
        $sigHex = bin2hex(sodium_crypto_sign_detached($payload, $secretKey));

        $config = $this->createConfigProvider([
            ConfigProvider::XML_PATH_FEED_MODE => 'community',
            ConfigProvider::XML_PATH_FEED_URL => 'http://feed/feed-v1.json',
            ConfigProvider::XML_PATH_SIGNATURE_URL => 'http://feed/feed-v1.json.sig',
            ConfigProvider::XML_PATH_PUBLIC_KEY_HEX => $publicKeyHex,
            ConfigProvider::XML_PATH_BEARER_TOKEN => 'ls_pro_SECRET_TOKEN_12345',
        ]);

        $capturedCalls = [];
        $fetcher = $this->createStub(HttpFetcherInterface::class);
        $fetcher->method('get')->willReturnCallback(
            static function (string $url, array $headers) use (&$capturedCalls, $payload, $sigHex): HttpResponse {
                $capturedCalls[] = ['url' => $url, 'headers' => $headers];
                return str_ends_with($url, '.sig')
                    ? new HttpResponse(200, $sigHex)
                    : new HttpResponse(200, $payload);
            }
        );

        $storage = $this->createInMemoryStorage(5);
        $client = new FeedClient($config, $fetcher, new SignatureVerifier(), $storage, new NullLogger());
        $result = $client->fetch();

        self::assertTrue($result->isSuccess());
        self::assertCount(2, $capturedCalls);
        foreach ($capturedCalls as $call) {
            self::assertArrayNotHasKey('Authorization', $call['headers']);
        }
        self::assertSame(10, $storage->getLastSequence());
    }

    public function testProModeFailsClosedWithoutSendingTokenWhenFeedOrSignatureUrlIsNotHttps(): void
    {
        $publicKeyHex = str_repeat('ab', 32);

        $insecureCases = [
            ['http://feed.example.com/feed-v1.json', 'https://feed.example.com/feed-v1.json.sig'],
            ['https://feed.example.com/feed-v1.json', 'http://feed.example.com/feed-v1.json.sig'],
            ['http://feed/feed-v1.json', 'http://feed/feed-v1.json.sig'],
        ];

        foreach ($insecureCases as [$feedUrl, $sigUrl]) {
            $config = $this->createConfigProvider([
                ConfigProvider::XML_PATH_FEED_MODE => 'pro',
                ConfigProvider::XML_PATH_FEED_URL => $feedUrl,
                ConfigProvider::XML_PATH_SIGNATURE_URL => $sigUrl,
                ConfigProvider::XML_PATH_PUBLIC_KEY_HEX => $publicKeyHex,
                ConfigProvider::XML_PATH_BEARER_TOKEN => 'ls_pro_SECRET_TOKEN_NEVER_SEND_HTTP',
            ]);

            $fetcher = $this->createMock(HttpFetcherInterface::class);
            $fetcher->expects(self::never())->method('get');

            $client = new FeedClient(
                $config,
                $fetcher,
                new SignatureVerifier(),
                $this->createInMemoryStorage(),
                new NullLogger()
            );

            $result = $client->fetch();
            self::assertFalse($result->isSuccess());
            self::assertStringContainsString('https://', (string) $result->getError());
        }
    }

    public function testProModeOverHttpsTransmitsBearerTokenAndPassesAllowResetToStateStorage(): void
    {
        $keypair = sodium_crypto_sign_keypair();
        $secretKey = sodium_crypto_sign_secretkey($keypair);
        $publicKeyHex = bin2hex(sodium_crypto_sign_publickey($keypair));

        $payload = json_encode([
            'schema_version' => '1.0.0',
            'feed_id' => 'locksonar-pro-v1',
            'generated_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'sequence_number' => 2,
            'branches' => [],
            'advisories' => [],
            'third_party_advisories' => [],
        ], JSON_THROW_ON_ERROR);
        $sigHex = bin2hex(sodium_crypto_sign_detached($payload, $secretKey));

        $token = 'ls_pro_valid_https_token_999';
        $config = $this->createConfigProvider([
            ConfigProvider::XML_PATH_FEED_MODE => 'pro',
            ConfigProvider::XML_PATH_FEED_URL => 'https://pro.locksonar.example/feed-v1.json',
            ConfigProvider::XML_PATH_SIGNATURE_URL => 'https://pro.locksonar.example/feed-v1.json.sig',
            ConfigProvider::XML_PATH_PUBLIC_KEY_HEX => $publicKeyHex,
            ConfigProvider::XML_PATH_BEARER_TOKEN => $token,
        ]);

        $capturedCalls = [];
        $fetcher = $this->createStub(HttpFetcherInterface::class);
        $fetcher->method('get')->willReturnCallback(
            static function (string $url, array $headers) use (&$capturedCalls, $payload, $sigHex): HttpResponse {
                $capturedCalls[] = ['url' => $url, 'headers' => $headers];
                return str_ends_with($url, '.sig')
                    ? new HttpResponse(200, $sigHex)
                    : new HttpResponse(200, $payload);
            }
        );

        $storage = $this->createInMemoryStorage(50);
        $client = new FeedClient($config, $fetcher, new SignatureVerifier(), $storage, new NullLogger());
        $result = $client->fetch(true);

        self::assertTrue($result->isSuccess());
        self::assertCount(2, $capturedCalls);
        foreach ($capturedCalls as $call) {
            self::assertSame('Bearer ' . $token, $call['headers']['Authorization'] ?? null);
        }
        self::assertSame(2, $storage->getLastSequence());
    }

    public function testStateStorageSaveLastSequenceEnforcesMonotonicityUnlessResetAllowed(): void
    {
        $stored = [StateStorageInterface::FLAG_LAST_SEQUENCE => '20'];

        $flagManager = $this->createStub(FlagManager::class);
        $flagManager->method('getFlagData')->willReturnCallback(
            static function (string $code) use (&$stored): mixed {
                return $stored[$code] ?? null;
            }
        );
        $flagManager->method('saveFlag')->willReturnCallback(
            static function (string $code, mixed $value) use (&$stored): bool {
                $stored[$code] = $value;
                return true;
            }
        );

        $stateStorage = new StateStorage($flagManager);
        self::assertSame(20, $stateStorage->getLastSequence());

        // Rollback attempt without allowReset must be ignored
        $stateStorage->saveLastSequence(15);
        self::assertSame(20, $stateStorage->getLastSequence());

        // Non-positive sequence must be ignored even with allowReset
        $stateStorage->saveLastSequence(0, true);
        self::assertSame(20, $stateStorage->getLastSequence());

        // Forward update succeeds
        $stateStorage->saveLastSequence(25);
        self::assertSame(25, $stateStorage->getLastSequence());

        // Explicit reset allowed
        $stateStorage->saveLastSequence(1, true);
        self::assertSame(1, $stateStorage->getLastSequence());
    }

    /**
     * @param array<string, mixed> $values
     */
    private function createConfigProvider(array $values): ConfigProvider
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

        return new ConfigProvider($scopeConfig, $encryptor);
    }

    private function createInMemoryStorage(int $initialSequence = 0): StateStorageInterface
    {
        return new class ($initialSequence) implements StateStorageInterface {
            public function __construct(private int $sequence)
            {
            }

            public function getLastSnapshot(): ?ScanSnapshot
            {
                return null;
            }

            public function saveLastSnapshot(ScanSnapshot $snapshot): void
            {
            }

            public function getLastSequence(): int
            {
                return $this->sequence;
            }

            public function saveLastSequence(int $sequence, bool $allowReset = false): void
            {
                if ($sequence <= 0) {
                    return;
                }
                if (!$allowReset && $sequence < $this->sequence) {
                    return;
                }
                $this->sequence = $sequence;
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
                return [];
            }

            public function saveAlertState(array $state): void
            {
            }
        };
    }
}
