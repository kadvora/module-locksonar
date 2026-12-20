<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Posture;

use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Posture\AdminAccessHardeningCheck;
use Kadvora\LockSonar\Model\Posture\AnonymousRestApiCheck;
use Kadvora\LockSonar\Model\Posture\CheckoutStrictCspCheck;
use Kadvora\LockSonar\Model\Posture\DeployModeCheck;
use Kadvora\LockSonar\Model\Posture\EnvFileHygieneCheck;
use Kadvora\LockSonar\Model\Posture\PostureAuditorPool;
use Kadvora\LockSonar\Model\Posture\PrivilegedAccountsMetadataCheck;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\App\State;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Select;
use Magento\Framework\Module\ModuleListInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

final class PostureChecksTest extends TestCase
{
    private const SECRET_CRYPT_KEY = 'SUPER_SECRET_CRYPT_KEY_NEVER_LEAK_9f8e7d6c';
    private const SECRET_ADMIN_URI = 'ops_vault_9182_custom';

    private string $tempRoot;

    protected function setUp(): void
    {
        $this->tempRoot = sys_get_temp_dir() . '/locksonar_posture_' . bin2hex(random_bytes(6));
        mkdir($this->tempRoot . '/app/etc', 0750, true);
    }

    protected function tearDown(): void
    {
        $envFile = $this->tempRoot . '/app/etc/env.php';
        if (is_file($envFile)) {
            @unlink($envFile);
        }
        @rmdir($this->tempRoot . '/app/etc');
        @rmdir($this->tempRoot . '/app');
        @rmdir($this->tempRoot);
    }

    public function testUnavailableCheckDoesNotDropOtherMeasurements(): void
    {
        $check = $this->createStub(\Kadvora\LockSonar\Api\PostureCheckInterface::class);
        $check->method('getCheckId')->willReturn('deploy_mode');
        $check->method('execute')->willThrowException(new \RuntimeException('private diagnostic'));
        $resource = $this->createStub(ResourceConnection::class);
        $resource->method('getConnection')->willThrowException(new \RuntimeException('offline'));
        $metadata = new PrivilegedAccountsMetadataCheck(
            $resource,
            $this->createStub(StateStorageInterface::class),
            new NullLogger()
        );
        $results = (new PostureAuditorPool([$check, $metadata]))->runAll();
        self::assertCount(2, $results);
        foreach ($results as $result) {
            self::assertSame('WARN', $result->getStatus());
            self::assertFalse($result->getMetadata()['measured']);
            self::assertStringNotContainsString('private diagnostic', $result->getSummary());
        }
    }

    public function testDeployModeCheckPassAndFail(): void
    {
        $prodState = $this->createStub(State::class);
        $prodState->method('getMode')->willReturn(State::MODE_PRODUCTION);
        $prodResult = (new DeployModeCheck($prodState))->execute();
        self::assertSame(PostureResult::STATUS_PASS, $prodResult->getStatus());

        $devState = $this->createStub(State::class);
        $devState->method('getMode')->willReturn(State::MODE_DEVELOPER);
        $devResult = (new DeployModeCheck($devState))->execute();
        self::assertSame(PostureResult::STATUS_FAIL, $devResult->getStatus());
    }

    public function testAdminAccessHardeningCheckAndNoFrontNameLeak(): void
    {
        $moduleList = $this->createStub(ModuleListInterface::class);
        $moduleList->method('has')->willReturn(true);

        $deployConfig = $this->createStub(DeploymentConfig::class);
        $deployConfig->method('get')->willReturn(self::SECRET_ADMIN_URI);

        $passResult = (new AdminAccessHardeningCheck($moduleList, $deployConfig))->execute();
        self::assertSame(PostureResult::STATUS_PASS, $passResult->getStatus());
        self::assertStringNotContainsString(self::SECRET_ADMIN_URI, (string) json_encode($passResult->toArray()));

        $predictableConfig = $this->createStub(DeploymentConfig::class);
        $predictableConfig->method('get')->willReturn('admin');
        $warnResult = (new AdminAccessHardeningCheck($moduleList, $predictableConfig))->execute();
        self::assertSame(PostureResult::STATUS_WARN, $warnResult->getStatus());

        $disabled2fa = $this->createStub(ModuleListInterface::class);
        $disabled2fa->method('has')->willReturn(false);
        $failResult = (new AdminAccessHardeningCheck($disabled2fa, $deployConfig))->execute();
        self::assertSame(PostureResult::STATUS_FAIL, $failResult->getStatus());
    }

    public function testCheckoutStrictCspCheckStates(): void
    {
        $enabledModules = $this->createStub(ModuleListInterface::class);
        $enabledModules->method('has')->willReturn(true);

        $strictScope = $this->createStub(ScopeConfigInterface::class);
        $strictScope->method('getValue')->willReturnMap([
            ['csp/mode/storefront_checkout_index_index/report_only', ScopeConfigInterface::SCOPE_TYPE_DEFAULT, null, '0'],
            ['csp/mode/storefront/report_only', ScopeConfigInterface::SCOPE_TYPE_DEFAULT, null, '1'],
        ]);
        self::assertSame(
            PostureResult::STATUS_PASS,
            (new CheckoutStrictCspCheck($enabledModules, $strictScope))->execute()->getStatus()
        );

        $reportOnlyScope = $this->createStub(ScopeConfigInterface::class);
        $reportOnlyScope->method('getValue')->willReturn('1');
        self::assertSame(
            PostureResult::STATUS_WARN,
            (new CheckoutStrictCspCheck($enabledModules, $reportOnlyScope))->execute()->getStatus()
        );

        $disabledModules = $this->createStub(ModuleListInterface::class);
        $disabledModules->method('has')->willReturn(false);
        self::assertSame(
            PostureResult::STATUS_FAIL,
            (new CheckoutStrictCspCheck($disabledModules, $strictScope))->execute()->getStatus()
        );
    }

    public function testEnvFileHygieneCheckPermissionsAndNeverLeaksCryptKey(): void
    {
        $envFile = $this->tempRoot . '/app/etc/env.php';
        file_put_contents($envFile, "<?php return [];\n");
        chmod($envFile, 0640);

        $dirList = $this->createStub(DirectoryList::class);
        $dirList->method('getRoot')->willReturn($this->tempRoot);

        $deployConfig = $this->createStub(DeploymentConfig::class);
        $deployConfig->method('get')->willReturn(self::SECRET_CRYPT_KEY . "\nSECOND_ROTATED_KEY_NEVER_LEAK");

        $check = new EnvFileHygieneCheck($dirList, $deployConfig);
        $passResult = $check->execute();

        self::assertSame(PostureResult::STATUS_PASS, $passResult->getStatus());
        self::assertSame(2, $passResult->getMetadata()['crypt_key_count']);
        self::assertFalse($passResult->getMetadata()['group_writable']);
        $serializedPass = (string) json_encode($passResult->toArray());
        self::assertStringNotContainsString(self::SECRET_CRYPT_KEY, $serializedPass);
        self::assertStringNotContainsString('SECOND_ROTATED_KEY_NEVER_LEAK', $serializedPass);

        // Group-writable only (0660) MUST return WARN with group_writable=true
        chmod($envFile, 0660);
        $warnResult = $check->execute();
        self::assertSame(PostureResult::STATUS_WARN, $warnResult->getStatus());
        self::assertTrue($warnResult->getMetadata()['group_writable']);
        self::assertFalse($warnResult->getMetadata()['world_readable']);
        self::assertFalse($warnResult->getMetadata()['world_writable']);
        self::assertStringNotContainsString(self::SECRET_CRYPT_KEY, (string) json_encode($warnResult->toArray()));

        // World-readable file MUST fail
        chmod($envFile, 0644);
        $failResult = $check->execute();
        self::assertSame(PostureResult::STATUS_FAIL, $failResult->getStatus());
        self::assertTrue($failResult->getMetadata()['world_readable']);
        self::assertFalse($failResult->getMetadata()['group_writable']);
        self::assertStringNotContainsString(self::SECRET_CRYPT_KEY, (string) json_encode($failResult->toArray()));

        // World-writable + group-writable (0666) MUST remain FAIL with group_writable=true in evidence
        chmod($envFile, 0666);
        $worldAndGroupFail = $check->execute();
        self::assertSame(PostureResult::STATUS_FAIL, $worldAndGroupFail->getStatus());
        self::assertTrue($worldAndGroupFail->getMetadata()['world_readable']);
        self::assertTrue($worldAndGroupFail->getMetadata()['world_writable']);
        self::assertTrue($worldAndGroupFail->getMetadata()['group_writable']);
    }

    public function testAnonymousRestApiCheck(): void
    {
        $safeScope = $this->createStub(ScopeConfigInterface::class);
        $safeScope->method('isSetFlag')->willReturn(false);
        self::assertSame(PostureResult::STATUS_PASS, (new AnonymousRestApiCheck($safeScope))->execute()->getStatus());

        $unsafeScope = $this->createStub(ScopeConfigInterface::class);
        $unsafeScope->method('isSetFlag')->willReturn(true);
        self::assertSame(PostureResult::STATUS_FAIL, (new AnonymousRestApiCheck($unsafeScope))->execute()->getStatus());
    }

    public function testPrivilegedAccountsMetadataCheckBaselineAndDriftWarning(): void
    {
        $storage = new InMemoryPostureStateStorage();

        $checkInitial = new PrivilegedAccountsMetadataCheck(
            $this->makeResourceConnectionStub(2, 1),
            $storage,
            new NullLogger()
        );
        $initialResult = $checkInitial->execute();
        self::assertSame(PostureResult::STATUS_PASS, $initialResult->getStatus());
        self::assertSame(2, $initialResult->getMetadata()['admin_count']);
        self::assertSame(1, $initialResult->getMetadata()['wildcard_integration_count']);

        // Count increases from 2 -> 3 active admins => WARN
        $checkDrift = new PrivilegedAccountsMetadataCheck(
            $this->makeResourceConnectionStub(3, 1),
            $storage,
            new NullLogger()
        );
        $driftResult = $checkDrift->execute();
        self::assertSame(PostureResult::STATUS_WARN, $driftResult->getStatus());
        self::assertSame(3, $driftResult->getMetadata()['admin_count']);
    }

    public function testPoolExecutesAllSixChecksWithoutSecretsOrForbiddenDeploymentCommands(): void
    {
        $envFile = $this->tempRoot . '/app/etc/env.php';
        file_put_contents($envFile, "<?php return [];\n");
        chmod($envFile, 0644);

        $state = $this->createStub(State::class);
        $state->method('getMode')->willReturn(State::MODE_DEVELOPER);

        $modules = $this->createStub(ModuleListInterface::class);
        $modules->method('has')->willReturn(false);

        $deployConfig = $this->createStub(DeploymentConfig::class);
        $deployConfig->method('get')->willReturnCallback(
            static fn (string $key): string => $key === 'crypt/key' ? self::SECRET_CRYPT_KEY : 'admin'
        );

        $scope = $this->createStub(ScopeConfigInterface::class);
        $scope->method('isSetFlag')->willReturn(true);
        $scope->method('getValue')->willReturn('1');

        $dirList = $this->createStub(DirectoryList::class);
        $dirList->method('getRoot')->willReturn($this->tempRoot);

        $pool = new PostureAuditorPool([
            new DeployModeCheck($state),
            new AdminAccessHardeningCheck($modules, $deployConfig),
            new CheckoutStrictCspCheck($modules, $scope),
            new EnvFileHygieneCheck($dirList, $deployConfig),
            new AnonymousRestApiCheck($scope),
            new PrivilegedAccountsMetadataCheck(
                $this->makeResourceConnectionStub(1, 0),
                new InMemoryPostureStateStorage(),
                new NullLogger()
            ),
        ]);

        $results = $pool->runAll();
        self::assertCount(6, $results);

        $forbiddenPatterns = [
            self::SECRET_CRYPT_KEY,
            'composer' . ' update',
            'composer' . ' require',
            'patch' . ' -p1',
            'git' . ' apply',
            'setup' . ':upgrade',
        ];

        foreach ($results as $result) {
            $serialized = strtolower((string) json_encode($result->toArray()));
            foreach ($forbiddenPatterns as $forbidden) {
                self::assertStringNotContainsString(
                    strtolower($forbidden),
                    $serialized,
                    sprintf('Check %s leaked forbidden string "%s".', $result->getCheckId(), $forbidden)
                );
            }
        }
    }

    private function makeResourceConnectionStub(int $adminCount, int $wildcardCount): ResourceConnection
    {
        $select = $this->createStub(Select::class);
        $select->method('from')->willReturnSelf();
        $select->method('joinInner')->willReturnSelf();
        $select->method('where')->willReturnSelf();

        $adapter = $this->createStub(AdapterInterface::class);
        $adapter->method('select')->willReturn($select);

        $callIndex = 0;
        $adapter->method('fetchRow')->willReturnCallback(
            static function () use (&$callIndex, $adminCount, $wildcardCount): array {
                $callIndex++;
                if ($callIndex === 1) {
                    return [
                        'active_count' => $adminCount,
                        'latest_created' => '2026-01-10 10:00:00',
                    ];
                }

                return [
                    'wildcard_count' => $wildcardCount,
                    'latest_created' => '2026-01-11 11:00:00',
                ];
            }
        );

        $resource = $this->createStub(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($adapter);
        $resource->method('getTableName')->willReturnArgument(0);

        return $resource;
    }
}

final class InMemoryPostureStateStorage implements StateStorageInterface
{
    /** @var array{admin_count: int, wildcard_integration_count: int, updated_at: string}|null */
    private ?array $baseline = null;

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
        return $this->baseline;
    }

    public function savePrivilegedBaseline(array $baseline): void
    {
        $this->baseline = $baseline;
    }

    public function getAlertState(): array
    {
        return [];
    }

    public function saveAlertState(array $state): void
    {
    }
}
