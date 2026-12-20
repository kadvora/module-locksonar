<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Detector;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Model\Detector\ReachabilityEvaluator;
use Kadvora\LockSonar\Model\Detector\SemverMatcher;
use Kadvora\LockSonar\Model\Detector\ThirdPartyScanner;
use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\Component\ComponentRegistrarInterface;
use Magento\Framework\Module\FullModuleList;
use Magento\Framework\Module\ModuleListInterface;
use PHPUnit\Framework\TestCase;

final class ThirdPartyScannerTest extends TestCase
{
    private string $tempRoot;

    protected function setUp(): void
    {
        $this->tempRoot = sys_get_temp_dir() . '/locksonar_tp_' . bin2hex(random_bytes(6));
        mkdir($this->tempRoot . '/app/code/Acme/Payments/etc', 0750, true);
    }

    protected function tearDown(): void
    {
        $this->removeDirectory($this->tempRoot);
    }

    public function testInventoryCannotLeakAcrossRootsOrIncludeDevelopmentPackages(): void
    {
        $root = $this->tempRoot;
        file_put_contents("$root/composer.lock", '{"packages":[{"name":"demo/ext","version":"1.0.0"}]}');
        $inventory = \Kadvora\LockSonar\Model\Detector\ComposerInventory::forRoot($root);
        file_put_contents("$root/app/composer.lock", json_encode([
            'packages' => [['name' => ' DEMO/ext ', 'version' => ' 1.5.0 ']],
            'packages-dev' => [['name' => 'demo/dev', 'version' => '1.0.0']],
        ], JSON_THROW_ON_ERROR));
        $findings = $this->createScanner()->scan([
            ['composer_package' => 'demo/ext', 'vulnerable_version_range' => '<2.0.0'],
            ['composer_package' => 'demo/dev', 'vulnerable_version_range' => '<2.0.0'],
        ], "$root/app", [], [], inventory: $inventory);
        self::assertCount(1, $findings);
        self::assertSame('1.5.0', $findings[0]->getInstalledVersion());
    }

    public function testDirectMatchNeverLoadsRegisteredModules(): void
    {
        file_put_contents($this->tempRoot . '/composer.lock', '{"packages":[{"name":"demo/ext","version":"1.0.0"}]}');
        $registrar = $this->createStub(ComponentRegistrarInterface::class);
        $registrar->method('getPaths')->willThrowException(new \RuntimeException('Unnecessary metadata lookup.'));
        $scanner = new ThirdPartyScanner(
            $this->createStub(DirectoryList::class), $registrar, new SemverMatcher(),
            new ReachabilityEvaluator($this->createStub(ModuleListInterface::class), $this->createStub(FullModuleList::class))
        );
        $results = $scanner->scan([
            ['composer_package' => 'demo/ext', 'vulnerable_version_range' => '<2.0.0'],
        ], $this->tempRoot);
        self::assertSame('1.0.0', $results[0]->getInstalledVersion());
    }

    public function testPackageFallbackPreservesRegistryOrderAfterNamedLookup(): void
    {
        $modules = ['A_First' => $this->tempRoot . '/app', 'B_Second' => $this->tempRoot . '/app/code'];
        file_put_contents($modules['A_First'] . '/composer.json', '{"name":"demo/ext","version":"1.0.0"}');
        file_put_contents($modules['B_Second'] . '/composer.json', '{"name":"demo/ext","version":"1.5.0"}');
        $records = [
            ['magento_module_name' => 'B_Second', 'vulnerable_version_range' => '<2.0.0'],
            ['composer_package' => 'demo/ext', 'vulnerable_version_range' => '<2.0.0'],
        ];
        $results = $this->createScanner()->scan($records, $this->tempRoot, $modules, []);
        self::assertSame('1.5.0', $results[0]->getInstalledVersion());
        self::assertSame('1.0.0', $results[1]->getInstalledVersion());
    }

    public function testDetectsVulnerableComposerPackageAndSkipsPatchedOne(): void
    {
        $composerLock = [
            'packages' => [
                ['name' => 'vendor/vuln-ext', 'version' => '1.3.4'],
                ['name' => 'vendor/safe-ext', 'version' => '2.4.0'],
            ],
        ];
        file_put_contents($this->tempRoot . '/composer.lock', (string) json_encode($composerLock));

        $advisories = [
            [
                'id' => 'TP-001',
                'composer_package' => 'vendor/vuln-ext',
                'magento_module_name' => 'Vendor_VulnExt',
                'cves' => ['CVE-2025-99999'],
                'title' => 'SQL Injection in Vendor VulnExt',
                'severity' => 'CRITICAL',
                'cvss_score' => 9.8,
                'actively_exploited' => true,
                'vulnerable_version_range' => '>=1.0.0, <1.4.0 || >=2.0.0, <2.1.0',
                'fixed_version' => '1.4.0',
                'remediation_status' => 'available',
                'mitigations' => [
                    ['layer' => 'waf', 'description' => 'Block unauthenticated requests to /vulnext/api/*'],
                ],
                'post_patch_hygiene' => [
                    'required_if_exposed' => true,
                    'steps' => ['Rotate database credentials and inspect admin accounts.'],
                ],
                'reference_urls' => ['https://example.invalid/advisory/tp-001'],
            ],
            [
                'id' => 'TP-002',
                'composer_package' => 'vendor/safe-ext',
                'magento_module_name' => 'Vendor_SafeExt',
                'cves' => ['CVE-2025-11111'],
                'title' => 'Patched XSS',
                'severity' => 'MODERATE',
                'cvss_score' => 5.4,
                'actively_exploited' => false,
                'vulnerable_version_range' => '<2.4.0',
                'fixed_version' => '2.4.0',
                'remediation_status' => 'available',
                'mitigations' => [],
                'post_patch_hygiene' => ['required_if_exposed' => false, 'steps' => []],
                'reference_urls' => [],
            ],
        ];

        $scanner = $this->createScanner();
        $findings = $scanner->scan(
            $advisories,
            $this->tempRoot,
            [],
            ['Vendor_VulnExt' => 1, 'Vendor_SafeExt' => 1]
        );

        self::assertCount(1, $findings);
        self::assertSame('TP-001', $findings[0]->getId());
        self::assertSame(Finding::STATUS_ACTIVE_EXPOSURE, $findings[0]->getStatus());
        self::assertSame('1.3.4', $findings[0]->getInstalledVersion());
        self::assertSame('1.4.0', $findings[0]->getFixedVersion());
    }

    public function testDetectsAppCodeModuleAndMarksDisabledModuleAsMitigated(): void
    {
        $moduleDir = $this->tempRoot . '/app/code/Acme/Payments';
        file_put_contents(
            $moduleDir . '/etc/module.xml',
            '<?xml version="1.0"?><config><module name="Acme_Payments" setup_version="1.2.0"/></config>'
        );
        file_put_contents(
            $moduleDir . '/composer.json',
            (string) json_encode(['name' => 'acme/module-payments', 'version' => '1.2.0'])
        );

        $advisories = [
            [
                'id' => 'TP-ACME',
                'composer_package' => 'acme/module-payments',
                'magento_module_name' => 'Acme_Payments',
                'cves' => ['CVE-2026-0001'],
                'title' => 'Auth bypass in Acme Payments',
                'severity' => 'IMPORTANT',
                'cvss_score' => 8.1,
                'actively_exploited' => false,
                'vulnerable_version_range' => '<=1.2.0',
                'fixed_version' => '1.2.1',
                'remediation_status' => 'available',
                'mitigations' => [],
                'post_patch_hygiene' => ['required_if_exposed' => false, 'steps' => []],
                'reference_urls' => [],
            ],
        ];

        $scanner = $this->createScanner();
        $findings = $scanner->scan(
            $advisories,
            $this->tempRoot,
            ['Acme_Payments' => $moduleDir],
            ['Acme_Payments' => 0]
        );

        self::assertCount(1, $findings);
        self::assertSame('TP-ACME', $findings[0]->getId());
        self::assertSame(Finding::STATUS_MITIGATED_BY_DISABLED_MODULE, $findings[0]->getStatus());
        self::assertSame('1.2.0', $findings[0]->getInstalledVersion());
    }

    public function testDisjointIntervalsKeepTheGapAndDoNotInventAFixForALimit(): void
    {
        $matcher = new SemverMatcher();
        $range = '<1.2.0||>=2.0.0,<=2.3.0';
        self::assertTrue($matcher->satisfies('1.1.9', $range));
        self::assertFalse($matcher->satisfies('1.2.0', $range));
        self::assertFalse($matcher->satisfies('1.9.9', $range));
        self::assertTrue($matcher->satisfies('2.0.0', $range));
        self::assertTrue($matcher->satisfies('2.3.0', $range));
        self::assertFalse($matcher->satisfies('2.3.1', $range));
        file_put_contents($this->tempRoot . '/composer.lock', json_encode([
            'packages' => [['name' => 'example/first', 'version' => '1.1.0']],
        ], JSON_THROW_ON_ERROR));
        $findings = $this->createScanner()->scan([[
            'id' => 'LSN-OSV-TEST',
            'composer_package' => 'example/first',
            'vulnerable_version_range' => '>=1.0.0,<1.2.0',
            'remediation_status' => 'MITIGATION_ONLY',
            'fixed_version' => null,
        ]]);
        self::assertCount(1, $findings);
        self::assertNull($findings[0]->getFixedVersion());
    }

    public function testScoreProvenanceSurvivesPersistenceAndCannotImplyFalsePrecision(): void
    {
        file_put_contents($this->tempRoot . '/composer.lock',
            '{"packages":[{"name":"vendor/example","version":"1.0"}]}');
        foreach (['reported', 'estimated', 'curated', null, 'other'] as $source) {
            $results = $this->createScanner()->scan([[
                'composer_package' => 'vendor/example', 'vulnerable_version_range' => '<2.0',
                'cvss_score' => 7.5, 'cvss_source' => $source,
            ]], $this->tempRoot, [], []);
            $stored = Finding::fromArray($results[0]->withExposureWindow('2026-01-01', 0, true, [])->toArray());
            self::assertSame(in_array($source, ['reported', 'curated'], true) ? 7.5 : null, $stored->getCvssScore());
            self::assertSame(in_array($source, ['reported', 'estimated', 'curated'], true)
                ? $source : 'unknown', $stored->toArray()['cvss_source']);
        }
    }

    public function testComposerRangesAndUnparseableVersions(): void
    {
        $matcher = new SemverMatcher();
        self::assertTrue($matcher->satisfies('1.9.9', '~1.2'));
        self::assertFalse($matcher->satisfies('1.9.9', '~1.2.0'));
        self::assertTrue($matcher->satisfies('1.2.9', '1.2.* || 3.*'));
        self::assertNull($matcher->satisfies('dev-main', '<1.0'));
        self::assertNull($matcher->satisfies('1.1', 'not-a-range'));
        file_put_contents($this->tempRoot . '/composer.lock',
            '{"packages":[{"name":"vendor/example","version":"dev-main"}]}');
        $unknown = false;
        $results = $this->createScanner()->scan([[
            'composer_package' => 'vendor/example', 'vulnerable_version_range' => '<1.0',
        ]], $this->tempRoot, [], [], $unknown);
        self::assertSame([], $results);
        self::assertTrue($unknown);
    }

    public function testSemverMatcherHandlesMagentoPatchSuffixes(): void
    {
        $matcher = new SemverMatcher();
        self::assertTrue($matcher->compare('2.4.7-p10', '2.4.7-p2') > 0);
        self::assertTrue($matcher->compare('2.4.7-p1', '2.4.7') > 0);
        self::assertTrue($matcher->compare('2.4.7', '2.4.7-rc1') > 0);
        self::assertTrue($matcher->satisfies('2.4.7-p3', '>=2.4.7-p1, <2.4.7-p4'));
        self::assertFalse($matcher->satisfies('2.4.7-p4', '>=2.4.7-p1, <2.4.7-p4'));
    }

    private function createScanner(): ThirdPartyScanner
    {
        $dirList = $this->createStub(DirectoryList::class);
        $dirList->method('getRoot')->willReturn($this->tempRoot);

        $registrar = $this->createStub(ComponentRegistrarInterface::class);
        $registrar->method('getPaths')->willReturn([]);

        $enabled = $this->createStub(ModuleListInterface::class);
        $full = $this->createStub(FullModuleList::class);

        return new ThirdPartyScanner(
            $dirList,
            $registrar,
            new SemverMatcher(),
            new ReachabilityEvaluator($enabled, $full)
        );
    }

    public function testSemverMatcherSupportsPackagistSinglePipeOrRanges(): void
    {
        $matcher = new SemverMatcher();
        $range = '>=5.4.0,<5.4.59|>=6.4.0,<6.4.53|>=7.4.0,<7.4.27|>=8.2.0,<8.2.2';

        self::assertTrue($matcher->satisfies('7.4.26', $range));
        self::assertTrue($matcher->satisfies('8.2.1', $range));
        self::assertFalse($matcher->satisfies('7.4.27', $range));
        self::assertFalse($matcher->satisfies('8.2.2', $range));
    }

    public function testResolveBranchFixedVersionAndPredisRangePrecision(): void
    {
        $matcher = new SemverMatcher();
        $multiBranchRange = '<7.4.27|>=8.0,<8.0.15|>=8.1,<8.1.15|>=8.2,<8.2.2';

        self::assertSame('7.4.27', $matcher->resolveBranchFixedVersion('7.4.26', $multiBranchRange, '8.2.2'));
        self::assertSame('8.0.15', $matcher->resolveBranchFixedVersion('8.0.14', $multiBranchRange, '8.2.2'));
        self::assertSame('8.1.15', $matcher->resolveBranchFixedVersion('8.1.14', $multiBranchRange, '8.2.2'));
        self::assertSame('8.2.2', $matcher->resolveBranchFixedVersion('8.2.1', $multiBranchRange, '8.2.2'));

        // Non-strict <= upper bound must fall back to advisory fixed_version
        self::assertSame('3.6.1', $matcher->resolveBranchFixedVersion('3.6.0', '<=3.6.0', '3.6.1'));
        self::assertSame('3.6.1', $matcher->resolveBranchFixedVersion('3.6.0', '>=3.0.0-RC1,<=3.6.0', '3.6.1'));
        self::assertNull($matcher->resolveBranchFixedVersion('3.6.0', '<=3.6.0', null));

        // Predis 2.4.1 must NOT match Predis 3.x range, while 3.0.0-RC1 and 3.6.0 MUST match
        self::assertFalse($matcher->satisfies('2.4.1', '>=3.0.0-RC1,<=3.6.0'));
        self::assertTrue($matcher->satisfies('3.0.0-RC1', '>=3.0.0-RC1,<=3.6.0'));
        self::assertTrue($matcher->satisfies('3.6.0', '>=3.0.0-RC1,<=3.6.0'));
        self::assertFalse($matcher->satisfies('3.6.1', '>=3.0.0-RC1,<=3.6.0'));
    }

    public function testThirdPartyScannerResolvesBranchFixedVersionAndAvoidsPredis241FalsePositive(): void
    {
        $composerLock = [
            'packages' => [
                ['name' => 'symfony/http-foundation', 'version' => 'v7.4.26'],
                ['name' => 'predis/predis', 'version' => 'v2.4.1'],
            ],
        ];
        file_put_contents($this->tempRoot . '/composer.lock', (string) json_encode($composerLock));

        $advisories = [
            [
                'id' => 'LSN-PKSA-8c2p-bf47-97n3',
                'composer_package' => 'symfony/http-foundation',
                'magento_module_name' => '',
                'cves' => ['CVE-2026-149628'],
                'title' => 'UriSigner bypass',
                'severity' => 'HIGH',
                'cvss_score' => 7.5,
                'actively_exploited' => false,
                'vulnerable_version_range' => '<7.4.27|>=8.0,<8.0.15|>=8.1,<8.1.15|>=8.2,<8.2.2',
                'fixed_version' => '8.2.2',
                'remediation_status' => 'UPGRADE_REQUIRED',
                'mitigations' => [],
                'post_patch_hygiene' => ['required_if_exposed' => false, 'steps' => []],
                'reference_urls' => ['https://symfony.com/cve-2026-149628'],
                'published_at' => '2026-12-16T08:16:58Z',
            ],
            [
                'id' => 'LSN-PKSA-f9j7-4qg7-xnh7',
                'composer_package' => 'predis/predis',
                'magento_module_name' => '',
                'cves' => [],
                'cwe' => 'CWE-93',
                'title' => 'Predis 3.x CRLF injection',
                'severity' => 'CRITICAL',
                'cvss_score' => 9.8,
                'actively_exploited' => false,
                'vulnerable_version_range' => '>=3.0.0-RC1,<=3.6.0',
                'fixed_version' => '3.6.1',
                'remediation_status' => 'UPGRADE_REQUIRED',
                'mitigations' => [],
                'post_patch_hygiene' => ['required_if_exposed' => true, 'steps' => []],
                'reference_urls' => ['https://github.com/predis/predis/security/advisories/GHSA-v32q-pmmw-cf38'],
                'published_at' => '2026-09-17T20:44:11Z',
            ],
        ];

        $scanner = $this->createScanner();
        $findings = $scanner->scan($advisories, $this->tempRoot, [], []);

        self::assertCount(1, $findings);
        self::assertSame('LSN-PKSA-8c2p-bf47-97n3', $findings[0]->getId());
        self::assertSame('7.4.26', $findings[0]->getInstalledVersion());
        self::assertSame('7.4.27', $findings[0]->getFixedVersion());
        self::assertSame('2026-12-16T08:16:58Z', $findings[0]->getPublishedAt());

        // Now verify predis/predis 3.6.0 IS detected with fixed_version 3.6.1
        file_put_contents(
            $this->tempRoot . '/composer.lock',
            (string) json_encode(['packages' => [['name' => 'predis/predis', 'version' => '3.6.0']]])
        );
        $predisFindings = $scanner->scan($advisories, $this->tempRoot, [], []);
        self::assertCount(1, $predisFindings);
        self::assertSame('LSN-PKSA-f9j7-4qg7-xnh7', $predisFindings[0]->getId());
        self::assertSame('3.6.0', $predisFindings[0]->getInstalledVersion());
        self::assertSame('3.6.1', $predisFindings[0]->getFixedVersion());
    }

    private function removeDirectory(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = scandir($dir);
        if (!is_array($items)) {
            return;
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . DIRECTORY_SEPARATOR . $item;
            if (is_link($path) || is_file($path)) {
                @unlink($path);
            } elseif (is_dir($path)) {
                $this->removeDirectory($path);
            }
        }
        @rmdir($dir);
    }
}
