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
