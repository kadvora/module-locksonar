<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\ViewModel;

use Kadvora\LockSonar\Api\Data\EnvironmentProfile;
use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\ViewModel\DashboardViewModel;
use Magento\Backend\Model\UrlInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\AuthorizationInterface;
use PHPUnit\Framework\TestCase;

final class DashboardViewModelTest extends TestCase
{
    public function testUnreadableSnapshotIsNotFirstRun(): void
    {
        $state = self::createStub(StateStorageInterface::class);
        $state->method('getLastSnapshot')->willThrowException(
            new \Kadvora\LockSonar\Model\Feed\StateStorageException('State read failed.')
        );
        $model = new DashboardViewModel(
            $state,
            self::createStub(ScopeConfigInterface::class),
            self::createStub(UrlInterface::class),
            self::createStub(AuthorizationInterface::class)
        );
        self::assertNull($model->getSnapshot());
        self::assertTrue($model->hasSnapshotError());
        self::assertStringContainsString('unavailable', $model->getSnapshotLabel(null));
    }

    public function testManualScanIsIndependentOfCron(): void
    {
        foreach ([false, true] as $enabled) {
            $config = self::createStub(ScopeConfigInterface::class);
            $config->method('isSetFlag')->willReturnMap([['locksonar/general/enabled', 'default', null, $enabled]]);
            $auth = self::createStub(AuthorizationInterface::class);
            $auth->method('isAllowed')->willReturn(true);
            $model = new DashboardViewModel(
                self::createStub(StateStorageInterface::class),
                $config,
                self::createStub(UrlInterface::class),
                $auth
            );
            self::assertSame($enabled, $model->isScheduleEnabled());
            self::assertTrue($model->canRunScan());
        }
    }

    public function testLegacyFailureDoesNotLabelTheAttemptAsAnAssessment(): void
    {
        $legacy = $this->createSnapshot([])->toArray();
        unset($legacy['failed_attempt_at'], $legacy['retained_status'], $legacy['coverage']);
        $legacy['feed']['error'] = 'Feed offline';
        $label = $this->createViewModel()->getSnapshotLabel(ScanSnapshot::fromArray($legacy));
        self::assertStringContainsString('No assessment available', $label);
    }

    public function testFailedRefreshNamesLastAssessmentOnlyWhenRetained(): void
    {
        $model = $this->createViewModel();
        $previous = $this->createSnapshot([]);
        foreach ([null, $previous] as $saved) {
            $failed = ScanSnapshot::failedAttempt(
                '2026-12-17T10:00:00Z',
                'Unavailable',
                $previous->getEnvironment(),
                FeedMetadata::fromArray([]),
                $saved
            );
            $label = $model->getSnapshotLabel($failed);
            self::assertStringContainsString('Failed attempt', $label);
            self::assertStringContainsString('2026-12-17 10:00 UTC', $label);
            self::assertStringContainsString($saved ? '2026-12-16 14:00 UTC' : 'No assessment', $label);
        }
    }

    public function testGetKpiSummaryComputesExactCriticalOrExploitedAndCategoryCounts(): void
    {
        $viewModel = $this->createViewModel();

        $findings = [
            // 1. Core + Active + Critical (not exploited)
            Finding::fromArray([
                'id' => 'apsb26-crit-only',
                'advisory_id' => 'APSB26-101',
                'title' => 'Core critical advisory',
                'target_type' => 'core',
                'severity' => Finding::SEVERITY_CRITICAL,
                'status' => Finding::STATUS_ACTIVE_EXPOSURE,
                'actively_exploited' => false,
                'cisa_kev' => false,
            ]),
            // 2. Core + Active + High + Actively Exploited (NOT critical)
            Finding::fromArray([
                'id' => 'apsb26-exploited-high',
                'advisory_id' => 'APSB26-102',
                'title' => 'Core high exploited advisory',
                'target_type' => 'core',
                'severity' => 'HIGH',
                'status' => Finding::STATUS_ACTIVE_EXPOSURE,
                'actively_exploited' => true,
                'cisa_kev' => false,
            ]),
            // 3. Core + Active + Critical + Actively Exploited (overlap — counted once in union)
            Finding::fromArray([
                'id' => 'apsb26-crit-and-kev',
                'advisory_id' => 'APSB26-103',
                'title' => 'Core critical and KEV advisory',
                'target_type' => 'core',
                'severity' => Finding::SEVERITY_CRITICAL,
                'status' => Finding::STATUS_ACTIVE_EXPOSURE,
                'actively_exploited' => true,
                'cisa_kev' => true,
            ]),
            // 4. Third-party (composer package) + Active + Important + CISA KEV (NOT critical)
            Finding::fromArray([
                'id' => 'ghsa-tp-kev',
                'advisory_id' => 'GHSA-1111-2222-3333',
                'title' => 'Third-party KEV package flaw',
                'target_type' => 'third_party',
                'severity' => Finding::SEVERITY_IMPORTANT,
                'status' => Finding::STATUS_ACTIVE_EXPOSURE,
                'actively_exploited' => false,
                'cisa_kev' => true,
                'composer_package' => 'symfony/http-foundation',
            ]),
            // 5. Third-party (module only, no composer_package) + Active + Moderate
            Finding::fromArray([
                'id' => 'tp-module-only',
                'advisory_id' => 'TP-2026-001',
                'title' => 'Module-only extension advisory',
                'target_type' => 'third_party',
                'severity' => Finding::SEVERITY_MODERATE,
                'status' => Finding::STATUS_ACTIVE_EXPOSURE,
            ]),
            // 6. Edge case: target_type=core but composer_package set -> classified as third-party
            Finding::fromArray([
                'id' => 'ghsa-pkg-fallback',
                'advisory_id' => 'GHSA-4444-5555-6666',
                'title' => 'Package fallback advisory',
                'target_type' => 'core',
                'severity' => Finding::SEVERITY_LOW,
                'status' => Finding::STATUS_ACTIVE_EXPOSURE,
                'composer_package' => 'monolog/monolog',
            ]),
            // 7. Core + Mitigated + Critical + Exploited (must NOT count in active or critical_or_exploited)
            Finding::fromArray([
                'id' => 'apsb26-mitigated',
                'advisory_id' => 'APSB26-104',
                'title' => 'Mitigated disabled module advisory',
                'target_type' => 'core',
                'severity' => Finding::SEVERITY_CRITICAL,
                'status' => Finding::STATUS_MITIGATED_BY_DISABLED_MODULE,
                'actively_exploited' => true,
                'cisa_kev' => true,
            ]),
        ];

        $snapshot = $this->createSnapshot($findings, [
            new PostureResult('c1', 'Check 1', PostureResult::STATUS_PASS, 'PCI 1', 'ok', 'none'),
            new PostureResult('c2', 'Check 2', PostureResult::STATUS_WARN, 'PCI 2', 'warn', 'fix'),
            new PostureResult('c3', 'Check 3', PostureResult::STATUS_FAIL, 'PCI 3', 'fail', 'fix now'),
        ]);

        $kpi = $viewModel->getKpiSummary($snapshot);

        self::assertSame('CRITICAL EXPOSURE', $kpi['overall_label']);
        self::assertSame('fail', $kpi['overall_tone']);
        self::assertSame(6, $kpi['active_count']);
        self::assertSame(2, $kpi['critical_count']);
        self::assertSame(3, $kpi['exploited_count']);
        // Union of 2 critical + 3 exploited with 1 overlap = 4 (NOT max(2, 3) = 3!)
        self::assertSame(4, $kpi['critical_or_exploited_count']);
        self::assertSame(1, $kpi['mitigated_count']);
        self::assertSame(4, $kpi['core_count']);
        self::assertSame(3, $kpi['third_party_count']);
        self::assertSame(count($findings), $kpi['core_count'] + $kpi['third_party_count']);
        self::assertSame(1, $kpi['posture_pass']);
        self::assertSame(1, $kpi['posture_warn']);
        self::assertSame(1, $kpi['posture_fail']);
        self::assertSame(3, $kpi['posture_total']);

        // Parity check: helpers must match KPI counters 1-to-1
        $helperCriticalOrExploited = 0;
        $helperThirdParty = 0;
        foreach ($findings as $finding) {
            if ($viewModel->isCriticalOrExploitedFinding($finding)) {
                $helperCriticalOrExploited++;
            }
            if ($viewModel->isThirdPartyFinding($finding)) {
                $helperThirdParty++;
            }
        }
        self::assertSame($kpi['critical_or_exploited_count'], $helperCriticalOrExploited);
        self::assertSame($kpi['third_party_count'], $helperThirdParty);
    }

    public function testBuildSearchIndexIncludesAllKeyFieldsLowercased(): void
    {
        $viewModel = $this->createViewModel();

        $finding = Finding::fromArray([
            'id' => 'finding-internal-42',
            'advisory_id' => 'APSB26-146',
            'title' => 'SessionReaper   Deserialization   Flaw',
            'target_type' => 'third_party',
            'severity' => Finding::SEVERITY_CRITICAL,
            'cves' => ['CVE-2026-12345', 'CVE-2026-67890'],
            'status' => Finding::STATUS_ACTIVE_EXPOSURE,
            'composer_package' => 'Laminas/Laminas-Http',
            'affected_modules' => ['Magento_Webapi', 'Vendor_CustomExt'],
            'patch_identifiers' => ['VULN-32001', 'MDVA-99999'],
        ]);

        $searchIndex = $viewModel->buildSearchIndex($finding);

        self::assertSame(strtolower($searchIndex), $searchIndex);
        self::assertStringContainsString('apsb26-146', $searchIndex);
        self::assertStringContainsString('finding-internal-42', $searchIndex);
        self::assertStringContainsString('sessionreaper deserialization flaw', $searchIndex);
        self::assertStringContainsString('cve-2026-12345', $searchIndex);
        self::assertStringContainsString('cve-2026-67890', $searchIndex);
        self::assertStringContainsString('laminas/laminas-http', $searchIndex);
        self::assertStringContainsString('magento_webapi', $searchIndex);
        self::assertStringContainsString('vendor_customext', $searchIndex);
        self::assertStringContainsString('vuln-32001', $searchIndex);
        self::assertStringContainsString('mdva-99999', $searchIndex);
        self::assertStringNotContainsString('  ', $searchIndex);
    }

    public function testGetOrderedFindingsPrioritizesActiveExploitedSeverityAndSequence(): void
    {
        $viewModel = $this->createViewModel();

        $mitigatedCritical = Finding::fromArray([
            'id' => 'f-mitigated',
            'advisory_id' => 'APSB26-200',
            'title' => 'Mitigated critical',
            'severity' => Finding::SEVERITY_CRITICAL,
            'cvss_score' => 9.8,
            'status' => Finding::STATUS_MITIGATED_BY_DISABLED_MODULE,
            'actively_exploited' => true,
        ]);

        $activeModerate = Finding::fromArray([
            'id' => 'f-moderate',
            'advisory_id' => 'GHSA-mod',
            'title' => 'Active moderate',
            'target_type' => 'third_party',
            'severity' => Finding::SEVERITY_MODERATE,
            'cvss_score' => 5.3,
            'status' => Finding::STATUS_ACTIVE_EXPOSURE,
        ]);

        $activeExploited = Finding::fromArray([
            'id' => 'f-exploited',
            'advisory_id' => 'APSB26-100',
            'title' => 'Active exploited',
            'severity' => 'HIGH',
            'cvss_score' => 8.8,
            'status' => Finding::STATUS_ACTIVE_EXPOSURE,
            'actively_exploited' => true,
        ]);

        $snapshot = $this->createSnapshot([$mitigatedCritical, $activeModerate, $activeExploited]);
        $ordered = $viewModel->getOrderedFindings($snapshot);

        self::assertSame(['APSB26-100', 'GHSA-mod', 'APSB26-200'], array_map(
            static fn (Finding $f): string => $f->getAdvisoryId(),
            $ordered
        ));
    }

    private function createViewModel(): DashboardViewModel
    {
        return new DashboardViewModel(
            self::createStub(StateStorageInterface::class),
            self::createStub(ScopeConfigInterface::class),
            self::createStub(UrlInterface::class),
            self::createStub(AuthorizationInterface::class)
        );
    }

    /**
     * @param list<Finding> $findings
     * @param list<PostureResult> $postureResults
     */
    private function createSnapshot(array $findings, array $postureResults = []): ScanSnapshot
    {
        return new ScanSnapshot(
            scannedAt: '2026-12-16T14:00:00+00:00',
            overallStatus: ScanSnapshot::STATUS_CRITICAL_EXPOSURE,
            environment: new EnvironmentProfile(
                distribution: EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE,
                baseVersion: '2.4.9',
                branch: '2.4.9',
                phpVersion: '8.4.28',
                patchTools: []
            ),
            feed: new FeedMetadata(
                schemaVersion: '1.0',
                feedId: 'locksonar-community-v1',
                generatedAt: '2026-12-16T13:00:00Z',
                sequenceNumber: 2026121605,
                signatureValid: true,
                isStale: false,
                fetchedAt: '2026-12-16T14:00:00Z'
            ),
            findings: $findings,
            postureResults: $postureResults
        );
    }
}
