<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\ViewModel;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Config\ConfigProvider;
use Magento\Backend\Model\UrlInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\AuthorizationInterface;
use Magento\Framework\View\Element\Block\ArgumentInterface;

class DashboardViewModel implements ArgumentInterface
{
    private const XML_PATH_STORE_LABEL = 'locksonar/general/store_label';

    private bool $snapshotError = false;
    private bool $snapshotLoaded = false;
    private ?ScanSnapshot $cachedSnapshot = null;

    public function __construct(
        private readonly StateStorageInterface $stateStorage,
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly UrlInterface $urlBuilder,
        private readonly AuthorizationInterface $authorization
    ) {
    }

    public function getSnapshot(): ?ScanSnapshot
    {
        if (!$this->snapshotLoaded) {
            try {
                $this->cachedSnapshot = $this->stateStorage->getLastSnapshot();
            } catch (\Kadvora\LockSonar\Model\Feed\StateStorageException) {
                $this->snapshotError = true;
            }
            $this->snapshotLoaded = true;
        }

        return $this->cachedSnapshot;
    }

    public function hasSnapshotError(): bool
    {
        $this->getSnapshot();
        return $this->snapshotError;
    }

    public function getStoreLabel(): string
    {
        $value = $this->scopeConfig->getValue(self::XML_PATH_STORE_LABEL);
        return is_string($value) && trim($value) !== '' ? trim($value) : 'Magento Store';
    }

    public function isScheduleEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(ConfigProvider::XML_PATH_ENABLED);
    }

    public function getSnapshotLabel(?ScanSnapshot $snapshot): string
    {
        if ($snapshot === null) {
            return $this->hasSnapshotError()
                ? (string) __('Saved assessment unavailable.')
                : (string) __('No scans recorded yet.');
        }
        $assessment = $this->formatUtcDateTime($snapshot->getScannedAt());
        $failed = $snapshot->getFailedAttemptAt();
        if ($failed === null) {
            return (string) __('Last assessment %1', $assessment);
        }
        $attempt = $this->formatUtcDateTime($failed);
        return $snapshot->hasAssessment()
            ? (string) __('Failed attempt %1 · Previous assessment %2', $attempt, $assessment)
            : (string) __('Failed attempt %1 · No assessment available', $attempt);
    }

    public function canRunScan(): bool
    {
        return $this->authorization->isAllowed('Kadvora_LockSonar::scan');
    }

    public function canExportReports(): bool
    {
        return $this->authorization->isAllowed('Kadvora_LockSonar::reports');
    }

    public function canConfigure(): bool
    {
        return $this->authorization->isAllowed('Kadvora_LockSonar::config');
    }

    public function getScanRunUrl(): string
    {
        return $this->urlBuilder->getUrl('locksonar/scan/run');
    }

    public function getBriefMarkdownUrl(): string
    {
        return $this->urlBuilder->getUrl('locksonar/report/brief', ['format' => 'md']);
    }

    public function getBriefJsonUrl(): string
    {
        return $this->urlBuilder->getUrl('locksonar/report/brief', ['format' => 'json']);
    }

    public function getExecutiveReportUrl(): string
    {
        return $this->urlBuilder->getUrl('locksonar/report/executive');
    }

    public function getConfigUrl(): string
    {
        return $this->urlBuilder->getUrl('adminhtml/system_config/edit', ['section' => 'locksonar']);
    }

    /**
     * @return array{
     *     overall_label: string,
     *     overall_tone: string,
     *     active_count: int,
     *     critical_count: int,
     *     exploited_count: int,
     *     critical_or_exploited_count: int,
     *     mitigated_count: int,
     *     core_count: int,
     *     third_party_count: int,
     *     with_reference: int,
     *     without_reference: int,
     *     posture_pass: int,
     *     posture_warn: int,
     *     posture_fail: int,
     *     posture_total: int
     * }
     */
    public function getKpiSummary(ScanSnapshot $snapshot): array
    {
        $activeCount = 0;
        $criticalCount = 0;
        $exploitedCount = 0;
        $criticalOrExploitedCount = 0;
        $mitigatedCount = 0;
        $coreCount = 0;
        $thirdPartyCount = 0;
        $withReference = $withoutReference = 0;

        foreach ($snapshot->getFindings() as $finding) {
            if ($this->isThirdPartyFinding($finding)) {
                $thirdPartyCount++;
            } else {
                $coreCount++;
            }

            if ($finding->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE) {
                $activeCount++;
                if ($this->isThirdPartyFinding($finding)) {
                    if ($finding->getFixedVersion() === null) {
                        $withoutReference++;
                    } else {
                        $withReference++;
                    }
                }
                if (strtoupper(trim($finding->getSeverity())) === Finding::SEVERITY_CRITICAL) {
                    $criticalCount++;
                }
                if ($finding->isActivelyExploited() || $finding->isCisaKev()) {
                    $exploitedCount++;
                }
                if ($this->isCriticalOrExploitedFinding($finding)) {
                    $criticalOrExploitedCount++;
                }
            } elseif ($finding->getStatus() === Finding::STATUS_MITIGATED_BY_DISABLED_MODULE) {
                $mitigatedCount++;
            }
        }

        $posturePass = 0;
        $postureWarn = 0;
        $postureFail = 0;
        $postureResults = $snapshot->getPostureResults();
        foreach ($postureResults as $result) {
            if ($result->getStatus() === PostureResult::STATUS_PASS) {
                $posturePass++;
            } elseif ($result->getStatus() === PostureResult::STATUS_FAIL) {
                $postureFail++;
            } else {
                $postureWarn++;
            }
        }

        $overall = $snapshot->getOverallStatus();
        [$overallLabel, $overallTone] = match ($overall) {
            ScanSnapshot::STATUS_PROTECTED => ['PROTECTED', 'pass'],
            ScanSnapshot::STATUS_CRITICAL_EXPOSURE => ['CRITICAL EXPOSURE', 'fail'],
            default => ['MAINTENANCE NEEDED', 'warn'],
        };

        return [
            'overall_label' => $overallLabel,
            'overall_tone' => $overallTone,
            'active_count' => $activeCount,
            'critical_count' => $criticalCount,
            'exploited_count' => $exploitedCount,
            'critical_or_exploited_count' => $criticalOrExploitedCount,
            'mitigated_count' => $mitigatedCount,
            'core_count' => $coreCount,
            'third_party_count' => $thirdPartyCount,
            'with_reference' => $withReference,
            'without_reference' => $withoutReference,
            'posture_pass' => $posturePass,
            'posture_warn' => $postureWarn,
            'posture_fail' => $postureFail,
            'posture_total' => count($postureResults),
        ];
    }

    public function isThirdPartyFinding(Finding $finding): bool
    {
        $targetType = strtolower(trim($finding->getTargetType()));
        $composerPackage = $finding->getComposerPackage();

        return ($targetType !== '' && $targetType !== 'core')
            || ($composerPackage !== null && trim($composerPackage) !== '');
    }

    public function isCriticalOrExploitedFinding(Finding $finding): bool
    {
        if ($finding->getStatus() !== Finding::STATUS_ACTIVE_EXPOSURE) {
            return false;
        }

        return strtoupper(trim($finding->getSeverity())) === Finding::SEVERITY_CRITICAL
            || $finding->isActivelyExploited()
            || $finding->isCisaKev();
    }

    public function buildSearchIndex(Finding $finding): string
    {
        $parts = [
            $finding->getAdvisoryId(),
            $finding->getId(),
            $finding->getTitle(),
            implode(' ', $finding->getCves()),
            $finding->getComposerPackage() ?? '',
            implode(' ', $finding->getAffectedModules()),
            implode(' ', $finding->getPatchIdentifiers()),
        ];

        $joined = trim((string) preg_replace('/\s+/', ' ', implode(' ', $parts)));
        if ($joined === '') {
            return '';
        }

        return function_exists('mb_strtolower')
            ? mb_strtolower($joined, 'UTF-8')
            : strtolower($joined);
    }

    /**
     * Returns findings ordered by real security priority (Active Exposure -> Exploited / KEV
     * -> Severity -> CVSS -> Exposure Days -> Patch Chain Sequence).
     *
     * @return list<Finding>
     */
    public function getOrderedFindings(ScanSnapshot $snapshot): array
    {
        $findings = $snapshot->getFindings();
        usort($findings, function (Finding $a, Finding $b): int {
            $statusCmp = $this->getStatusRank($a->getStatus()) <=> $this->getStatusRank($b->getStatus());
            if ($statusCmp !== 0) {
                return $statusCmp;
            }

            $exploitedCmp = ((int) $b->isActivelyExploited()) <=> ((int) $a->isActivelyExploited());
            if ($exploitedCmp !== 0) {
                return $exploitedCmp;
            }

            $kevCmp = ((int) $b->isCisaKev()) <=> ((int) $a->isCisaKev());
            if ($kevCmp !== 0) {
                return $kevCmp;
            }

            $sevCmp = $this->getSeverityRank($b->getSeverity()) <=> $this->getSeverityRank($a->getSeverity());
            if ($sevCmp !== 0) {
                return $sevCmp;
            }

            $cvssCmp = ($b->getCvssScore() ?? -1.0) <=> ($a->getCvssScore() ?? -1.0);
            if ($cvssCmp !== 0) {
                return $cvssCmp;
            }

            $daysCmp = ($b->getExposureDays() ?? -1) <=> ($a->getExposureDays() ?? -1);
            if ($daysCmp !== 0) {
                return $daysCmp;
            }

            $aSeq = $a->getSequenceOrder() > 0 ? $a->getSequenceOrder() : PHP_INT_MAX;
            $bSeq = $b->getSequenceOrder() > 0 ? $b->getSequenceOrder() : PHP_INT_MAX;
            if ($aSeq !== $bSeq) {
                return $aSeq <=> $bSeq;
            }

            return strcmp($a->getAdvisoryId(), $b->getAdvisoryId());
        });

        return $findings;
    }

    public function getSeverityRank(string $severity): int
    {
        return match (strtoupper(trim($severity))) {
            Finding::SEVERITY_CRITICAL => 5,
            'HIGH' => 4,
            Finding::SEVERITY_IMPORTANT => 3,
            Finding::SEVERITY_MODERATE, 'MEDIUM' => 2,
            Finding::SEVERITY_LOW => 1,
            default => 0,
        };
    }

    public function getStatusRank(string $status): int
    {
        return match ($status) {
            Finding::STATUS_ACTIVE_EXPOSURE => 1,
            Finding::STATUS_MITIGATED_BY_DISABLED_MODULE => 2,
            Finding::STATUS_PATCHED => 3,
            default => 4,
        };
    }

    public function formatDistributionLabel(string $distribution): string
    {
        return match (strtolower(trim($distribution))) {
            'magento-open-source', 'open_source' => 'Magento Open Source',
            'mage-os', 'mage_os' => 'Mage-OS',
            'adobe-commerce', 'adobe_commerce', 'adobe-commerce-cloud', 'adobe_commerce_cloud' => 'Adobe Commerce',
            default => 'Magento Platform',
        };
    }

    public function formatDetectionSourceLabel(string $source): string
    {
        return match (strtolower(trim($source))) {
            'code-fingerprint' => 'Code Fingerprint',
            'patch-conflict' => 'Conflicting patch records',
            'patch-declared' => 'Patch declared, application unconfirmed',
            'patch-missing' => 'Patch reported missing or reverted',
            'patch-status' => 'Adobe patch-status',
            'branch-rule' => 'Version match · Patch status unverified',
            'third-party-composer-lock' => 'Composer Lockfile',
            'third-party-module-metadata' => 'Module Registry',
            default => 'Security Feed',
        };
    }

    public function formatUtcDateTime(string $isoTimestamp): string
    {
        $trimmed = trim($isoTimestamp);
        if ($trimmed === '') {
            return 'n/a';
        }

        try {
            $dt = new \DateTimeImmutable($trimmed);
            return $dt->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i') . ' UTC';
        } catch (\Throwable) {
            return $trimmed;
        }
    }

    public function formatUtcDate(string $isoTimestamp): string
    {
        $trimmed = trim($isoTimestamp);
        if ($trimmed === '') {
            return '';
        }

        try {
            $dt = new \DateTimeImmutable($trimmed);
            return $dt->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d');
        } catch (\Throwable) {
            return $trimmed;
        }
    }

    public function getFrontendConfigJson(): string
    {
        $config = [
            'scanUrl' => $this->getScanRunUrl(),
            'briefMarkdownUrl' => $this->getBriefMarkdownUrl(),
            'briefJsonUrl' => $this->getBriefJsonUrl(),
        ];

        $encoded = json_encode($config, JSON_UNESCAPED_SLASHES);

        return $encoded !== false ? $encoded : '{}';
    }
}
