<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\ViewModel;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Magento\Backend\Model\UrlInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\AuthorizationInterface;
use Magento\Framework\View\Element\Block\ArgumentInterface;

class DashboardViewModel implements ArgumentInterface
{
    private const XML_PATH_STORE_LABEL = 'locksonar/general/store_label';

    private const SEVERITY_ORDER = [
        Finding::SEVERITY_CRITICAL => 1,
        'HIGH' => 2,
        Finding::SEVERITY_IMPORTANT => 3,
        Finding::SEVERITY_MODERATE => 4,
        'MEDIUM' => 4,
        Finding::SEVERITY_LOW => 5,
    ];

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
            $this->cachedSnapshot = $this->stateStorage->getLastSnapshot();
            $this->snapshotLoaded = true;
        }

        return $this->cachedSnapshot;
    }

    public function getStoreLabel(): string
    {
        $value = $this->scopeConfig->getValue(self::XML_PATH_STORE_LABEL);
        return is_string($value) && trim($value) !== '' ? trim($value) : 'Magento Store';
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
     *     mitigated_count: int,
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
        $mitigatedCount = 0;

        foreach ($snapshot->getFindings() as $finding) {
            if ($finding->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE) {
                $activeCount++;
                if ($finding->getSeverity() === Finding::SEVERITY_CRITICAL) {
                    $criticalCount++;
                }
                if ($finding->isActivelyExploited() || $finding->isCisaKev()) {
                    $exploitedCount++;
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
            'mitigated_count' => $mitigatedCount,
            'posture_pass' => $posturePass,
            'posture_warn' => $postureWarn,
            'posture_fail' => $postureFail,
            'posture_total' => count($postureResults),
        ];
    }

    /**
     * @return list<Finding>
     */
    public function getOrderedFindings(ScanSnapshot $snapshot): array
    {
        $findings = $snapshot->getFindings();
        usort($findings, static function (Finding $a, Finding $b): int {
            $aActive = $a->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE ? 0 : 1;
            $bActive = $b->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE ? 0 : 1;
            if ($aActive !== $bActive) {
                return $aActive <=> $bActive;
            }

            $aSeq = $a->getSequenceOrder();
            $bSeq = $b->getSequenceOrder();
            if ($aSeq > 0 && $bSeq > 0 && $aSeq !== $bSeq) {
                return $aSeq <=> $bSeq;
            }
            if ($aSeq > 0 && $bSeq === 0) {
                return -1;
            }
            if ($aSeq === 0 && $bSeq > 0) {
                return 1;
            }

            $aSev = self::SEVERITY_ORDER[strtoupper($a->getSeverity())] ?? 99;
            $bSev = self::SEVERITY_ORDER[strtoupper($b->getSeverity())] ?? 99;
            if ($aSev !== $bSev) {
                return $aSev <=> $bSev;
            }

            return strcmp($a->getAdvisoryId(), $b->getAdvisoryId());
        });

        return $findings;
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
