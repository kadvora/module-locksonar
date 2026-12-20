<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Controller\Adminhtml\Scan;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\ScanRunnerInterface;
use Kadvora\LockSonar\Model\Security\SecretRedactor;
use Kadvora\LockSonar\ViewModel\DashboardViewModel;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Backend\Block\Template;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\JsonFactory;
use Magento\Framework\Controller\ResultInterface;
use Magento\Framework\Data\Form\FormKey\Validator as FormKeyValidator;
use Magento\Framework\View\LayoutFactory;
use Psr\Log\LoggerInterface;

class Run extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Kadvora_LockSonar::scan';

    private readonly SecretRedactor $secretRedactor;

    public function __construct(
        Context $context,
        private readonly JsonFactory $resultJsonFactory,
        private readonly FormKeyValidator $formKeyValidator,
        private readonly ScanRunnerInterface $scanRunner,
        private readonly LayoutFactory $layoutFactory,
        private readonly DashboardViewModel $dashboardViewModel,
        private readonly LoggerInterface $logger,
        ?SecretRedactor $secretRedactor = null
    ) {
        parent::__construct($context);
        $this->secretRedactor = $secretRedactor ?? new SecretRedactor();
    }

    public function execute(): ResultInterface
    {
        $result = $this->resultJsonFactory->create();
        $result->setHeader('Cache-Control', 'no-store, no-cache, must-revalidate', true);
        $result->setHeader('X-Content-Type-Options', 'nosniff', true);

        if (!$this->formKeyValidator->validate($this->getRequest())) {
            $result->setHttpResponseCode(403);
            return $result->setData([
                'success' => false,
                'message' => (string) __('Invalid form key. Refresh the page and try again.'),
            ]);
        }

        try {
            $snapshot = $this->scanRunner->run(false);
            $activeExposures = 0;
            $mitigatedCount = 0;
            foreach ($snapshot->getFindings() as $finding) {
                if ($finding->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE) {
                    $activeExposures++;
                } elseif ($finding->getStatus() === Finding::STATUS_MITIGATED_BY_DISABLED_MODULE) {
                    $mitigatedCount++;
                }
            }

            $posturePass = 0;
            $postureTotal = count($snapshot->getPostureResults());
            foreach ($snapshot->getPostureResults() as $postureResult) {
                if ($postureResult->getStatus() === PostureResult::STATUS_PASS) {
                    $posturePass++;
                }
            }

            return $result->setData([
                'success' => true,
                'coverage' => $snapshot->getCoverage(),
                'failed_attempt_at' => $snapshot->getFailedAttemptAt(),
                'retained_status' => $snapshot->getRetainedStatus(),
                'overall_status' => $snapshot->getOverallStatus(),
                'scanned_at' => $snapshot->getScannedAt(),
                'last_snapshot_label' => $this->dashboardViewModel->getSnapshotLabel($snapshot),
                'dashboard_html' => $this->renderDashboardContentHtml($snapshot),
                'active_exposures' => $activeExposures,
                'mitigated_count' => $mitigatedCount,
                'findings_count' => count($snapshot->getFindings()),
                'posture_pass' => $posturePass,
                'posture_total' => $postureTotal,
                'signature_valid' => $snapshot->getFeed()->isSignatureValid(),
                'errors' => $snapshot->getErrors(),
                'message' => $snapshot->getFailedAttemptAt() !== null
                    ? (string) __('Feed refresh failed.')
                    : (string) __('Security scan completed.'),
            ]);
        } catch (\Kadvora\LockSonar\Model\Detector\ScanInProgress) {
            $result->setHttpResponseCode(409);
            return $result->setData([
                'success' => false,
                'message' => (string) __('A LockSonar scan is already running.'),
            ]);
        } catch (\Kadvora\LockSonar\Model\Feed\StateStorageException) {
            $result->setHttpResponseCode(500);
            return $result->setData([
                'success' => false,
                'status' => 'STATE_ERROR',
                'message' => (string) __('Scan interrupted. Check the LockSonar log and reload the saved assessment.'),
            ]);
        } catch (\Throwable $exception) {
            $this->logger->error(
                sprintf(
                    '[LockSonar] Manual Adminhtml scan failed: %s',
                    $this->secretRedactor->redact($exception->getMessage())
                )
            );
            $result->setHttpResponseCode(500);
            return $result->setData([
                'success' => false,
                'message' => (string) __('Scan could not complete. Please retry or check the system security log.'),
            ]);
        }
    }

    private function renderDashboardContentHtml(ScanSnapshot $snapshot): string
    {
        $layout = $this->layoutFactory->create();
        $block = $layout->createBlock(
            Template::class,
            'locksonar.dashboard.content',
            [
                'data' => [
                    'template' => 'Kadvora_LockSonar::dashboard/content.phtml',
                    'view_model' => $this->dashboardViewModel,
                    'snapshot' => $snapshot,
                ],
            ]
        );

        return $block->toHtml();
    }
}
