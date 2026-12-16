<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Controller\Adminhtml\Scan;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\ScanRunnerInterface;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\JsonFactory;
use Magento\Framework\Controller\ResultInterface;
use Magento\Framework\Data\Form\FormKey\Validator as FormKeyValidator;
use Psr\Log\LoggerInterface;

class Run extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Kadvora_LockSonar::scan';

    public function __construct(
        Context $context,
        private readonly JsonFactory $resultJsonFactory,
        private readonly FormKeyValidator $formKeyValidator,
        private readonly ScanRunnerInterface $scanRunner,
        private readonly LoggerInterface $logger
    ) {
        parent::__construct($context);
    }

    public function execute(): ResultInterface
    {
        $result = $this->resultJsonFactory->create();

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
            foreach ($snapshot->getFindings() as $finding) {
                if ($finding->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE) {
                    $activeExposures++;
                }
            }

            return $result->setData([
                'success' => true,
                'overall_status' => $snapshot->getOverallStatus(),
                'scanned_at' => $snapshot->getScannedAt(),
                'active_exposures' => $activeExposures,
                'findings_count' => count($snapshot->getFindings()),
                'posture_count' => count($snapshot->getPostureResults()),
                'errors' => $snapshot->getErrors(),
                'message' => (string) __('Passive security scan completed successfully.'),
            ]);
        } catch (\Throwable $exception) {
            $this->logger->error(
                sprintf('[LockSonar] Manual Adminhtml scan failed: %s', $exception->getMessage())
            );
            $result->setHttpResponseCode(500);
            return $result->setData([
                'success' => false,
                'message' => (string) __('Scan failed. Check var/log/locksonar.log for details.'),
            ]);
        }
    }
}
