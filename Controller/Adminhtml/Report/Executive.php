<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Controller\Adminhtml\Report;

use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Report\ExecutiveReportGenerator;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Controller\Result\RawFactory;
use Magento\Framework\Controller\ResultInterface;

class Executive extends Action implements HttpGetActionInterface
{
    public const ADMIN_RESOURCE = 'Kadvora_LockSonar::reports';
    private const XML_PATH_STORE_LABEL = 'locksonar/general/store_label';

    public function __construct(
        Context $context,
        private readonly RawFactory $resultRawFactory,
        private readonly StateStorageInterface $stateStorage,
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly ExecutiveReportGenerator $executiveReportGenerator
    ) {
        parent::__construct($context);
    }

    public function execute(): ResultInterface
    {
        $result = $this->resultRawFactory->create();
        $snapshot = $this->stateStorage->getLastSnapshot();
        if ($snapshot === null) {
            $result->setHttpResponseCode(404);
            $result->setHeader('Content-Type', 'text/plain; charset=UTF-8', true);
            $result->setHeader('X-Content-Type-Options', 'nosniff', true);
            $result->setContents('No LockSonar scan snapshot is available yet. Run a passive scan first.');
            return $result;
        }

        $storeLabelRaw = $this->scopeConfig->getValue(self::XML_PATH_STORE_LABEL);
        $storeLabel = is_string($storeLabelRaw) && trim($storeLabelRaw) !== ''
            ? trim($storeLabelRaw)
            : 'Magento Store';

        $html = $this->executiveReportGenerator->generateHtml($snapshot, $storeLabel);

        $result->setHeader('Content-Type', 'text/html; charset=UTF-8', true);
        $result->setHeader('X-Content-Type-Options', 'nosniff', true);
        $result->setHeader(
            'Content-Security-Policy',
            "default-src 'none'; style-src 'unsafe-inline'; img-src data:;",
            true
        );
        $result->setHeader('Referrer-Policy', 'no-referrer', true);
        $result->setHeader('Cache-Control', 'no-store, no-cache, must-revalidate', true);
        $result->setContents($html);

        return $result;
    }
}
