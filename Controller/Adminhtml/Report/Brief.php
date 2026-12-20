<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Controller\Adminhtml\Report;

use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Report\TechnicalBriefGenerator;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Controller\Result\RawFactory;
use Magento\Framework\Controller\ResultInterface;

class Brief extends Action implements HttpGetActionInterface
{
    public const ADMIN_RESOURCE = 'Kadvora_LockSonar::reports';
    private const XML_PATH_STORE_LABEL = 'locksonar/general/store_label';

    public function __construct(
        Context $context,
        private readonly RawFactory $resultRawFactory,
        private readonly StateStorageInterface $stateStorage,
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly TechnicalBriefGenerator $briefGenerator
    ) {
        parent::__construct($context);
    }

    public function execute(): ResultInterface
    {
        $result = $this->resultRawFactory->create();
        $readFailed = false;
        try {
            $snapshot = $this->stateStorage->getLastSnapshot();
        } catch (\Kadvora\LockSonar\Model\Feed\StateStorageException) {
            $snapshot = null;
            $readFailed = true;
        }
        if ($snapshot === null) {
            $result->setHttpResponseCode($readFailed ? 500 : 404);
            $result->setHeader('Content-Type', 'text/plain; charset=UTF-8', true);
            $result->setHeader('X-Content-Type-Options', 'nosniff', true);
            $result->setContents($readFailed
                ? 'Unable to read the saved assessment. Check the LockSonar log.'
                : 'No LockSonar scan snapshot is available yet. Run a passive scan first.');
            return $result;
        }

        $format = strtolower(trim((string) $this->getRequest()->getParam('format', 'md')));
        $storeLabelRaw = $this->scopeConfig->getValue(self::XML_PATH_STORE_LABEL);
        $storeLabel = is_string($storeLabelRaw) && trim($storeLabelRaw) !== ''
            ? trim($storeLabelRaw)
            : 'Magento Store';

        if ($format === 'json') {
            $content = $this->briefGenerator->generateJson($snapshot, $storeLabel);
            $contentType = 'application/json; charset=UTF-8';
            $extension = 'json';
        } else {
            $content = $this->briefGenerator->generateMarkdown($snapshot, $storeLabel);
            $contentType = 'text/markdown; charset=UTF-8';
            $extension = 'md';
        }

        $result->setHeader('Content-Type', $contentType, true);
        $result->setHeader('X-Content-Type-Options', 'nosniff', true);
        $result->setHeader('Cache-Control', 'no-store, no-cache, must-revalidate', true);
        $result->setHeader('Referrer-Policy', 'no-referrer', true);
        $result->setHeader('X-Frame-Options', 'SAMEORIGIN', true);

        if ((string) $this->getRequest()->getParam('download', '') === '1') {
            $result->setHeader(
                'Content-Disposition',
                sprintf('attachment; filename="locksonar-technical-brief.%s"', $extension),
                true
            );
        }

        $result->setContents($content);

        return $result;
    }
}
