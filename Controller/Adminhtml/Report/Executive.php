<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Controller\Adminhtml\Report;

use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Report\ExecutiveReportGenerator;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Csp\Api\CspAwareActionInterface;
use Magento\Csp\Api\Data\PolicyInterface;
use Magento\Csp\Model\Policy\FetchPolicy;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Controller\Result\RawFactory;
use Magento\Framework\Controller\ResultInterface;

class Executive extends Action implements HttpGetActionInterface, CspAwareActionInterface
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

    /**
     * Provides a strict, self-contained CSP rendered cleanly through Magento_Csp without header collision.
     *
     * @param PolicyInterface[] $appliedPolicies
     * @return PolicyInterface[]
     */
    public function modifyCsp(array $appliedPolicies): array
    {
        return [
            new FetchPolicy('default-src', true),
            new FetchPolicy('script-src', true),
            new FetchPolicy(
                'style-src',
                false,
                [],
                [],
                true,
                false,
                false,
                [],
                [$this->executiveReportGenerator->getStylesheetSha256() => 'sha256']
            ),
            new FetchPolicy('img-src', false, [], ['data'], true),
            new FetchPolicy('base-uri', true),
            new FetchPolicy('form-action', true),
            new FetchPolicy('frame-ancestors', false, [], [], true),
        ];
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
            $result->setHeader('X-Frame-Options', 'SAMEORIGIN', true);
            $result->setHeader('Referrer-Policy', 'no-referrer', true);
            $result->setHeader('Cache-Control', 'no-store, no-cache, must-revalidate', true);
            $result->setContents($readFailed
                ? 'Unable to read the saved assessment. Check the LockSonar log.'
                : 'No LockSonar scan snapshot is available yet. Run a passive scan first.');
            return $result;
        }

        $storeLabelRaw = $this->scopeConfig->getValue(self::XML_PATH_STORE_LABEL);
        $storeLabel = is_string($storeLabelRaw) && trim($storeLabelRaw) !== ''
            ? trim($storeLabelRaw)
            : 'Magento Store';

        $html = $this->executiveReportGenerator->generateHtml($snapshot, $storeLabel);

        $result->setHeader('Content-Type', 'text/html; charset=UTF-8', true);
        $result->setHeader('X-Content-Type-Options', 'nosniff', true);
        $result->setHeader('X-Frame-Options', 'SAMEORIGIN', true);
        $result->setHeader('Referrer-Policy', 'no-referrer', true);
        $result->setHeader('Cache-Control', 'no-store, no-cache, must-revalidate', true);
        $result->setContents($html);

        return $result;
    }
}
