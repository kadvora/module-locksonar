<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Posture;

use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\PostureCheckInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Module\ModuleListInterface;

class CheckoutStrictCspCheck implements PostureCheckInterface
{
    public const CHECK_ID = 'checkout_strict_csp';
    private const XML_PATH_CHECKOUT_REPORT_ONLY = 'csp/mode/storefront_checkout_index_index/report_only';
    private const XML_PATH_STOREFRONT_REPORT_ONLY = 'csp/mode/storefront/report_only';

    public function __construct(
        private readonly ModuleListInterface $moduleList,
        private readonly ScopeConfigInterface $scopeConfig
    ) {
    }

    public function getCheckId(): string
    {
        return self::CHECK_ID;
    }

    public function execute(): PostureResult
    {
        if (!$this->moduleList->has('Magento_Csp')) {
            return new PostureResult(
                self::CHECK_ID,
                'Checkout Strict Content Security Policy (CSP)',
                PostureResult::STATUS_FAIL,
                'PCI-DSS 4.0 Req 6.4.3 / 11.6.1',
                'Magento_Csp module is disabled; checkout pages lack Content Security Policy enforcement.',
                'Enable Magento_Csp and enforce strict (restrict) mode on checkout payment pages to protect against client-side script injection.',
                [
                    'csp_module_enabled' => false,
                    'checkout_report_only' => null,
                    'storefront_report_only' => null,
                ]
            );
        }

        $checkoutRaw = $this->scopeConfig->getValue(self::XML_PATH_CHECKOUT_REPORT_ONLY);
        $storefrontRaw = $this->scopeConfig->getValue(self::XML_PATH_STOREFRONT_REPORT_ONLY);

        $effectiveCheckoutReportOnly = $checkoutRaw !== null
            ? (int) $checkoutRaw
            : ($storefrontRaw !== null ? (int) $storefrontRaw : 1);

        $storefrontReportOnly = $storefrontRaw !== null ? (int) $storefrontRaw : 1;

        if ($effectiveCheckoutReportOnly === 0) {
            return new PostureResult(
                self::CHECK_ID,
                'Checkout Strict Content Security Policy (CSP)',
                PostureResult::STATUS_PASS,
                'PCI-DSS 4.0 Req 6.4.3 / 11.6.1',
                'Magento_Csp is active and checkout CSP is enforced in restrict mode (report_only = 0).',
                'No action required.',
                [
                    'csp_module_enabled' => true,
                    'checkout_report_only' => 0,
                    'storefront_report_only' => $storefrontReportOnly,
                ]
            );
        }

        return new PostureResult(
            self::CHECK_ID,
            'Checkout Strict Content Security Policy (CSP)',
            PostureResult::STATUS_WARN,
            'PCI-DSS 4.0 Req 6.4.3 / 11.6.1',
            'Magento_Csp is enabled, but checkout CSP is running in report-only mode (report_only = 1).',
            'Review CSP violation reports and transition checkout pages to restrict mode (report_only = 0) for PCI-DSS 4.0 script-integrity compliance.',
            [
                'csp_module_enabled' => true,
                'checkout_report_only' => 1,
                'storefront_report_only' => $storefrontReportOnly,
            ]
        );
    }
}
