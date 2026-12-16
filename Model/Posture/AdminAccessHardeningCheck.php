<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Posture;

use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\PostureCheckInterface;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\Module\ModuleListInterface;

class AdminAccessHardeningCheck implements PostureCheckInterface
{
    public const CHECK_ID = 'admin_access_hardening';

    private const PREDICTABLE_FRONTNAMES = [
        'admin',
        'backend',
        'magento',
        'panel',
    ];

    public function __construct(
        private readonly ModuleListInterface $moduleList,
        private readonly DeploymentConfig $deploymentConfig
    ) {
    }

    public function getCheckId(): string
    {
        return self::CHECK_ID;
    }

    public function execute(): PostureResult
    {
        $twoFactorEnabled = $this->moduleList->has('Magento_TwoFactorAuth');
        $frontName = $this->deploymentConfig->get('backend/frontName');
        $normalizedFrontName = is_string($frontName) ? strtolower(trim($frontName)) : '';
        $isPredictable = $normalizedFrontName === ''
            || in_array($normalizedFrontName, self::PREDICTABLE_FRONTNAMES, true);

        if (!$twoFactorEnabled) {
            return new PostureResult(
                self::CHECK_ID,
                'Admin Access Hardening (2FA & Backend URI)',
                PostureResult::STATUS_FAIL,
                'PCI-DSS 4.0 Req 8.4.2 / 8.3.1',
                $isPredictable
                    ? 'Magento_TwoFactorAuth is disabled and the Admin backend URI uses a predictable path.'
                    : 'Magento_TwoFactorAuth is disabled for Admin accounts.',
                'Enable multi-factor authentication (Magento_TwoFactorAuth) for all Admin users and enforce a non-predictable Admin path with IP allowlisting at the WAF or reverse proxy.',
                [
                    'two_factor_auth_enabled' => false,
                    'frontname_is_predictable' => $isPredictable,
                ]
            );
        }

        if ($isPredictable) {
            return new PostureResult(
                self::CHECK_ID,
                'Admin Access Hardening (2FA & Backend URI)',
                PostureResult::STATUS_WARN,
                'PCI-DSS 4.0 Req 8.4.2 / 2.2.2',
                'Magento_TwoFactorAuth is active, but the Admin backend URI uses a predictable default name.',
                'Replace the predictable backend URI with a custom non-guessable path and restrict Admin access via VPN or WAF allowlist.',
                [
                    'two_factor_auth_enabled' => true,
                    'frontname_is_predictable' => true,
                ]
            );
        }

        return new PostureResult(
            self::CHECK_ID,
            'Admin Access Hardening (2FA & Backend URI)',
            PostureResult::STATUS_PASS,
            'PCI-DSS 4.0 Req 8.4.2 / 2.2.2',
            'Magento_TwoFactorAuth is active and the Admin backend URI is non-predictable.',
            'No action required.',
            [
                'two_factor_auth_enabled' => true,
                'frontname_is_predictable' => false,
            ]
        );
    }
}
