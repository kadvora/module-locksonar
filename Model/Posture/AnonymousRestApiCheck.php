<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Posture;

use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\PostureCheckInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;

class AnonymousRestApiCheck implements PostureCheckInterface
{
    public const CHECK_ID = 'anonymous_rest_api';
    private const XML_PATH_ALLOW_INSECURE = 'webapi/webapisecurity/allow_insecure';

    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig
    ) {
    }

    public function getCheckId(): string
    {
        return self::CHECK_ID;
    }

    public function execute(): PostureResult
    {
        $allowInsecure = $this->scopeConfig->isSetFlag(self::XML_PATH_ALLOW_INSECURE);

        return new PostureResult(
            self::CHECK_ID,
            'Anonymous REST API Access Restriction',
            $allowInsecure ? PostureResult::STATUS_FAIL : PostureResult::STATUS_PASS,
            'PCI-DSS 4.0 Req 7.2.1 / 7.2.2',
            $allowInsecure
                ? 'Anonymous access to guest/catalog REST APIs is enabled (webapi/webapisecurity/allow_insecure = 1).'
                : 'Anonymous insecure REST API access is disabled (webapi/webapisecurity/allow_insecure = 0).',
            $allowInsecure
                ? 'Disable "Allow Anonymous Guest Access" in Web API Security settings unless strictly required and compensated by WAF rate-limiting and ACL controls.'
                : 'No action required.',
            [
                'allow_insecure' => $allowInsecure,
            ]
        );
    }
}
