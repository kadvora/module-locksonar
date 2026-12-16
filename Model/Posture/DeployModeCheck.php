<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Posture;

use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\PostureCheckInterface;
use Magento\Framework\App\State;

class DeployModeCheck implements PostureCheckInterface
{
    public const CHECK_ID = 'deploy_mode';

    public function __construct(
        private readonly State $appState
    ) {
    }

    public function getCheckId(): string
    {
        return self::CHECK_ID;
    }

    public function execute(): PostureResult
    {
        $mode = strtolower($this->appState->getMode());
        $isProduction = $mode === State::MODE_PRODUCTION;

        return new PostureResult(
            self::CHECK_ID,
            'Application Deploy Mode',
            $isProduction ? PostureResult::STATUS_PASS : PostureResult::STATUS_FAIL,
            'PCI-DSS 4.0 Req 2.2.1 / 6.5.3',
            $isProduction
                ? 'Application is running in production deploy mode.'
                : sprintf('Application is running in "%s" mode instead of production mode.', $mode),
            $isProduction
                ? 'No action required.'
                : 'Switch the environment to production mode through your standard release and configuration management workflow so stack traces and dynamic code generation are disabled.',
            [
                'mode' => $mode,
            ]
        );
    }
}
