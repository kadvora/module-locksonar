<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Cron;

use Kadvora\LockSonar\Api\ScanRunnerInterface;
use Kadvora\LockSonar\Model\Config\ConfigProvider;
use Kadvora\LockSonar\Model\Security\SecretRedactor;
use Psr\Log\LoggerInterface;

class ScanJob
{
    private readonly SecretRedactor $secretRedactor;

    public function __construct(
        private readonly ConfigProvider $configProvider,
        private readonly ScanRunnerInterface $scanRunner,
        private readonly LoggerInterface $logger,
        ?SecretRedactor $secretRedactor = null
    ) {
        $this->secretRedactor = $secretRedactor ?? new SecretRedactor();
    }

    public function execute(): void
    {
        if (!$this->configProvider->isEnabled()) {
            $this->logger->debug('[LockSonar] Scheduled scan skipped because module is disabled.');
            return;
        }

        try {
            $snapshot = $this->scanRunner->run(false);
            $this->logger->info(
                sprintf(
                    '[LockSonar] Scheduled scan finished: overall_status=%s findings=%d',
                    $snapshot->getOverallStatus(),
                    count($snapshot->getFindings())
                )
            );
        } catch (\Throwable $exception) {
            $this->logger->error(
                '[LockSonar] Scheduled scan encountered an unexpected error: '
                . $this->secretRedactor->redact($exception->getMessage())
            );
        }
    }
}
