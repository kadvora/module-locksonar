<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Notification;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Model\Security\SecretRedactor;
use Magento\AdminNotification\Model\InboxFactory;
use Psr\Log\LoggerInterface;

class AdminInboxNotifier
{
    private readonly SecretRedactor $secretRedactor;

    public function __construct(
        private readonly InboxFactory $inboxFactory,
        private readonly LoggerInterface $logger,
        ?SecretRedactor $secretRedactor = null
    ) {
        $this->secretRedactor = $secretRedactor ?? new SecretRedactor();
    }

    /**
     * Adds a single discreet Admin Notification Inbox entry ONLY when new CRITICAL
     * ACTIVE_EXPOSURE findings appear compared to the previous scan snapshot.
     *
     * @return int Number of newly detected critical active exposures announced
     */
    public function notifyNewCriticalExposures(
        ScanSnapshot $current,
        ?ScanSnapshot $previous = null,
        string $dashboardUrl = ''
    ): int {
        $previousCriticalIds = [];
        if ($previous !== null) {
            foreach ($previous->getFindings() as $finding) {
                if ($this->isCriticalActiveExposure($finding)) {
                    $previousCriticalIds[$finding->getId()] = true;
                }
            }
        }

        $newCriticalFindings = [];
        foreach ($current->getFindings() as $finding) {
            if ($this->isCriticalActiveExposure($finding) && !isset($previousCriticalIds[$finding->getId()])) {
                $newCriticalFindings[] = $finding;
            }
        }

        if ($newCriticalFindings === []) {
            return 0;
        }

        $count = count($newCriticalFindings);
        $title = $count === 1
            ? sprintf(
                'LockSonar Security Alert: New CRITICAL exposure detected (%s)',
                $this->formatAdvisoryLabel($newCriticalFindings[0])
            )
            : sprintf(
                'LockSonar Security Alert: %d new CRITICAL active exposures detected',
                $count
            );

        $summaryLines = [];
        foreach ($newCriticalFindings as $finding) {
            $cves = $finding->getCves() !== [] ? ' [' . implode(', ', $finding->getCves()) . ']' : '';
            $exploitedTag = $finding->isActivelyExploited() ? ' — ACTIVELY EXPLOITED' : '';
            $summaryLines[] = sprintf(
                '%s%s: %s%s',
                $this->formatAdvisoryLabel($finding),
                $cves,
                $finding->getTitle(),
                $exploitedTag
            );
        }

        $description = 'Review LockSonar Dashboard (System > Security > LockSonar) for prioritized remediation guidance, layered mitigations, and post-patch verification steps: '
            . implode(' | ', $summaryLines);

        try {
            $inbox = $this->inboxFactory->create();
            $inbox->addCritical($title, $description, $dashboardUrl, true);
        } catch (\Throwable $exception) {
            $this->logger->error(
                sprintf(
                    '[LockSonar] Failed to record Admin Inbox notification: %s',
                    $this->secretRedactor->redact($exception->getMessage())
                )
            );
            return 0;
        }

        return $count;
    }

    private function isCriticalActiveExposure(Finding $finding): bool
    {
        return strtoupper($finding->getSeverity()) === Finding::SEVERITY_CRITICAL
            && $finding->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE;
    }

    private function formatAdvisoryLabel(Finding $finding): string
    {
        return $finding->getAdvisoryId() !== '' ? $finding->getAdvisoryId() : $finding->getId();
    }
}
