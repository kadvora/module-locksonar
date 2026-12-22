<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Console;

use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Model\Report\ComparisonNotice;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Output\OutputInterface;

final class SnapshotTableRenderer
{
    /** @return array<string,mixed> */
    public static function jsonData(ScanSnapshot $snapshot): array
    {
        $data = $snapshot->toArray() + ['comparison' => $snapshot->getComparison()];
        if ($snapshot->hasOversizedComparison()) {
            $data['comparison_unavailable_reason'] = 'size_limit';
        }
        return $data;
    }

    public static function render(ScanSnapshot $snapshot, OutputInterface $output, bool $persisted): void
    {
        $env = $snapshot->getEnvironment();
        $feed = $snapshot->getFeed();

        $title = $persisted ? 'LockSonar Last Snapshot' : 'LockSonar Assessment';
        $output->writeln(sprintf('<info>%s</info> (%s)', $title, $snapshot->getScannedAt()));
        $output->writeln(sprintf('Overall Status : %s', $snapshot->getOverallStatus()));
        $output->writeln(sprintf(
            'Environment    : %s %s (branch %s, PHP %s)',
            $env->getDistribution(),
            $env->getDistributionVersion() !== '' ? $env->getDistributionVersion() : 'unknown',
            $env->getBranch() !== '' ? $env->getBranch() : 'unknown',
            $env->getPhpVersion()
        ));
        $output->writeln('Patch adapter  : ' . $env->getPatchStatus());
        $output->writeln('Detected tools : ' . (implode(', ', $env->getPatchTools()) ?: 'none'));
        $output->writeln(sprintf(
            'Threat Feed    : id=%s seq=%d sig=%s stale=%s',
            $feed->getFeedId() !== '' ? $feed->getFeedId() : 'n/a',
            $feed->getSequenceNumber(),
            $feed->isSignatureValid() ? 'VALID' : 'INVALID',
            $snapshot->getFailedAttemptAt() !== null ? 'UNKNOWN' : ($feed->isStale() ? 'YES' : 'NO')
        ));

        $output->writeln('Coverage       : ' . $snapshot->getCoverage()['status']);
        foreach ($snapshot->getWarnings() as $error) {
            $output->writeln('<comment>Warning: ' . $error . '</comment>');
        }

        $output->writeln('');
        $output->writeln('<info>Security Findings</info>');
        self::renderFindings($snapshot, $output, $persisted);
        self::renderHistory($snapshot, $output);

        $output->writeln('');
        $output->writeln('<info>Defensive Posture Checks (PCI-DSS 4.0)</info>');
        $postureTable = new Table($output);
        $postureTable->setHeaders(['Check', 'Status', 'PCI Reference', 'Summary']);
        foreach ($snapshot->getPostureResults() as $result) {
            $postureTable->addRow([
                $result->getCheckId(),
                $result->getStatus(),
                $result->getPciReference(),
                $result->getSummary(),
            ]);
        }
        $postureTable->render();
    }

    private static function renderHistory(ScanSnapshot $snapshot, OutputInterface $output): void
    {
        if ($snapshot->getFindings() !== []) {
            $output->writeln('');
            $output->writeln('<info>Local observations</info>');
            $table = new Table($output);
            $table->setHeaders(['ID', 'Published', 'First observed', 'Days observed']);
            foreach ($snapshot->getFindings() as $finding) {
                $table->addRow([
                    $finding->getId(),
                    $finding->getPublishedAt() ?? 'unknown',
                    $finding->getFirstExposedAt() ?? 'unknown',
                    (string) ($finding->getExposureDays() ?? ($finding->hasObservationGap() ? 'gap' : 'unknown')),
                ]);
            }
            $table->render();
        }
        $comparison = $snapshot->getComparison();
        if ($comparison === null) {
            $output->writeln(ComparisonNotice::unavailable($snapshot));
            return;
        }
        $output->writeln('');
        $output->writeln('<info>Changes since ' . $comparison['previous_at'] . '</info>');
        $output->writeln('New means newly listed. Absence applies only to the rule checked.');
        if (in_array('not_checked', array_column($comparison['rows'], 'change'), true)) {
            $output->writeln('For not_checked items, the change could not be verified. Compare the listed sources and keep the issue open.');
        }
        $table = new Table($output);
        $table->setHeaders(['Domain', 'ID', 'Change', 'Previous status', 'Current status', 'Previous source', 'Evidence']);
        foreach ($comparison['rows'] as $row) {
            $table->addRow([
                $row['domain'], $row['id'], $row['change'], $row['previous_status'] ?? '-',
                $row['status'] ?? '-', $row['previous_source'] ?? '-', $row['source'] ?? '-',
            ]);
        }
        $table->render();
    }

    private static function renderFindings(ScanSnapshot $snapshot, OutputInterface $output, bool $persisted): void
    {
        $findings = $snapshot->getFindings();
        if ($findings === []) {
            $output->writeln('No findings recorded in the available data.');
            return;
        }

        $headers = $persisted
            ? ['ID', 'Severity', 'Status', 'Exploited', 'Days Observed', 'CVEs', 'Title']
            : ['ID', 'Severity', 'Status', 'Exploited', 'CVEs', 'Source', 'Title'];
        $table = new Table($output);
        $table->setHeaders($headers);
        foreach ($findings as $finding) {
            $row = [
                $finding->getId(),
                $finding->getSeverity(),
                $finding->getStatus(),
                $finding->isActivelyExploited() ? 'YES' : 'NO',
            ];
            $cves = implode(', ', $finding->getCves());
            if ($persisted) {
                $row[] = (string) ($finding->getExposureDays() ?? '-');
                $row[] = $cves;
            } else {
                $row[] = $cves;
                $row[] = $finding->getDetectionSource();
            }
            $row[] = $finding->getTitle();
            $table->addRow($row);
        }
        $table->render();
    }
}
