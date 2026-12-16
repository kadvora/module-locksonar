<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Console\Command;

use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\ScanRunnerInterface;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class ScanCommand extends Command
{
    public const OPTION_ALLOW_FEED_RESET = 'allow-feed-reset';
    public const OPTION_FORMAT = 'format';

    public function __construct(
        private readonly ScanRunnerInterface $scanRunner,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('locksonar:scan')
            ->setDescription('Run a passive read-only LockSonar security and defensive posture scan.')
            ->addOption(
                self::OPTION_ALLOW_FEED_RESET,
                null,
                InputOption::VALUE_NONE,
                'Allow sequence_number reset when switching threat feed sources.'
            )
            ->addOption(
                self::OPTION_FORMAT,
                null,
                InputOption::VALUE_REQUIRED,
                'Output format: table or json.',
                'table'
            );
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $allowFeedReset = (bool) $input->getOption(self::OPTION_ALLOW_FEED_RESET);
        $formatOption = $input->getOption(self::OPTION_FORMAT);
        $format = is_string($formatOption) ? strtolower(trim($formatOption)) : 'table';

        if (!in_array($format, ['table', 'json'], true)) {
            $output->writeln('<error>Unsupported --format value. Use "table" or "json".</error>');
            return Command::INVALID;
        }

        $snapshot = $this->scanRunner->run($allowFeedReset);

        if ($format === 'json') {
            $encoded = json_encode($snapshot->toArray(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
            $output->writeln($encoded !== false ? $encoded : '{}');
            return Command::SUCCESS;
        }

        $this->renderTableOutput($snapshot, $output);

        return Command::SUCCESS;
    }

    private function renderTableOutput(ScanSnapshot $snapshot, OutputInterface $output): void
    {
        $env = $snapshot->getEnvironment();
        $feed = $snapshot->getFeed();

        $output->writeln(sprintf('<info>LockSonar Scan Completed</info> (%s)', $snapshot->getScannedAt()));
        $output->writeln(sprintf('Overall Status : %s', $snapshot->getOverallStatus()));
        $output->writeln(sprintf(
            'Environment    : %s %s (branch %s, PHP %s)',
            $env->getDistribution(),
            $env->getBaseVersion() !== '' ? $env->getBaseVersion() : 'unknown',
            $env->getBranch() !== '' ? $env->getBranch() : 'unknown',
            $env->getPhpVersion()
        ));
        $output->writeln(sprintf(
            'Threat Feed    : id=%s seq=%d sig=%s stale=%s',
            $feed->getFeedId() !== '' ? $feed->getFeedId() : 'n/a',
            $feed->getSequenceNumber(),
            $feed->isSignatureValid() ? 'VALID' : 'INVALID',
            $feed->isStale() ? 'YES' : 'NO'
        ));

        foreach ($snapshot->getErrors() as $error) {
            $output->writeln('<comment>Warning: ' . $error . '</comment>');
        }

        $output->writeln('');
        $output->writeln('<info>Security Findings</info>');
        $findings = $snapshot->getFindings();
        if ($findings === []) {
            $output->writeln('No active or mitigated vulnerability findings.');
        } else {
            $table = new Table($output);
            $table->setHeaders(['ID', 'Severity', 'Status', 'Exploited', 'CVEs', 'Source', 'Title']);
            foreach ($findings as $finding) {
                $table->addRow([
                    $finding->getId(),
                    $finding->getSeverity(),
                    $finding->getStatus(),
                    $finding->isActivelyExploited() ? 'YES' : 'NO',
                    implode(', ', $finding->getCves()),
                    $finding->getDetectionSource(),
                    $finding->getTitle(),
                ]);
            }
            $table->render();
        }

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
}
