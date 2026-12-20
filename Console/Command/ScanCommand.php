<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Console\Command;

use Kadvora\LockSonar\Api\ScanRunnerInterface;
use Kadvora\LockSonar\Console\SnapshotTableRenderer;
use Symfony\Component\Console\Command\Command;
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

        try {
            $snapshot = $this->scanRunner->run($allowFeedReset);
        } catch (\Kadvora\LockSonar\Model\Feed\StateStorageException) {
            $output->writeln($format === 'json'
                ? '{"status":"STATE_ERROR"}'
                : '<error>Unable to confirm LockSonar state. Check the LockSonar log.</error>');
            return Command::FAILURE;
        } catch (\Kadvora\LockSonar\Model\Detector\ScanInProgress) {
            $output->writeln($format === 'json' ? '{"status":"SCAN_IN_PROGRESS"}' : 'A LockSonar scan is already running.');
            return Command::FAILURE;
        }

        if ($format === 'json') {
            $encoded = json_encode(
                SnapshotTableRenderer::jsonData($snapshot),
                JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
            );
            $output->writeln($encoded !== false ? $encoded : '{}');
            return Command::SUCCESS;
        }

        SnapshotTableRenderer::render($snapshot, $output, persisted: false);

        return Command::SUCCESS;
    }
}
