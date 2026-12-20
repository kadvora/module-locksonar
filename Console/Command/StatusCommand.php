<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Console\Command;

use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Console\SnapshotTableRenderer;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class StatusCommand extends Command
{
    public const OPTION_FORMAT = 'format';

    public function __construct(
        private readonly StateStorageInterface $stateStorage,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('locksonar:status')
            ->setDescription('Display the last persisted LockSonar security snapshot without triggering a new scan.')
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
        $formatOption = $input->getOption(self::OPTION_FORMAT);
        $format = is_string($formatOption) ? strtolower(trim($formatOption)) : 'table';

        if (!in_array($format, ['table', 'json'], true)) {
            $output->writeln('<error>Unsupported --format value. Use "table" or "json".</error>');
            return Command::INVALID;
        }

        try {
            $snapshot = $this->stateStorage->getLastSnapshot();
        } catch (\Kadvora\LockSonar\Model\Feed\StateStorageException) {
            $output->writeln($format === 'json'
                ? '{"status":"STATE_ERROR"}'
                : '<error>Unable to confirm LockSonar state. Check the LockSonar log.</error>');
            return Command::FAILURE;
        }
        if ($snapshot === null) {
            if ($format === 'json') {
                $encoded = json_encode(
                    [
                        'status' => 'NO_SNAPSHOT',
                        'message' => 'No LockSonar scan snapshot found yet. Run bin/magento locksonar:scan to generate one.',
                    ],
                    JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
                );
                $output->writeln($encoded !== false ? $encoded : '{}');
            } else {
                $output->writeln('<comment>No LockSonar scan snapshot found yet. Run bin/magento locksonar:scan to generate one.</comment>');
            }

            return Command::SUCCESS;
        }

        if ($format === 'json') {
            $encoded = json_encode(
                SnapshotTableRenderer::jsonData($snapshot),
                JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
            );
            $output->writeln($encoded !== false ? $encoded : '{}');
            return Command::SUCCESS;
        }

        SnapshotTableRenderer::render($snapshot, $output, persisted: true);

        return Command::SUCCESS;
    }
}
