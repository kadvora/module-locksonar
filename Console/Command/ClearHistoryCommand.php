<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Console\Command;

use Kadvora\LockSonar\Cron\HistoryPurger;
use Kadvora\LockSonar\Model\Feed\StateStorageException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class ClearHistoryCommand extends Command
{
    public function __construct(private readonly HistoryPurger $purger)
    {
        parent::__construct('locksonar:history:clear');
    }

    protected function configure(): void
    {
        $this->setDescription('Clear the previous comparison only. Keep the current assessment and observations.');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            if (!$this->purger->purge(true)) {
                $output->writeln('LockSonar is busy. Retry when the scan has finished.');
                return Command::FAILURE;
            }
        } catch (StateStorageException) {
            $output->writeln('Unable to confirm removal. Check the LockSonar log.');
            return Command::FAILURE;
        }
        $output->writeln('Comparison cleared. Current assessment and observations retained.');
        return Command::SUCCESS;
    }
}
