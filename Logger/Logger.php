<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Logger;

use DateTimeZone;
use Magento\Framework\Logger\Monolog;
use Monolog\Handler\HandlerInterface;

class Logger extends Monolog
{
    /**
     * @param string $name
     * @param array<int|string, HandlerInterface> $handlers
     * @param array<int|string, callable> $processors
     * @param DateTimeZone|null $timezone
     */
    public function __construct(
        string $name = 'locksonar',
        array $handlers = [],
        array $processors = [],
        ?DateTimeZone $timezone = null
    ) {
        parent::__construct(
            $name,
            array_values($handlers),
            array_values($processors),
            $timezone
        );
    }
}
