<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Logger;

use Magento\Framework\Logger\Handler\Base;
use Monolog\Logger as MonologLogger;

class Handler extends Base
{
    /**
     * @var string
     */
    protected $fileName = '/var/log/locksonar.log';

    /**
     * @var int
     */
    protected $loggerType = MonologLogger::DEBUG;
}
