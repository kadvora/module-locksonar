<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Api;

use Kadvora\LockSonar\Api\Data\PostureResult;

interface PostureCheckInterface
{
    public function getCheckId(): string;

    public function execute(): PostureResult;
}
