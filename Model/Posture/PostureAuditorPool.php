<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Posture;

use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\PostureCheckInterface;

class PostureAuditorPool
{
    /**
     * @var list<PostureCheckInterface>
     */
    private readonly array $checks;

    /**
     * @param array<int|string, PostureCheckInterface> $checks
     */
    public function __construct(array $checks = [])
    {
        $validChecks = [];
        foreach ($checks as $check) {
            if ($check instanceof PostureCheckInterface) {
                $validChecks[] = $check;
            }
        }
        $this->checks = $validChecks;
    }

    /**
     * @return list<PostureResult>
     */
    public function runAll(): array
    {
        $results = [];
        foreach ($this->checks as $check) {
            $results[] = $check->execute();
        }

        return $results;
    }
}
