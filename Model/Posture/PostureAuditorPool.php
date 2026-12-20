<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Posture;

use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\PostureCheckInterface;

class PostureAuditorPool
{
    private const BASELINE = [
        DeployModeCheck::CHECK_ID,
        AdminAccessHardeningCheck::CHECK_ID,
        CheckoutStrictCspCheck::CHECK_ID,
        EnvFileHygieneCheck::CHECK_ID,
        AnonymousRestApiCheck::CHECK_ID,
        PrivilegedAccountsMetadataCheck::CHECK_ID,
    ];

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
            try {
                $results[] = $check->execute();
            } catch (\Kadvora\LockSonar\Model\Feed\StateStorageException $failure) {
                throw $failure;
            } catch (\Throwable) {
                // A failed measurement must not discard the other checks or expose exception text.
                $id = $check->getCheckId();
                $results[] = new PostureResult(
                    $id,
                    $id,
                    PostureResult::STATUS_WARN,
                    '',
                    'This control could not be measured.',
                    'Check the availability of the required data and run the assessment again.',
                    ['measured' => false]
                );
            }
        }

        return $results;
    }

    /**
     * @param list<PostureResult> $results
     * @return list<string>
     */
    public static function unmeasuredChecks(array $results): array
    {
        $seen = [];
        $unmeasured = [];
        foreach ($results as $result) {
            $seen[] = $result->getCheckId();
            if (($result->getMetadata()['measured'] ?? true) === false) {
                $unmeasured[] = $result->getCheckId();
            }
        }
        return array_values(array_merge(array_diff(self::BASELINE, $seen), $unmeasured));
    }
}
