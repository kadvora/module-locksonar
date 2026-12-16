<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Api\Data;

final class ScanSnapshot
{
    public const STATUS_CRITICAL_EXPOSURE = 'CRITICAL_EXPOSURE';
    public const STATUS_MAINTENANCE_NEEDED = 'MAINTENANCE_NEEDED';
    public const STATUS_PROTECTED = 'PROTECTED';

    /**
     * @param string $scannedAt
     * @param string $overallStatus
     * @param EnvironmentProfile $environment
     * @param FeedMetadata $feed
     * @param list<Finding> $findings
     * @param list<PostureResult> $postureResults
     * @param list<string> $errors
     */
    public function __construct(
        private readonly string $scannedAt,
        private readonly string $overallStatus,
        private readonly EnvironmentProfile $environment,
        private readonly FeedMetadata $feed,
        private readonly array $findings,
        private readonly array $postureResults,
        private readonly array $errors = []
    ) {
    }

    public function getScannedAt(): string
    {
        return $this->scannedAt;
    }

    public function getOverallStatus(): string
    {
        return $this->overallStatus;
    }

    public function getEnvironment(): EnvironmentProfile
    {
        return $this->environment;
    }

    public function getFeed(): FeedMetadata
    {
        return $this->feed;
    }

    /**
     * @return list<Finding>
     */
    public function getFindings(): array
    {
        return $this->findings;
    }

    /**
     * @return list<PostureResult>
     */
    public function getPostureResults(): array
    {
        return $this->postureResults;
    }

    /**
     * @return list<string>
     */
    public function getErrors(): array
    {
        return $this->errors;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'scanned_at' => $this->scannedAt,
            'overall_status' => $this->overallStatus,
            'environment' => $this->environment->toArray(),
            'feed' => $this->feed->toArray(),
            'findings' => array_map(
                static fn (Finding $finding): array => $finding->toArray(),
                $this->findings
            ),
            'posture_results' => array_map(
                static fn (PostureResult $result): array => $result->toArray(),
                $this->postureResults
            ),
            'errors' => $this->errors,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $findings = [];
        if (is_array($data['findings'] ?? null)) {
            foreach ($data['findings'] as $item) {
                if (is_array($item)) {
                    $findings[] = Finding::fromArray($item);
                }
            }
        }

        $postureResults = [];
        if (is_array($data['posture_results'] ?? null)) {
            foreach ($data['posture_results'] as $item) {
                if (is_array($item)) {
                    $postureResults[] = PostureResult::fromArray($item);
                }
            }
        }

        $errors = [];
        if (is_array($data['errors'] ?? null)) {
            foreach ($data['errors'] as $error) {
                if (is_scalar($error)) {
                    $errors[] = (string) $error;
                }
            }
        }

        return new self(
            (string) ($data['scanned_at'] ?? ''),
            (string) ($data['overall_status'] ?? self::STATUS_MAINTENANCE_NEEDED),
            EnvironmentProfile::fromArray(is_array($data['environment'] ?? null) ? $data['environment'] : []),
            FeedMetadata::fromArray(is_array($data['feed'] ?? null) ? $data['feed'] : []),
            $findings,
            $postureResults,
            $errors
        );
    }
}
