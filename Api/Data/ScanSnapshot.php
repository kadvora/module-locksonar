<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Api\Data;

final class ScanSnapshot
{
    public const STATUS_CRITICAL_EXPOSURE = 'CRITICAL_EXPOSURE';
    public const STATUS_MAINTENANCE_NEEDED = 'MAINTENANCE_NEEDED';
    public const STATUS_PROTECTED = 'PROTECTED';
    public const PENDING_EVIDENCE = 'Earlier findings are missing from this scan. Check the package inventory and patch records before closing them.';

    /**
     * @param string $scannedAt
     * @param string $overallStatus
     * @param EnvironmentProfile $environment
     * @param FeedMetadata $feed
     * @param list<Finding> $findings
     * @param list<PostureResult> $postureResults
     * @param list<string> $errors
     * @param array{matched_core_rules:int,conclusive_file_rules:int,third_party_records:int}|null $evidence
     * @param array<string,array{domain:string,first:?string,last?:string,id?:string,basis?:string}> $unobserved Previously active, currently unmeasured.
     * @param array<string,mixed> $context Local comparability evidence for this assessment.
     * @param array<string,mixed>|null $comparison
     * @param list<string>|null $coverageIssues Null for snapshots predating coverage tracking.
     */
    public function __construct(
        private readonly string $scannedAt,
        private readonly string $overallStatus,
        private readonly EnvironmentProfile $environment,
        private readonly FeedMetadata $feed,
        private readonly array $findings,
        private readonly array $postureResults,
        private readonly array $errors = [],
        private readonly ?array $coverageIssues = null,
        private readonly ?string $failedAttemptAt = null,
        private readonly ?string $retainedStatus = null,
        private readonly ?array $evidence = null,
        private readonly array $unobserved = [],
        private readonly array $context = [],
        private readonly ?array $comparison = null
    ) {
    }

    /** @return array<string,mixed> */
    public function getComparisonContext(): array
    {
        return $this->context;
    }

    /**
     * @return array{previous_at:string,rows:list<array{id:string,domain:string,change:string,previous_status:?string,status:?string,previous_source:?string,source:?string}>}|null
     */
    public function getComparison(): ?array
    {
        if ($this->failedAttemptAt !== null || !$this->comparison || !ComparisonWindow::accepts($this->comparison)) {
            return null;
        }
        return $this->comparison;
    }

    public function hasOversizedComparison(): bool
    {
        $at = $this->context['oversized_previous_at'] ?? null;
        return $this->failedAttemptAt === null && $this->comparison === null
            && is_string($at) && ComparisonWindow::isCurrent($at);
    }

    /** @return array<string,mixed> */
    public function toStorageArray(): array
    {
        $data = $this->toArray() + ['_unobserved' => $this->unobserved, '_context' => $this->context];
        return ComparisonWindow::prune($data + ['_comparison' => $this->comparison]);
    }

    public static function failedAttempt(
        string $attemptedAt,
        string $error,
        EnvironmentProfile $environment,
        FeedMetadata $feed,
        ?self $previous
    ): self {
        // Keep the assessment and the latest failure in one bounded, atomic flag value.
        $retain = $previous !== null && $previous->getFeed()->isSignatureValid()
            && $previous->getFeed()->getError() === null
            && ($previous->failedAttemptAt === null || $previous->retainedStatus !== null);
        $last = $retain ? $previous : null;
        $status = $last?->retainedStatus ?? $last?->getOverallStatus();

        return new self(
            $last?->getScannedAt() ?? $attemptedAt,
            $status === self::STATUS_CRITICAL_EXPOSURE ? $status : self::STATUS_MAINTENANCE_NEEDED,
            $last?->getEnvironment() ?? $environment,
            $last?->getFeed() ?? $feed,
            $last?->getFindings() ?? [],
            $last?->getPostureResults() ?? [],
            [$error],
            $last?->coverageIssues ?? [],
            $attemptedAt,
            $status,
            $last?->evidence,
            $last?->unobserved ?? [],
            $last?->context ?? [],
            $last?->comparison
        );
    }

    /** @return array<string,array{domain:string,first:?string,last?:string,id:string,basis?:string}> */
    public function getUnobserved(): array
    {
        $entries = [];
        foreach ($this->unobserved as $key => $entry) {
            // Before 4.5 only the ID was used as the key. Its domain was stored separately.
            $entry['id'] ??= (string) $key;
            $entries[$entry['domain'] . ':' . $entry['id']] = $entry;
        }
        return $entries;
    }

    /** @return array<string,string> Preserve the legacy flat map for unique IDs. */
    public function getExposureWindows(): array
    {
        $windows = [];
        $byId = [];
        foreach ($this->getUnobserved() as $key => $entry) {
            if ($entry['first'] !== null) {
                $byId[$entry['id']][$key] = $entry['first'];
            }
        }
        foreach ($this->findings as $finding) {
            if ($finding->getFirstExposedAt() !== null) {
                $byId[$finding->getId()][$finding->getObservationKey()] = $finding->getFirstExposedAt();
            }
        }
        foreach ($byId as $id => $group) {
            if (count($group) === 1 && !str_contains((string) $id, ':')) {
                $windows[$id] = array_values($group)[0];
            } else {
                $windows += $group;
            }
        }
        return $windows;
    }

    public function hasAssessment(): bool
    {
        return $this->failedAttemptAt === null || $this->retainedStatus !== null;
    }

    public function getFailedAttemptAt(): ?string
    {
        return $this->failedAttemptAt;
    }

    public function getRetainedStatus(): ?string
    {
        return $this->retainedStatus;
    }

    /**
     * @return array{status:string,issues:list<string>,evidence:array{matched_core_rules:int,conclusive_file_rules:int,third_party_records:int}|null}
     */
    public function getCoverage(): array
    {
        $issues = $this->coverageIssues ?? [];
        if ($this->unobserved !== []) {
            // Normalize the beta.1 notice so old snapshots do not show it twice.
            $issues = array_diff($issues, ['Some previous findings lack evidence of absence.']);
            $issues[] = self::PENDING_EVIDENCE;
        }
        if ($this->failedAttemptAt !== null) {
            $issues[] = $this->retainedStatus === null
                ? 'Threat feed unavailable. No assessment available.'
                : 'Threat feed unavailable. Showing the previous assessment.';
        }
        $status = $this->coverageIssues === null ? 'unknown' : 'complete';
        return [
            'status' => $issues === [] ? $status : 'partial',
            'issues' => array_values(array_unique($issues)),
            'evidence' => $this->evidence,
        ];
    }

    /** @return list<string> */
    public function getWarnings(bool $includeCoverageLabel = true): array
    {
        $warnings = $this->errors;
        if ($this->failedAttemptAt !== null) {
            $warnings[] = 'Latest attempt failed at ' . $this->failedAttemptAt;
        }
        foreach ($this->getCoverage()['issues'] as $issue) {
            $warnings[] = $includeCoverageLabel ? 'Partial coverage — ' . $issue : $issue;
        }
        foreach ($this->findings as $finding) {
            if ($finding->hasObservationGap()) {
                $warnings[] = 'A scan was interrupted or the evidence changed. The first detection date is still available, but we cannot count consecutive days.';
                break;
            }
        }
        return $warnings;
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
            'coverage' => $this->getCoverage(),
            'failed_attempt_at' => $this->failedAttemptAt,
            'retained_status' => $this->retainedStatus,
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

        $feed = FeedMetadata::fromArray(is_array($data['feed'] ?? null) ? $data['feed'] : []);
        // Before separate attempt timestamps, a rejected download was stored as a scan.
        if (!array_key_exists('failed_attempt_at', $data)
            && ($feed->getError() !== null || !$feed->isSignatureValid())
        ) {
            return self::failedAttempt(
                (string) ($data['scanned_at'] ?? ''),
                'No verified feed was available for this attempt.',
                EnvironmentProfile::fromArray(is_array($data['environment'] ?? null) ? $data['environment'] : []),
                $feed,
                null
            );
        }

        $data = ComparisonWindow::prune($data);
        $unobserved = $data['_unobserved'] ?? [];
        if (!is_array($unobserved)) {
            throw new \UnexpectedValueException('Invalid observation history.');
        }
        foreach ($unobserved as $key => $entry) {
            if (!is_array($entry) || !in_array($entry['domain'] ?? null, ['core', 'third_party'], true)
                || (isset($entry['id']) && (!is_string($entry['id']) || $key !== $entry['domain'] . ':' . $entry['id']))
                || (isset($entry['basis']) && !is_string($entry['basis']))
                || !array_key_exists('first', $entry)
                || ($entry['first'] !== null && !is_string($entry['first']))
            ) {
                throw new \UnexpectedValueException('Invalid observation entry.');
            }
        }
        $coverage = $data['coverage'] ?? null;
        $counts = $coverage['evidence'] ?? null;
        $evidence = null;
        if (is_int($counts['matched_core_rules'] ?? null)
            && is_int($counts['conclusive_file_rules'] ?? null)
            && is_int($counts['third_party_records'] ?? null)
        ) {
            $evidence = [
                'matched_core_rules' => $counts['matched_core_rules'],
                'conclusive_file_rules' => $counts['conclusive_file_rules'],
                'third_party_records' => $counts['third_party_records'],
            ];
        }
        $issues = is_array($coverage) && is_array($coverage['issues'] ?? null)
            ? array_values(array_filter($coverage['issues'], 'is_string'))
            : [];
        if ($issues === [] && ($coverage['status'] ?? null) !== 'complete') {
            $issues[] = 'Coverage was not recorded. Run a new assessment.';
        }
        $status = (string) ($data['overall_status'] ?? self::STATUS_MAINTENANCE_NEEDED);
        if ($status === self::STATUS_PROTECTED && $issues !== []) {
            $status = self::STATUS_MAINTENANCE_NEEDED;
        }

        return new self(
            (string) ($data['scanned_at'] ?? ''),
            $status,
            EnvironmentProfile::fromArray(is_array($data['environment'] ?? null) ? $data['environment'] : []),
            $feed,
            $findings,
            $postureResults,
            $errors,
            $issues,
            is_string($data['failed_attempt_at'] ?? null) ? $data['failed_attempt_at'] : null,
            is_string($data['retained_status'] ?? null) ? $data['retained_status'] : null,
            $evidence,
            $unobserved,
            is_array($data['_context'] ?? null) ? $data['_context'] : [],
            is_array($data['_comparison'] ?? null) ? $data['_comparison'] : null
        );
    }
}
