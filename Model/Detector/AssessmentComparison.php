<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Detector;

use Kadvora\LockSonar\Api\Data\ComparisonWindow;
use Kadvora\LockSonar\Api\Data\EnvironmentProfile;
use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;

/** Per-run evidence only. A missing result is never itself evidence of absence. */
final class AssessmentComparison
{
    /** @var array<string,string> */
    private array $rules = [];
    /** @var array<string,string> */
    private array $absence = [];

    /** @var array<string,string> */
    private array $unmeasured = [];

    /** @param array<mixed> $rule */
    public function record(string $domain, string $id, array $rule, ?string $absence = null): void
    {
        $key = $domain . ':' . $id;
        if ($id === '' || isset($this->rules[$key])) {
            // Duplicate IDs cannot establish which rule was measured.
            $this->rules[$key] = '';
            unset($this->absence[$key]);
            return;
        }
        $this->rules[$key] = hash('sha256', json_encode($rule, JSON_THROW_ON_ERROR));
        if ($absence !== null) {
            $this->absence[$key] = $absence;
        }
    }

    /**
     * @param list<Finding> $findings
     * @param list<string> $uncertain
     * @return array{array<string,mixed>,?array<string,mixed>}
     */
    public function compare(
        string $root,
        EnvironmentProfile $environment,
        FeedMetadata $feed,
        array $findings,
        array $uncertain,
        ?ScanSnapshot $previous
    ): array {
        $current = $this->index($findings);
        $scope = hash('sha256', json_encode([
            $root, $environment->getDistribution(), $environment->getBranch(),
            $feed->getFeedId(), $feed->getSchemaVersion(),
        ], JSON_THROW_ON_ERROR));
        $context = [
            'installation' => hash('sha256', $root),
            'scope' => $scope,
            'uncertain' => $uncertain,
            'rules' => array_intersect_key($this->rules, $current),
        ];
        $measured = ['rules' => $this->rules] + $context;
        $old = $previous?->getComparisonContext() ?? [];
        $this->unmeasured = [];
        if ($previous === null || !$previous->hasAssessment()) {
            return [$context, null];
        }
        $prior = $this->index($previous->getFindings());
        $pending = $previous->getUnobserved();
        $healthy = $previous->getFeed()->isSignatureValid() && $previous->getFeed()->getError() === null
            && $feed->isSignatureValid() && $feed->getError() === null
            && $feed->getSequenceNumber() >= $previous->getFeed()->getSequenceNumber()
            && ComparisonWindow::isCurrent($previous->getScannedAt())
            && $environment->getBranch() !== '' && $environment->getDistribution() !== EnvironmentProfile::DIST_UNKNOWN;
        $canCompare = $healthy && ($old['scope'] ?? null) === $scope
            && ($old['installation'] ?? $context['installation']) === $context['installation']
            && is_array($old['uncertain'] ?? null) && is_array($old['rules'] ?? null);

        $comparable = $canCompare;
        // A second gap has no previous status or source to display. Still evaluate
        // every pending item against its original evidence, even across a lost inventory.
        foreach ($pending as $key => $entry) {
            if (isset($current[$key])) {
                continue;
            }
            $comparable = false;
            $basis = $entry['basis'] ?? '';
            if (!$healthy || !isset($this->absence[$key]) || $basis === ''
                || !$this->matchesBasis($basis, $measured, $environment, $key, $entry['domain'])
            ) {
                $this->unmeasured[$key] = $basis;
            }
        }
        $rows = [];
        foreach ($current + $prior as $key => $finding) {
            $before = $prior[$key] ?? null;
            $after = $current[$key] ?? null;
            $domain = $finding->getObservationDomain();
            $baseline = $this->basis($old, $previous->getEnvironment(), $key, $domain);
            $covered = $canCompare && !in_array($domain, $old['uncertain'], true)
                && ($before === null
                    ? $this->basis($measured, $environment, $key, $domain) !== ''
                        && ($domain !== 'core' || $environment->getPatchStatus() === $previous->getEnvironment()->getPatchStatus())
                    : $this->matchesBasis($baseline, $measured, $environment, $key, $domain));
            $proof = $this->absence[$key] ?? null;
            $lostFileCheck = $before?->getDetectionSource() === 'code-fingerprint'
                && ($after?->getDetectionSource() ?? $proof) !== 'code-fingerprint';
            $change = match (true) {
                !$covered || $lostFileCheck || isset($pending[$key]) => 'not_checked',
                $before === null => 'new',
                $after !== null => 'present',
                $proof !== null => 'verified_absent',
                default => 'not_checked',
            };
            if ($before !== null && $change === 'not_checked') {
                $this->unmeasured[$key] = $baseline;
            }
            $rows[] = [
                'id' => $finding->getId(),
                'domain' => $domain,
                'change' => $change,
                'previous_status' => $before?->getStatus(),
                'status' => $after?->getStatus(),
                'previous_source' => $before?->getDetectionSource(),
                'source' => $after?->getDetectionSource() ?? ($change === 'verified_absent' ? $proof : null),
            ];
        }
        if (!$comparable) {
            return [$context, null];
        }
        $result = ['previous_at' => $previous->getScannedAt(), 'rows' => $rows];
        if (ComparisonWindow::exceedsLimit($result)) {
            $context['oversized_previous_at'] = $previous->getScannedAt();
            return [$context, null];
        }
        return [$context, $result];
    }

    /** @return array<string,string> Original evidence for gaps, never refreshed by an inconclusive scan. */
    public function unmeasured(): array
    {
        return $this->unmeasured;
    }

    /** @param array<string,mixed> $context */
    private function matchesBasis(
        string $baseline,
        array $context,
        EnvironmentProfile $environment,
        string $key,
        string $domain
    ): bool {
        if ($baseline === '') {
            return false;
        }
        // Recreate the original digest for a one-way evidence upgrade, including
        // pending entries written by beta.1. Never relax scope or rule identity.
        return $baseline === $this->basis($context, $environment, $key, $domain)
            || ($domain === 'core' && $environment->getPatchStatus() === 'consulted'
                && $baseline === $this->basis($context, $environment, $key, $domain, 'no_adapter'));
    }

    /** @param array<string,mixed> $context */
    private function basis(
        array $context,
        EnvironmentProfile $environment,
        string $key,
        string $domain,
        ?string $priorAdapter = null
    ): string
    {
        $rule = $context['rules'][$key] ?? null;
        if (!is_string($context['scope'] ?? null) || !is_string($rule) || $rule === ''
            || !is_array($context['uncertain'] ?? null) || in_array($domain, $context['uncertain'], true)
        ) {
            return '';
        }
        return hash('sha256', json_encode([
            $context['scope'], $rule, $domain === 'core' ? ($priorAdapter ?? $environment->getPatchStatus()) : null,
        ], JSON_THROW_ON_ERROR));
    }

    /**
     * @param list<Finding> $findings
     * @return array<string,Finding>
     */
    private function index(array $findings): array
    {
        $byId = [];
        foreach ($findings as $finding) {
            $byId[$finding->getObservationKey()] = $finding;
        }
        return $byId;
    }
}
