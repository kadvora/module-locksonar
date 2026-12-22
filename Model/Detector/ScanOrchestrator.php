<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Detector;

use Kadvora\LockSonar\Api\Data\EnvironmentProfile;
use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\FeedClientInterface;
use Kadvora\LockSonar\Api\NotificationDispatcherInterface;
use Kadvora\LockSonar\Api\ScanRunnerInterface;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Feed\FeedFetchResult;
use Kadvora\LockSonar\Model\Posture\PostureAuditorPool;
use Kadvora\LockSonar\Model\Security\SecretRedactor;
use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\Lock\LockManagerInterface;
use Psr\Log\LoggerInterface;

class ScanOrchestrator implements ScanRunnerInterface
{
    private const SEVERITY_WEIGHT = [
        Finding::SEVERITY_CRITICAL => 5,
        'HIGH' => 4,
        Finding::SEVERITY_IMPORTANT => 3,
        Finding::SEVERITY_MODERATE => 2,
        'MEDIUM' => 2,
        Finding::SEVERITY_LOW => 1,
    ];

    private const EDITION_ALIASES = [
        'open_source' => EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE,
        'open-source' => EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE,
        'magento_open_source' => EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE,
        'magento-open-source' => EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE,
        'mage_os' => EnvironmentProfile::DIST_MAGE_OS,
        'mage-os' => EnvironmentProfile::DIST_MAGE_OS,
        'adobe_commerce' => EnvironmentProfile::DIST_ADOBE_COMMERCE,
        'adobe-commerce' => EnvironmentProfile::DIST_ADOBE_COMMERCE,
        'adobe_commerce_cloud' => EnvironmentProfile::DIST_ADOBE_COMMERCE,
        'adobe-commerce-cloud' => EnvironmentProfile::DIST_ADOBE_COMMERCE,
    ];

    private readonly SecretRedactor $secretRedactor;

    public function __construct(
        private readonly DirectoryList $directoryList,
        private readonly EnvironmentFingerprinter $fingerprinter,
        private readonly FeedClientInterface $feedClient,
        private readonly PatchStatusRunner $patchStatusRunner,
        private readonly FallbackParser $fallbackParser,
        private readonly CodeFingerprintVerifier $codeFingerprintVerifier,
        private readonly SemverMatcher $semverMatcher,
        private readonly ThirdPartyScanner $thirdPartyScanner,
        private readonly ReachabilityEvaluator $reachabilityEvaluator,
        private readonly ExposureWindowTracker $exposureWindowTracker,
        private readonly PostureAuditorPool $postureAuditorPool,
        private readonly StateStorageInterface $stateStorage,
        private readonly LoggerInterface $logger,
        private readonly LockManagerInterface $lockManager,
        private readonly ?NotificationDispatcherInterface $notificationDispatcher = null,
        ?SecretRedactor $secretRedactor = null
    ) {
        $this->secretRedactor = $secretRedactor ?? new SecretRedactor();
    }

    public function run(bool $allowFeedReset = false): ScanSnapshot
    {
        if (!$this->lockManager->lock('locksonar_scan', 0)) {
            throw new ScanInProgress('A LockSonar scan is already running.');
        }
        try {
            return $this->runLocked($allowFeedReset);
        } finally {
            if (!$this->lockManager->unlock('locksonar_scan')) {
                $this->logger->warning('[LockSonar] Scan lock release failed.');
            }
        }
    }

    private function runLocked(bool $allowFeedReset): ScanSnapshot
    {
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $scannedAt = $now->format(\DateTimeInterface::ATOM);
        $projectRoot = $this->directoryList->getRoot();
        $inventory = ComposerInventory::forRoot($projectRoot);
        $environment = $this->fingerprinter->detect($projectRoot, inventory: $inventory);
        $previousSnapshot = $this->stateStorage->getLastSnapshot();
        try {
            $feedResult = $this->feedClient->fetch($allowFeedReset);
        } catch (\Kadvora\LockSonar\Model\Feed\StateStorageException $failure) {
            throw $failure;
        } catch (\Exception) {
            // Transport diagnostics may contain provider credentials or private URLs.
            $feedResult = FeedFetchResult::failure(
                'Unable to retrieve a verified threat feed.',
                FeedMetadata::fromArray(['fetched_at' => $scannedAt, 'is_stale' => true])
            );
        }
        $feedMetadata = $feedResult->getMetadata();
        $payload = $feedResult->getPayload();
        if (!$feedResult->isSuccess() || $payload === null || !$feedMetadata->isSignatureValid()) {
            $snapshot = ScanSnapshot::failedAttempt(
                $scannedAt,
                $this->secretRedactor->redact($feedResult->getError() ?? 'No verified feed available.'),
                $environment,
                $feedMetadata,
                $previousSnapshot
            );
            $this->stateStorage->saveLastSnapshot($snapshot);
            $this->logger->warning('[LockSonar] Feed unavailable. Assessment skipped.');
            return $snapshot;
        }

        $coreAdvisories = is_array($payload['advisories'] ?? null) ? $payload['advisories'] : [];
        $patchStatus = $this->patchStatusRunner->run($projectRoot);
        $environment = $environment->withPatchStatus(match (true) {
            $patchStatus['available'] => 'consulted',
            $patchStatus['error'] !== null => 'failed',
            default => 'no_adapter',
        });
        $comparison = new AssessmentComparison();
        $indeterminateCore = false;
        $unverifiedPatch = false;
        [$coreFindings, $matchedRules, $fileRules] = $this->evaluateCoreAdvisories(
            $coreAdvisories,
            $environment,
            $projectRoot,
            $patchStatus,
            $this->fallbackParser->parse($projectRoot, $inventory),
            $indeterminateCore,
            $unverifiedPatch,
            $comparison
        );
        $thirdPartyAdvisories = is_array($payload['third_party_advisories'] ?? null)
            ? $payload['third_party_advisories']
            : [];
        $indeterminatePackage = false;
        $extensions = $this->thirdPartyScanner->scan(
            $thirdPartyAdvisories, $projectRoot, indeterminate: $indeterminatePackage, inventory: $inventory,
            comparison: $comparison
        );
        $findings = array_merge($coreFindings, $extensions);

        $postureResults = $this->postureAuditorPool->runAll();
        $issues = [];
        $uncertainCore = $indeterminateCore;
        if ($indeterminateCore || $indeterminatePackage) {
            $issues[] = 'A version or constraint could not be evaluated.';
        }
        if ($unverifiedPatch) {
            $issues[] = 'Patch records alone could not confirm a fix. Check the required files and patch status before closing the issue.';
        }
        if ($environment->getPatchStatus() === 'failed') {
            $uncertainCore = true;
            $issues[] = 'The patch check failed. Ask your integrator to check the status tool and scan again.';
        } elseif ($environment->getPatchStatus() === 'no_adapter'
            && in_array('magento/quality-patches', $environment->getPatchTools(), true)
        ) {
            $uncertainCore = true;
            $issues[] = 'Quality Patches Tool detected without a supported status adapter.';
        }
        if (!$environment->isInventoryComplete()) {
            $issues[] = 'The package inventory is incomplete. Check that composer.lock is readable and scan again.';
        }
        if ($environment->getDistribution() === EnvironmentProfile::DIST_UNKNOWN
            || $environment->getBranch() === '' || $matchedRules === 0
        ) {
            $uncertainCore = true;
            $issues[] = 'Unknown platform or no matching core branch rule.';
        }
        if ($feedMetadata->isStale()) {
            $issues[] = 'Threat feed is stale.';
        }
        $uncertainDomains = [];
        if (!$environment->isInventoryComplete() || $feedMetadata->isStale()) {
            $uncertainDomains = ['core', 'third_party'];
        } else {
            if ($uncertainCore) {
                $uncertainDomains[] = 'core';
            }
            if ($indeterminatePackage) {
                $uncertainDomains[] = 'third_party';
            }
        }
        [$context, $changes] = $comparison->compare(
            $projectRoot, $environment, $feedMetadata, $findings, $uncertainDomains, $previousSnapshot
        );
        $installation = $previousSnapshot?->getComparisonContext()['installation'] ?? null;
        if ($installation !== null && $installation !== $context['installation']) {
            $previousSnapshot = null;
        }
        $previousEnv = $previousSnapshot?->getEnvironment();
        if ($previousEnv && $previousEnv->getBranch() !== '' && $environment->getBranch() !== ''
            && ($previousEnv->getBranch() !== $environment->getBranch()
                || $previousEnv->getDistribution() !== $environment->getDistribution())
        ) {
            $previousSnapshot = null;
        }
        [$findings, $unobserved] = $this->exposureWindowTracker->track(
            $findings, $now, $previousSnapshot, $uncertainDomains, $comparison->unmeasured()
        );
        if ($previousEnv?->getPatchStatus() === 'consulted' && $environment->getPatchStatus() === 'no_adapter'
            && in_array('not_checked', array_column($changes['rows'] ?? [], 'change'), true)
        ) {
            $issues[] = 'The patch status tool is no longer available. Restore it and scan again to compare patches.';
        }
        if ($unobserved !== []) {
            $issues[] = ScanSnapshot::PENDING_EVIDENCE;
        }
        $findings = $this->sortFindings($findings);

        foreach (PostureAuditorPool::unmeasuredChecks($postureResults) as $id) {
            $issues[] = 'Posture check not measured: ' . $id;
        }

        $overallStatus = $this->calculateOverallStatus($findings, $postureResults, $issues === []);
        $snapshot = new ScanSnapshot(
            $scannedAt,
            $overallStatus,
            $environment,
            $feedMetadata,
            $findings,
            $postureResults,
            [],
            $issues,
            evidence: [
                'matched_core_rules' => $matchedRules,
                'conclusive_file_rules' => $fileRules,
                'third_party_records' => count($thirdPartyAdvisories),
            ],
            unobserved: $unobserved,
            context: $context,
            comparison: $changes
        );

        $this->stateStorage->saveLastSnapshot($snapshot);

        if ($this->notificationDispatcher !== null) {
            try {
                $this->notificationDispatcher->dispatchSnapshot($snapshot, $now);
            } catch (\Kadvora\LockSonar\Model\Feed\StateStorageException $failure) {
                throw $failure;
            } catch (\Throwable $e) {
                $this->logger->warning(
                    '[LockSonar] Notification dispatch failed: ' . $this->secretRedactor->redact($e->getMessage())
                );
            }
        }

        $this->logger->info(
            sprintf(
                '[LockSonar] Scan completed: status=%s findings=%d posture_checks=%d coverage=%s',
                $overallStatus,
                count($findings),
                count($postureResults),
                $snapshot->getCoverage()['status']
            )
        );

        return $snapshot;
    }

    /**
     * @param array<int, mixed> $advisories
     * @param array{available: bool, applied: list<string>, missing: list<string>, error: string|null} $patchStatus
     * @param array{applied_identifiers: list<string>, declared_identifiers: list<string>, reverted_identifiers: list<string>} $fallback
     * @return array{list<Finding>, int, int} Findings, applicable rules and rules with conclusive file evidence.
     */
    private function evaluateCoreAdvisories(
        array $advisories,
        EnvironmentProfile $environment,
        string $projectRoot,
        array $patchStatus,
        array $fallback,
        bool &$indeterminate,
        bool &$unverifiedPatch,
        AssessmentComparison $comparison
    ): array {
        $findings = [];
        $matchedRules = 0;
        $fileRules = 0;
        $appliedFromPatchStatus = array_flip($patchStatus['available'] ? $patchStatus['applied'] : []);
        $missing = array_flip($patchStatus['available'] ? $patchStatus['missing'] : []);
        $declared = array_flip($fallback['declared_identifiers']);
        $reverted = array_flip($fallback['reverted_identifiers']);
        $appliedFromFallback = array_flip($fallback['applied_identifiers']);

        foreach ($advisories as $advisory) {
            if (!is_array($advisory)) {
                continue;
            }

            if (!$this->matchesEdition($advisory, $environment->getDistribution())) {
                continue;
            }

            $branchRule = $this->findMatchingBranchRule($advisory, $environment, $indeterminate);
            if ($branchRule === null) {
                continue;
            }

            $matchedRules++;
            $patchIdentifiers = $this->normalizeUpperStringList($branchRule['patch_identifiers'] ?? []);
            $fileFingerprints = is_array($branchRule['file_fingerprints'] ?? null)
                ? $branchRule['file_fingerprints']
                : [];

            // Layer 1: Exact code fingerprint verification (highest fidelity, O(1))
            $fingerprintMatch = $this->codeFingerprintVerifier->verifyRuleFingerprints($projectRoot, $fileFingerprints);
            if ($fingerprintMatch !== null) {
                $fileRules++;
            }
            $id = (string) ($advisory['id'] ?? '');
            $rule = [$branchRule, $advisory['affected_modules'] ?? [], $advisory['editions'] ?? []];
            if ($fingerprintMatch === true) {
                $comparison->record('core', $id, $rule, 'code-fingerprint');
                continue; // Confirmed patched via file fingerprint
            }

            $detectionSource = 'branch-rule';
            if ($fingerprintMatch === false) {
                $detectionSource = 'code-fingerprint';
            } else {
                $applied = $this->hasAnyIdentifier($patchIdentifiers, $appliedFromPatchStatus)
                    || $this->hasAnyIdentifier($patchIdentifiers, $appliedFromFallback);
                $pending = $this->hasAnyIdentifier($patchIdentifiers, $missing)
                    || $this->hasAnyIdentifier($patchIdentifiers, $reverted);
                $intended = $this->hasAnyIdentifier($patchIdentifiers, $declared);
                if ($applied && !$pending && $patchStatus['error'] === null && $fileFingerprints === []) {
                    // A local declaration alone cannot certify a change.
                    $proof = $this->hasAnyIdentifier($patchIdentifiers, $appliedFromPatchStatus) ? 'patch-status' : null;
                    if ($proof === null) {
                        $unverifiedPatch = true;
                    }
                    $comparison->record('core', $id, $rule, $proof);
                    continue;
                }
                if ($fileFingerprints !== [] || ($applied && !$pending)) {
                    $unverifiedPatch = true;
                }
                $detectionSource = match (true) {
                    $pending && ($applied || $intended) => 'patch-conflict',
                    $pending => 'patch-missing',
                    $intended || $applied => 'patch-declared',
                    default => 'branch-rule',
                };
            }

            $comparison->record('core', $id, $rule);
            $affectedModules = $this->normalizeStringList($advisory['affected_modules'] ?? []);
            $status = $this->reachabilityEvaluator->evaluate($affectedModules);
            if ($status === Finding::STATUS_NOT_APPLICABLE) {
                continue;
            }

            $threatIntel = is_array($advisory['threat_intel'] ?? null) ? $advisory['threat_intel'] : [];
            $hygiene = is_array($advisory['post_patch_hygiene'] ?? null) ? $advisory['post_patch_hygiene'] : [];
            $mitigations = [];
            if (is_array($advisory['mitigations'] ?? null)) {
                foreach ($advisory['mitigations'] as $mitigation) {
                    if (is_array($mitigation)) {
                        $mitigations[] = [
                            'layer' => (string) ($mitigation['layer'] ?? 'application'),
                            'description' => (string) ($mitigation['description'] ?? ''),
                        ];
                    }
                }
            }

            $findings[] = new Finding(
                (string) ($advisory['id'] ?? ''),
                (string) ($advisory['advisory_id'] ?? ($advisory['id'] ?? '')),
                (string) ($advisory['title'] ?? 'Security Advisory'),
                (string) ($advisory['target_type'] ?? 'core'),
                strtoupper((string) ($advisory['severity'] ?? Finding::SEVERITY_IMPORTANT)),
                isset($advisory['cvss_score']) && is_numeric($advisory['cvss_score'])
                    ? (float) $advisory['cvss_score']
                    : null,
                is_string($advisory['vendor_priority'] ?? null) ? $advisory['vendor_priority'] : null,
                $this->normalizeStringList($advisory['cves'] ?? []),
                $status,
                (bool) ($threatIntel['actively_exploited'] ?? false),
                is_string($threatIntel['actively_exploited_since'] ?? null) && $threatIntel['actively_exploited_since'] !== ''
                    ? $threatIntel['actively_exploited_since']
                    : null,
                (bool) ($threatIntel['public_exploit'] ?? false),
                (bool) ($threatIntel['cisa_kev'] ?? false),
                (string) ($advisory['remediation_status'] ?? 'available'),
                isset($branchRule['sequence_order']) && is_numeric($branchRule['sequence_order'])
                    ? (int) $branchRule['sequence_order']
                    : 0,
                $patchIdentifiers,
                $this->normalizeStringList($branchRule['prerequisites'] ?? []),
                $affectedModules,
                $mitigations,
                $this->normalizeStringList($advisory['ineffective_workarounds'] ?? []),
                (bool) ($hygiene['required_if_exposed'] ?? false),
                $this->normalizeStringList($hygiene['steps'] ?? []),
                $this->normalizeHttpsUrlList($advisory['official_urls'] ?? []),
                $detectionSource,
                null,
                null,
                null,
                $environment->getBaseVersion() !== '' ? $environment->getBaseVersion() : null,
                null,
                is_string($advisory['published_at'] ?? null) ? $advisory['published_at'] : null,
                is_string($advisory['cvss_source'] ?? null) ? $advisory['cvss_source'] : 'unknown'
            );
        }

        return [$findings, $matchedRules, $fileRules];
    }

    /**
     * @param array<string, mixed> $advisory
     */
    private function matchesEdition(array $advisory, string $distribution): bool
    {
        $editions = $this->normalizeStringList($advisory['editions'] ?? []);
        if ($editions === [] || $distribution === EnvironmentProfile::DIST_UNKNOWN) {
            return true;
        }

        $normalizedDist = self::EDITION_ALIASES[strtolower($distribution)] ?? strtolower($distribution);
        foreach ($editions as $edition) {
            $lower = strtolower($edition);
            if ($lower === 'all') {
                return true;
            }
            $normalizedEdition = self::EDITION_ALIASES[$lower] ?? $lower;
            if ($normalizedEdition === $normalizedDist) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string, mixed> $advisory
     * @return array<string, mixed>|null
     */
    private function findMatchingBranchRule(array $advisory, EnvironmentProfile $environment, bool &$indeterminate): ?array
    {
        $rules = $advisory['branch_rules'] ?? null;
        if (!is_array($rules)) {
            return null;
        }

        $branch = $environment->getBranch();
        $baseVersion = $environment->getBaseVersion();

        if ($branch === '' || $baseVersion === '') {
            return null;
        }
        foreach ($rules as $rule) {
            if (!is_array($rule)) {
                continue;
            }
            $ruleBranch = is_string($rule['branch'] ?? null) ? trim($rule['branch']) : '';
            if ($ruleBranch === '' || ($ruleBranch !== '*' && $ruleBranch !== $branch)) {
                continue;
            }

            $requiresBase = is_string($rule['requires_base_version'] ?? null)
                ? trim($rule['requires_base_version'])
                : '';

            if ($requiresBase !== '' && $baseVersion !== '') {
                $isRangeExpr = !preg_match('/^v?\d+\.\d+\.\d+(?:-p\d+)?$/i', $requiresBase);
                if ($isRangeExpr) {
                    $matches = $this->semverMatcher->satisfies($baseVersion, $requiresBase);
                    if ($matches === null) {
                        $indeterminate = true;
                    }
                    if (!$matches) {
                        continue;
                    }
                } elseif ($this->semverMatcher->compare($baseVersion, $requiresBase) < 0) {
                    continue;
                }
            }

            return $rule;
        }

        return null;
    }

    /**
     * @param list<Finding> $findings
     * @return list<Finding>
     */
    private function sortFindings(array $findings): array
    {
        usort($findings, static function (Finding $a, Finding $b): int {
            $statusRank = static fn (string $status): int => match ($status) {
                Finding::STATUS_ACTIVE_EXPOSURE => 0,
                Finding::STATUS_MITIGATED_BY_DISABLED_MODULE => 1,
                default => 2,
            };

            $cmp = $statusRank($a->getStatus()) <=> $statusRank($b->getStatus());
            if ($cmp !== 0) {
                return $cmp;
            }

            $cmp = ((int) $b->isActivelyExploited()) <=> ((int) $a->isActivelyExploited());
            if ($cmp !== 0) {
                return $cmp;
            }

            $cmp = ((int) $b->isCisaKev()) <=> ((int) $a->isCisaKev());
            if ($cmp !== 0) {
                return $cmp;
            }

            $weightA = self::SEVERITY_WEIGHT[$a->getSeverity()] ?? 0;
            $weightB = self::SEVERITY_WEIGHT[$b->getSeverity()] ?? 0;
            $cmp = $weightB <=> $weightA;
            if ($cmp !== 0) {
                return $cmp;
            }

            $orderA = $a->getSequenceOrder() > 0 ? $a->getSequenceOrder() : PHP_INT_MAX;
            $orderB = $b->getSequenceOrder() > 0 ? $b->getSequenceOrder() : PHP_INT_MAX;
            $cmp = $orderA <=> $orderB;
            if ($cmp !== 0) {
                return $cmp;
            }

            return strcmp($a->getId(), $b->getId());
        });

        return $findings;
    }

    /**
     * @param list<Finding> $findings
     * @param list<PostureResult> $postureResults
     */
    private function calculateOverallStatus(
        array $findings,
        array $postureResults,
        bool $coverageComplete
    ): string {
        foreach ($findings as $finding) {
            if ($finding->getStatus() !== Finding::STATUS_ACTIVE_EXPOSURE) {
                continue;
            }
            if ($finding->isActivelyExploited() || $finding->getSeverity() === Finding::SEVERITY_CRITICAL) {
                return ScanSnapshot::STATUS_CRITICAL_EXPOSURE;
            }
        }

        foreach ($findings as $finding) {
            if ($finding->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE) {
                return ScanSnapshot::STATUS_MAINTENANCE_NEEDED;
            }
        }

        foreach ($postureResults as $result) {
            if ($result->getStatus() !== PostureResult::STATUS_PASS) {
                return ScanSnapshot::STATUS_MAINTENANCE_NEEDED;
            }
        }

        if (!$coverageComplete) {
            return ScanSnapshot::STATUS_MAINTENANCE_NEEDED;
        }

        return ScanSnapshot::STATUS_PROTECTED;
    }

    /**
     * @param list<string> $identifiers
     * @param array<string, int> $lookup
     */
    private function hasAnyIdentifier(array $identifiers, array $lookup): bool
    {
        foreach ($identifiers as $id) {
            if (isset($lookup[$id])) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param mixed $values
     * @return list<string>
     */
    private function normalizeStringList(mixed $values): array
    {
        if (!is_array($values)) {
            return [];
        }

        $result = [];
        foreach ($values as $value) {
            if (is_scalar($value)) {
                $str = trim((string) $value);
                if ($str !== '') {
                    $result[] = $str;
                }
            }
        }

        return $result;
    }

    /**
     * @param mixed $values
     * @return list<string>
     */
    private function normalizeHttpsUrlList(mixed $values): array
    {
        $urls = [];
        foreach ($this->normalizeStringList($values) as $url) {
            if (preg_match('/^https:\/\/\S+$/i', $url) === 1) {
                $urls[] = $url;
            }
        }

        return $urls;
    }

    /**
     * @param mixed $values
     * @return list<string>
     */
    private function normalizeUpperStringList(mixed $values): array
    {
        return array_values(array_unique(array_map('strtoupper', $this->normalizeStringList($values))));
    }
}
