<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Detector;

use Kadvora\LockSonar\Api\Data\EnvironmentProfile;
use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\FeedClientInterface;
use Kadvora\LockSonar\Api\NotificationDispatcherInterface;
use Kadvora\LockSonar\Api\ScanRunnerInterface;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Notification\AdminInboxNotifier;
use Kadvora\LockSonar\Model\Posture\PostureAuditorPool;
use Kadvora\LockSonar\Model\Security\SecretRedactor;
use Magento\Framework\App\Filesystem\DirectoryList;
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
        private readonly ?NotificationDispatcherInterface $notificationDispatcher = null,
        private readonly ?AdminInboxNotifier $adminInboxNotifier = null,
        ?SecretRedactor $secretRedactor = null
    ) {
        $this->secretRedactor = $secretRedactor ?? new SecretRedactor();
    }

    public function run(bool $allowFeedReset = false): ScanSnapshot
    {
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $scannedAt = $now->format(\DateTimeInterface::ATOM);
        $projectRoot = $this->directoryList->getRoot();
        $errors = [];

        $environment = $this->fingerprinter->detect($projectRoot);
        $feedResult = $this->feedClient->fetch($allowFeedReset);
        $feedMetadata = $feedResult->getMetadata();

        $findings = [];
        if ($feedResult->isSuccess() && $feedResult->getPayload() !== null) {
            $payload = $feedResult->getPayload();

            $patchStatus = $this->patchStatusRunner->run($projectRoot);
            $fallback = $this->fallbackParser->parse($projectRoot);

            $coreAdvisories = is_array($payload['advisories'] ?? null) ? $payload['advisories'] : [];
            $findings = array_merge(
                $findings,
                $this->evaluateCoreAdvisories($coreAdvisories, $environment, $projectRoot, $patchStatus, $fallback)
            );

            $thirdPartyAdvisories = is_array($payload['third_party_advisories'] ?? null)
                ? $payload['third_party_advisories']
                : [];
            $findings = array_merge(
                $findings,
                $this->thirdPartyScanner->scan($thirdPartyAdvisories, $projectRoot)
            );
        } elseif ($feedResult->getError() !== null) {
            $errors[] = $feedResult->getError();
        }

        $findings = $this->exposureWindowTracker->track($findings, $now);
        $findings = $this->sortFindings($findings);

        $postureResults = $this->postureAuditorPool->runAll();
        $overallStatus = $this->calculateOverallStatus($findings, $postureResults, $feedResult->isSuccess(), $feedMetadata->isStale());

        $snapshot = new ScanSnapshot(
            $scannedAt,
            $overallStatus,
            $environment,
            $feedMetadata,
            $findings,
            $postureResults,
            $errors
        );

        $previousSnapshot = $this->stateStorage->getLastSnapshot();
        $this->stateStorage->saveLastSnapshot($snapshot);

        if ($this->adminInboxNotifier !== null) {
            try {
                $this->adminInboxNotifier->notifyNewCriticalExposures($snapshot, $previousSnapshot);
            } catch (\Throwable $e) {
                $this->logger->warning(
                    '[LockSonar] Admin inbox notification failed: ' . $this->secretRedactor->redact($e->getMessage())
                );
            }
        }

        if ($this->notificationDispatcher !== null) {
            try {
                $this->notificationDispatcher->dispatchSnapshot($snapshot, $now);
            } catch (\Throwable $e) {
                $this->logger->warning(
                    '[LockSonar] Notification dispatch failed: ' . $this->secretRedactor->redact($e->getMessage())
                );
            }
        }

        $this->logger->info(
            sprintf(
                '[LockSonar] Scan completed: status=%s findings=%d posture_checks=%d errors=%d',
                $overallStatus,
                count($findings),
                count($postureResults),
                count($errors)
            )
        );

        return $snapshot;
    }

    /**
     * @param array<int, mixed> $advisories
     * @param array{available: bool, applied: list<string>, missing: list<string>, error: string|null} $patchStatus
     * @param array{applied_identifiers: list<string>, sources: array<string, list<string>>} $fallback
     * @return list<Finding>
     */
    private function evaluateCoreAdvisories(
        array $advisories,
        EnvironmentProfile $environment,
        string $projectRoot,
        array $patchStatus,
        array $fallback
    ): array {
        $findings = [];
        $appliedFromPatchStatus = array_flip($patchStatus['applied']);
        $appliedFromFallback = array_flip($fallback['applied_identifiers']);

        foreach ($advisories as $advisory) {
            if (!is_array($advisory)) {
                continue;
            }

            if (!$this->matchesEdition($advisory, $environment->getDistribution())) {
                continue;
            }

            $branchRule = $this->findMatchingBranchRule($advisory, $environment);
            if ($branchRule === null) {
                continue;
            }

            $patchIdentifiers = $this->normalizeUpperStringList($branchRule['patch_identifiers'] ?? []);
            $fileFingerprints = is_array($branchRule['file_fingerprints'] ?? null)
                ? $branchRule['file_fingerprints']
                : [];

            // Layer 1: Exact code fingerprint verification (highest fidelity, O(1))
            $fingerprintMatch = $this->codeFingerprintVerifier->verifyRuleFingerprints($projectRoot, $fileFingerprints);
            if ($fingerprintMatch === true) {
                continue; // Confirmed patched via file fingerprint
            }

            $detectionSource = 'branch-rule';
            if ($fingerprintMatch === false) {
                $detectionSource = 'code-fingerprint';
            } else {
                // Layer 2: patch-status binary evidence
                if ($patchStatus['available'] && $this->hasAnyIdentifier($patchIdentifiers, $appliedFromPatchStatus)) {
                    continue; // Confirmed patched via patch-status
                }
                // Layer 3: Fallback parser evidence (composer.lock, applied.patches.list, m2-hotfixes, composer.json)
                if ($this->hasAnyIdentifier($patchIdentifiers, $appliedFromFallback)) {
                    continue; // Confirmed patched via fallback metadata
                }
                if ($patchStatus['available']) {
                    $detectionSource = 'patch-status';
                }
            }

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
                is_string($advisory['published_at'] ?? null) ? $advisory['published_at'] : null
            );
        }

        return $findings;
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
    private function findMatchingBranchRule(array $advisory, EnvironmentProfile $environment): ?array
    {
        $rules = $advisory['branch_rules'] ?? null;
        if (!is_array($rules)) {
            return null;
        }

        $branch = $environment->getBranch();
        $baseVersion = $environment->getBaseVersion();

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
                $isRangeExpr = preg_match('/[<>=^~|,]/', $requiresBase) === 1;
                if ($isRangeExpr) {
                    if (!$this->semverMatcher->satisfies($baseVersion, $requiresBase)) {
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
        bool $feedSuccess,
        bool $feedStale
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
            if ($result->getStatus() === PostureResult::STATUS_FAIL) {
                return ScanSnapshot::STATUS_MAINTENANCE_NEEDED;
            }
        }

        if (!$feedSuccess || $feedStale) {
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
