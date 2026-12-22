<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Api\Data;

final class Finding
{
    public const STATUS_ACTIVE_EXPOSURE = 'ACTIVE_EXPOSURE';
    public const STATUS_MITIGATED_BY_DISABLED_MODULE = 'MITIGATED_BY_DISABLED_MODULE';
    public const STATUS_PATCHED = 'PATCHED';
    public const STATUS_NOT_APPLICABLE = 'NOT_APPLICABLE';
    public const STATUS_UNKNOWN = 'UNKNOWN';

    public const SEVERITY_CRITICAL = 'CRITICAL';
    public const SEVERITY_IMPORTANT = 'IMPORTANT';
    public const SEVERITY_MODERATE = 'MODERATE';
    public const SEVERITY_LOW = 'LOW';

    /**
     * @param string $id
     * @param string $advisoryId
     * @param string $title
     * @param string $targetType
     * @param string $severity
     * @param float|null $cvssScore
     * @param string|null $vendorPriority
     * @param list<string> $cves
     * @param string $status
     * @param bool $activelyExploited
     * @param string|null $activelyExploitedSince
     * @param bool $publicExploit
     * @param bool $cisaKev
     * @param string $remediationStatus
     * @param int $sequenceOrder
     * @param list<string> $patchIdentifiers
     * @param list<string> $prerequisites
     * @param list<string> $affectedModules
     * @param list<array{layer: string, description: string}> $mitigations
     * @param list<string> $ineffectiveWorkarounds
     * @param bool $postPatchHygieneRequired
     * @param list<string> $postPatchHygieneSteps
     * @param list<string> $officialUrls
     * @param string $detectionSource
     * @param string|null $firstExposedAt
     * @param int|null $exposureDays
     * @param string|null $composerPackage
     * @param string|null $installedVersion
     * @param string|null $fixedVersion
     * @param string|null $publishedAt
     */
    public function __construct(
        private readonly string $id,
        private readonly string $advisoryId,
        private readonly string $title,
        private readonly string $targetType,
        private readonly string $severity,
        private readonly ?float $cvssScore,
        private readonly ?string $vendorPriority,
        private readonly array $cves,
        private readonly string $status,
        private readonly bool $activelyExploited,
        private readonly ?string $activelyExploitedSince,
        private readonly bool $publicExploit,
        private readonly bool $cisaKev,
        private readonly string $remediationStatus,
        private readonly int $sequenceOrder,
        private readonly array $patchIdentifiers,
        private readonly array $prerequisites,
        private readonly array $affectedModules,
        private readonly array $mitigations,
        private readonly array $ineffectiveWorkarounds,
        private readonly bool $postPatchHygieneRequired,
        private readonly array $postPatchHygieneSteps,
        private readonly array $officialUrls,
        private readonly string $detectionSource,
        private readonly ?string $firstExposedAt = null,
        private readonly ?int $exposureDays = null,
        private readonly ?string $composerPackage = null,
        private readonly ?string $installedVersion = null,
        private readonly ?string $fixedVersion = null,
        private readonly ?string $publishedAt = null,
        private readonly string $cvssSource = 'unknown',
        private readonly bool $platformRequirement = false
    ) {
    }

    public function getId(): string
    {
        return $this->id;
    }

    public function getAdvisoryId(): string
    {
        return $this->advisoryId;
    }

    public function getTitle(): string
    {
        return $this->title;
    }

    public function getTargetType(): string
    {
        return $this->targetType;
    }

    public function getObservationDomain(): string
    {
        return $this->targetType === 'third_party' ? 'third_party' : 'core';
    }

    public function getObservationKey(): string
    {
        return $this->getObservationDomain() . ':' . $this->id;
    }

    public function getSeverity(): string
    {
        return $this->severity;
    }

    public function getCvssScore(): ?float
    {
        return in_array($this->cvssSource, ['reported', 'curated'], true) ? $this->cvssScore : null;
    }

    public function getCvssSource(): string
    {
        return in_array($this->cvssSource, ['reported', 'estimated', 'curated'], true)
            ? $this->cvssSource : 'unknown';
    }

    public function getVendorPriority(): ?string
    {
        return $this->vendorPriority;
    }

    /**
     * @return list<string>
     */
    public function getCves(): array
    {
        return $this->cves;
    }

    public function getStatus(): string
    {
        return $this->status;
    }

    public function isActivelyExploited(): bool
    {
        return $this->activelyExploited;
    }

    public function getActivelyExploitedSince(): ?string
    {
        return $this->activelyExploitedSince;
    }

    public function hasPublicExploit(): bool
    {
        return $this->publicExploit;
    }

    public function isCisaKev(): bool
    {
        return $this->cisaKev;
    }

    public function getRemediationStatus(): string
    {
        return $this->remediationStatus;
    }

    public function getSequenceOrder(): int
    {
        return $this->sequenceOrder;
    }

    /**
     * @return list<string>
     */
    public function getPatchIdentifiers(): array
    {
        return $this->patchIdentifiers;
    }

    /**
     * @return list<string>
     */
    public function getPrerequisites(): array
    {
        return $this->prerequisites;
    }

    /**
     * @return list<string>
     */
    public function getAffectedModules(): array
    {
        return $this->affectedModules;
    }

    /**
     * @return list<array{layer: string, description: string}>
     */
    public function getMitigations(): array
    {
        return $this->mitigations;
    }

    /**
     * @return list<string>
     */
    public function getIneffectiveWorkarounds(): array
    {
        return $this->ineffectiveWorkarounds;
    }

    public function isPostPatchHygieneRequired(): bool
    {
        return $this->postPatchHygieneRequired;
    }

    /**
     * @return list<string>
     */
    public function getPostPatchHygieneSteps(): array
    {
        return $this->postPatchHygieneSteps;
    }

    /**
     * @return list<string>
     */
    public function getOfficialUrls(): array
    {
        return $this->officialUrls;
    }

    public function getDetectionSource(): string
    {
        return $this->detectionSource;
    }

    public function getFirstExposedAt(): ?string
    {
        return $this->firstExposedAt;
    }

    public function hasObservationGap(): bool
    {
        return $this->firstExposedAt !== null && $this->exposureDays === null;
    }

    public function getExposureDays(): ?int
    {
        return $this->exposureDays;
    }

    public function getComposerPackage(): ?string
    {
        return $this->composerPackage;
    }

    public function getInstalledVersion(): ?string
    {
        return $this->installedVersion;
    }

    public function getFixedVersion(): ?string
    {
        return $this->fixedVersion;
    }

    public function isPlatformRequirement(): bool
    {
        return $this->platformRequirement;
    }

    public function getPublishedAt(): ?string
    {
        return $this->publishedAt;
    }

    /**
     * @param list<string> $hygieneSteps
     */
    public function withExposureWindow(
        ?string $firstExposedAt,
        ?int $exposureDays,
        bool $postPatchHygieneRequired,
        array $hygieneSteps
    ): self {
        return new self(
            $this->id,
            $this->advisoryId,
            $this->title,
            $this->targetType,
            $this->severity,
            $this->cvssScore,
            $this->vendorPriority,
            $this->cves,
            $this->status,
            $this->activelyExploited,
            $this->activelyExploitedSince,
            $this->publicExploit,
            $this->cisaKev,
            $this->remediationStatus,
            $this->sequenceOrder,
            $this->patchIdentifiers,
            $this->prerequisites,
            $this->affectedModules,
            $this->mitigations,
            $this->ineffectiveWorkarounds,
            $postPatchHygieneRequired,
            $hygieneSteps,
            $this->officialUrls,
            $this->detectionSource,
            $firstExposedAt,
            $exposureDays,
            $this->composerPackage,
            $this->installedVersion,
            $this->fixedVersion,
            $this->publishedAt,
            $this->cvssSource,
            $this->platformRequirement
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'advisory_id' => $this->advisoryId,
            'title' => $this->title,
            'target_type' => $this->targetType,
            'severity' => $this->severity,
            'cvss_score' => $this->getCvssScore(),
            'cvss_source' => $this->getCvssSource(),
            'vendor_priority' => $this->vendorPriority,
            'cves' => $this->cves,
            'status' => $this->status,
            'actively_exploited' => $this->activelyExploited,
            'actively_exploited_since' => $this->activelyExploitedSince,
            'public_exploit' => $this->publicExploit,
            'cisa_kev' => $this->cisaKev,
            'remediation_status' => $this->remediationStatus,
            'sequence_order' => $this->sequenceOrder,
            'patch_identifiers' => $this->patchIdentifiers,
            'prerequisites' => $this->prerequisites,
            'affected_modules' => $this->affectedModules,
            'mitigations' => $this->mitigations,
            'ineffective_workarounds' => $this->ineffectiveWorkarounds,
            'post_patch_hygiene' => [
                'required_if_exposed' => $this->postPatchHygieneRequired,
                'steps' => $this->postPatchHygieneSteps,
            ],
            'official_urls' => $this->officialUrls,
            'detection_source' => $this->detectionSource,
            'first_observed_at' => $this->firstExposedAt,
            'first_exposed_at' => $this->firstExposedAt,
            'exposure_days' => $this->exposureDays,
            'composer_package' => $this->composerPackage,
            'installed_version' => $this->installedVersion,
            'fixed_version' => $this->fixedVersion,
            'platform_requirement' => $this->platformRequirement,
            'published_at' => $this->publishedAt,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $hygiene = is_array($data['post_patch_hygiene'] ?? null) ? $data['post_patch_hygiene'] : [];
        $mitigations = [];
        if (is_array($data['mitigations'] ?? null)) {
            foreach ($data['mitigations'] as $mitigation) {
                if (is_array($mitigation)) {
                    $mitigations[] = [
                        'layer' => (string) ($mitigation['layer'] ?? 'application'),
                        'description' => (string) ($mitigation['description'] ?? ''),
                    ];
                }
            }
        }

        return new self(
            (string) ($data['id'] ?? ''),
            (string) ($data['advisory_id'] ?? ''),
            (string) ($data['title'] ?? ''),
            (string) ($data['target_type'] ?? 'core'),
            strtoupper((string) ($data['severity'] ?? self::SEVERITY_MODERATE)),
            isset($data['cvss_score']) && is_numeric($data['cvss_score']) ? (float) $data['cvss_score'] : null,
            isset($data['vendor_priority']) && $data['vendor_priority'] !== '' ? (string) $data['vendor_priority'] : null,
            self::normalizeStringList($data['cves'] ?? []),
            (string) ($data['status'] ?? self::STATUS_UNKNOWN),
            (bool) ($data['actively_exploited'] ?? false),
            isset($data['actively_exploited_since']) && $data['actively_exploited_since'] !== ''
                ? (string) $data['actively_exploited_since']
                : null,
            (bool) ($data['public_exploit'] ?? false),
            (bool) ($data['cisa_kev'] ?? false),
            (string) ($data['remediation_status'] ?? 'available'),
            (int) ($data['sequence_order'] ?? 0),
            self::normalizeStringList($data['patch_identifiers'] ?? []),
            self::normalizeStringList($data['prerequisites'] ?? []),
            self::normalizeStringList($data['affected_modules'] ?? []),
            $mitigations,
            self::normalizeStringList($data['ineffective_workarounds'] ?? []),
            (bool) ($hygiene['required_if_exposed'] ?? ($data['post_patch_hygiene_required'] ?? false)),
            self::normalizeStringList($hygiene['steps'] ?? ($data['post_patch_hygiene_steps'] ?? [])),
            self::normalizeStringList($data['official_urls'] ?? []),
            (string) ($data['detection_source'] ?? 'unknown'),
            isset($data['first_observed_at']) && $data['first_observed_at'] !== ''
                ? (string) $data['first_observed_at']
                : null,
            isset($data['first_observed_at'], $data['exposure_days']) && is_numeric($data['exposure_days']) ? (int) $data['exposure_days'] : null,
            isset($data['composer_package']) && $data['composer_package'] !== ''
                ? (string) $data['composer_package']
                : null,
            isset($data['installed_version']) && $data['installed_version'] !== ''
                ? (string) $data['installed_version']
                : null,
            isset($data['fixed_version']) && $data['fixed_version'] !== ''
                ? (string) $data['fixed_version']
                : null,
            isset($data['published_at']) && $data['published_at'] !== '' ? (string) $data['published_at'] : null,
            is_string($data['cvss_source'] ?? null) ? $data['cvss_source'] : 'unknown',
            ($data['platform_requirement'] ?? false) === true
        );
    }

    /**
     * @param mixed $values
     * @return list<string>
     */
    private static function normalizeStringList(mixed $values): array
    {
        if (!is_array($values)) {
            return [];
        }

        $result = [];
        foreach ($values as $value) {
            if (is_scalar($value)) {
                $result[] = (string) $value;
            }
        }

        return $result;
    }
}
