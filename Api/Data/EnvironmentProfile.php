<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Api\Data;

final class EnvironmentProfile
{
    public const DIST_MAGENTO_OPEN_SOURCE = 'magento-open-source';
    public const DIST_MAGE_OS = 'mage-os';
    public const DIST_ADOBE_COMMERCE = 'adobe-commerce';
    public const DIST_UNKNOWN = 'unknown';

    /**
     * @param string $distribution
     * @param string $baseVersion
     * @param string $branch
     * @param string $phpVersion
     * @param list<string> $extraPackages
     * @param list<string> $patchTools
     */
    public function __construct(
        private readonly string $distribution,
        private readonly string $baseVersion,
        private readonly string $branch,
        private readonly string $phpVersion,
        private readonly array $extraPackages = [],
        private readonly array $patchTools = [],
        private readonly bool $inventoryComplete = false,
        private readonly ?string $distributionVersion = null,
        private readonly string $patchStatus = 'not_checked'
    ) {
    }

    public function isInventoryComplete(): bool
    {
        return $this->inventoryComplete;
    }

    public function getDistribution(): string
    {
        return $this->distribution;
    }

    public function getBaseVersion(): string
    {
        return $this->baseVersion;
    }

    public function getDistributionVersion(): string
    {
        return $this->distributionVersion ?? $this->baseVersion;
    }

    public function getPatchStatus(): string
    {
        return $this->patchStatus;
    }

    public function withPatchStatus(string $status): self
    {
        return new self($this->distribution, $this->baseVersion, $this->branch, $this->phpVersion,
            $this->extraPackages, $this->patchTools, $this->inventoryComplete, $this->distributionVersion, $status);
    }

    public function getBranch(): string
    {
        return $this->branch;
    }

    public function getPhpVersion(): string
    {
        return $this->phpVersion;
    }

    /**
     * @return list<string>
     */
    public function getExtraPackages(): array
    {
        return $this->extraPackages;
    }

    /**
     * @return list<string>
     */
    public function getPatchTools(): array
    {
        return $this->patchTools;
    }

    /**
     * @return array{
     *     distribution: string,
     *     distribution_version: string,
     *     patch_status: string,
     *     base_version: string,
     *     branch: string,
     *     php_version: string,
     *     extra_packages: list<string>,
     *     patch_tools: list<string>,
     *     inventory_complete: bool
     * }
     */
    public function toArray(): array
    {
        return [
            'distribution' => $this->distribution,
            'distribution_version' => $this->getDistributionVersion(),
            'patch_status' => $this->patchStatus,
            'base_version' => $this->baseVersion,
            'branch' => $this->branch,
            'php_version' => $this->phpVersion,
            'extra_packages' => $this->extraPackages,
            'patch_tools' => $this->patchTools,
            'inventory_complete' => $this->inventoryComplete,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            (string) ($data['distribution'] ?? self::DIST_UNKNOWN),
            (string) ($data['base_version'] ?? ''),
            (string) ($data['branch'] ?? ''),
            (string) ($data['php_version'] ?? PHP_VERSION),
            self::normalizeStringList($data['extra_packages'] ?? []),
            self::normalizeStringList($data['patch_tools'] ?? []),
            ($data['inventory_complete'] ?? false) === true,
            isset($data['distribution_version']) ? (string) $data['distribution_version'] : null,
            (string) ($data['patch_status'] ?? 'not_checked')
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
