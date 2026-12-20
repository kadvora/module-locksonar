<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Detector;

use Kadvora\LockSonar\Api\Data\EnvironmentProfile;
use Magento\Framework\App\Filesystem\DirectoryList;

class EnvironmentFingerprinter
{
    private const EXTRA_PACKAGE_ALLOWLIST = [
        'magento/quality-patches',
        'magento/ece-tools',
        'magento/security-package',
        'magento/module-b2b',
        'magento/module-page-builder',
        'magento/module-two-factor-auth',
        'magento/module-csp',
        'magento/module-graph-ql',
        'vaimo/composer-patches',
        'cweagans/composer-patches',
    ];

    public function __construct(
        private readonly DirectoryList $directoryList
    ) {
    }

    public function detect(
        ?string $projectRoot = null,
        ?string $phpVersion = null,
        ?ComposerInventory $inventory = null
    ): EnvironmentProfile {
        $root = $projectRoot ?? $this->directoryList->getRoot();
        $inventory = ComposerInventory::forRoot($root, $inventory);
        $packages = $inventory->platformPackages ?? $this->readComposerJsonFallback($root);

        $distribution = EnvironmentProfile::DIST_UNKNOWN;
        $baseVersion = '';

        if (isset($packages['magento/product-enterprise-edition'])) {
            $distribution = EnvironmentProfile::DIST_ADOBE_COMMERCE;
            $baseVersion = $packages['magento/product-enterprise-edition'];
        } elseif (isset($packages['magento/magento-cloud-metapackage'])) {
            $distribution = EnvironmentProfile::DIST_ADOBE_COMMERCE;
            $baseVersion = $packages['magento/magento-cloud-metapackage'];
        } elseif (isset($packages['mage-os/product-community-edition'])) {
            $distribution = EnvironmentProfile::DIST_MAGE_OS;
            $baseVersion = $packages['mage-os/product-community-edition'];
        } elseif (isset($packages['magento/product-community-edition'])) {
            $distribution = EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE;
            $baseVersion = $packages['magento/product-community-edition'];
        } elseif (isset($packages['mage-os/magento2-base'])) {
            $distribution = EnvironmentProfile::DIST_MAGE_OS;
            $baseVersion = $packages['mage-os/magento2-base'];
        } elseif (isset($packages['magento/magento2-base'])) {
            $distribution = EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE;
            $baseVersion = $packages['magento/magento2-base'];
        }

        $baseVersion = ltrim($baseVersion, 'vV');
        $distributionVersion = $baseVersion;
        // A Mage-OS product version is not evidence of its upstream base.
        if ($distribution === EnvironmentProfile::DIST_MAGE_OS) {
            $baseVersion = '';
        }
        $branch = $this->extractBranch($baseVersion);

        $extraPackages = [];
        foreach (self::EXTRA_PACKAGE_ALLOWLIST as $packageName) {
            if (isset($packages[$packageName])) {
                $extraPackages[] = $packageName . ':' . ltrim($packages[$packageName], 'vV');
            }
        }

        $patchTools = [];
        if (isset($packages['magento/quality-patches']) || is_file($root . '/vendor/bin/magento-patches')) {
            $patchTools[] = 'magento/quality-patches';
        }
        if (isset($packages['magento/ece-tools'])) {
            $patchTools[] = 'magento/ece-tools';
        }
        if (isset($packages['vaimo/composer-patches'])) {
            $patchTools[] = 'vaimo/composer-patches';
        }
        if (isset($packages['cweagans/composer-patches'])) {
            $patchTools[] = 'cweagans/composer-patches';
        }
        if (is_file($root . '/vendor/bin/patch-status')) {
            $patchTools[] = 'patch-status';
        }

        return new EnvironmentProfile(
            $distribution,
            $baseVersion,
            $branch,
            $phpVersion ?? PHP_VERSION,
            $extraPackages,
            $patchTools,
            $inventory->complete,
            $distributionVersion
        );
    }

    /**
     * @return array<string, string>
     */
    private function readComposerJsonFallback(string $root): array
    {
        $composerPath = rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'composer.json';
        if (!is_file($composerPath) || !is_readable($composerPath)) {
            return [];
        }

        $raw = file_get_contents($composerPath);
        if ($raw === false) {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
        }

        if (!is_array($decoded) || !is_array($decoded['require'] ?? null)) {
            return [];
        }

        $packages = [];
        foreach ($decoded['require'] as $name => $constraint) {
            if (is_string($name) && is_string($constraint)) {
                $packages[strtolower($name)] = $constraint;
            }
        }

        return $packages;
    }

    private function extractBranch(string $version): string
    {
        if (preg_match('/^(\d+\.\d+\.\d+)(?:-p\d+)?$/i', $version, $matches) === 1) {
            return $matches[1];
        }

        return '';
    }
}
