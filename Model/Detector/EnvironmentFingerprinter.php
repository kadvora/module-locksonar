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

    public function detect(?string $projectRoot = null, ?string $phpVersion = null): EnvironmentProfile
    {
        $root = $projectRoot ?? $this->directoryList->getRoot();
        $packages = $this->readComposerLockPackages($root);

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
            $patchTools
        );
    }

    /**
     * @return array<string, string>
     */
    private function readComposerLockPackages(string $root): array
    {
        $lockPath = rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'composer.lock';
        if (!is_file($lockPath) || !is_readable($lockPath)) {
            return $this->readComposerJsonFallback($root);
        }

        $raw = file_get_contents($lockPath);
        if ($raw === false) {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
        }

        if (!is_array($decoded)) {
            return [];
        }

        $packages = [];
        foreach (['packages', 'packages-dev'] as $section) {
            if (!is_array($decoded[$section] ?? null)) {
                continue;
            }
            foreach ($decoded[$section] as $package) {
                if (!is_array($package)) {
                    continue;
                }
                $name = isset($package['name']) && is_string($package['name']) ? strtolower($package['name']) : '';
                $version = isset($package['version']) && is_string($package['version']) ? $package['version'] : '';
                if ($name !== '' && $version !== '') {
                    $packages[$name] = $version;
                }
            }
        }

        return $packages;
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
        if (preg_match('/^(\d+\.\d+\.\d+)/', $version, $matches) === 1) {
            return $matches[1];
        }

        return $version;
    }
}
