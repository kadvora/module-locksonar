<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Detector;

use Kadvora\LockSonar\Api\Data\Finding;
use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\Component\ComponentRegistrar;
use Magento\Framework\Component\ComponentRegistrarInterface;

class ThirdPartyScanner
{
    public function __construct(
        private readonly DirectoryList $directoryList,
        private readonly ComponentRegistrarInterface $componentRegistrar,
        private readonly SemverMatcher $semverMatcher,
        private readonly ReachabilityEvaluator $reachabilityEvaluator
    ) {
    }

    /**
     * Scans installed Composer packages (composer.lock) and registered Magento modules
     * (etc/module.xml & composer.json inside vendor/ and app/code/) against third_party_advisories.
     *
     * @param list<array<string, mixed>> $thirdPartyAdvisories
     * @param string|null $projectRoot
     * @param array<string, string>|null $modulePathsOverride Optional map of Module_Name => absolutePath
     * @param array<string, int>|null $moduleStatesOverride Optional map of Module_Name => 1|0
     * @return list<Finding>
     */
    public function scan(
        array $thirdPartyAdvisories,
        ?string $projectRoot = null,
        ?array $modulePathsOverride = null,
        ?array $moduleStatesOverride = null,
        bool &$indeterminate = false,
        ?ComposerInventory $inventory = null,
        ?AssessmentComparison $comparison = null
    ): array {
        $indeterminate = false;
        if ($thirdPartyAdvisories === []) {
            return [];
        }

        $root = rtrim($projectRoot ?? $this->directoryList->getRoot(), DIRECTORY_SEPARATOR);
        $inventory = ComposerInventory::forRoot($root, $inventory);
        $composerPackages = $inventory->versions;
        $modulePaths = $modulePathsOverride;
        $metadata = [];
        $byPackage = null;

        $findings = [];
        foreach ($thirdPartyAdvisories as $advisory) {
            $composerPackage = is_string($advisory['composer_package'] ?? null)
                ? strtolower(trim($advisory['composer_package']))
                : '';
            $moduleName = is_string($advisory['magento_module_name'] ?? null)
                ? trim($advisory['magento_module_name'])
                : '';
            $vulnerableRange = is_string($advisory['vulnerable_version_range'] ?? null)
                ? trim($advisory['vulnerable_version_range'])
                : '';

            if ($vulnerableRange === '' || ($composerPackage === '' && $moduleName === '')) {
                continue;
            }

            $installedVersion = null;
            $detectionSource = 'third-party-composer-lock';

            if ($composerPackage !== '' && isset($composerPackages[$composerPackage])) {
                $installedVersion = $composerPackages[$composerPackage];
            } else {
                $modulePaths ??= $this->getRegisteredModulePaths();
                if ($moduleName !== '' && isset($modulePaths[$moduleName])) {
                    $info = $metadata[$moduleName] ??= $this->inspectModule($modulePaths[$moduleName]);
                    if ($info['composer_package'] !== null && isset($composerPackages[$info['composer_package']])) {
                        $installedVersion = $composerPackages[$info['composer_package']];
                    } else {
                        $installedVersion = $info['version'];
                        $detectionSource = 'third-party-module-metadata';
                    }
                } elseif ($composerPackage !== '') {
                    // Index once, in registration order, only when we have to resolve a package by metadata.
                    if ($byPackage === null) {
                        $byPackage = [];
                        foreach ($modulePaths as $name => $path) {
                            $info = $metadata[$name] ??= $this->inspectModule($path);
                            if ($info['composer_package'] !== null && $info['version'] !== null) {
                                $byPackage[$info['composer_package']] ??= $name;
                            }
                        }
                    }
                    $match = $byPackage[$composerPackage] ?? null;
                    if ($match !== null) {
                        $installedVersion = $metadata[$match]['version'];
                        $detectionSource = 'third-party-module-metadata';
                        if ($moduleName === '') {
                            $moduleName = $match;
                        }
                    }
                }
            }

            if ($installedVersion === null || $installedVersion === '') {
                continue;
            }

            $matches = $this->semverMatcher->satisfies($installedVersion, $vulnerableRange);
            $id = is_string($advisory['id'] ?? null) ? $advisory['id'] : ($composerPackage ?: $moduleName);
            $comparison?->record(
                'third_party', $id, [$composerPackage, $moduleName, $vulnerableRange, $detectionSource],
                $matches === false && $detectionSource === 'third-party-composer-lock'
                    && $composerPackage !== '' && isset($composerPackages[$composerPackage])
                    ? 'version-outside-range' : null
            );
            if ($matches === null) {
                $indeterminate = true;
            }
            if (!$matches) {
                continue;
            }

            $affectedModules = $moduleName !== '' ? [$moduleName] : [];
            $status = $affectedModules !== []
                ? $this->reachabilityEvaluator->evaluate($affectedModules, $moduleStatesOverride)
                : Finding::STATUS_ACTIVE_EXPOSURE;

            if ($status === Finding::STATUS_NOT_APPLICABLE) {
                // Package exists in composer.lock without an active module entry -> still exposed via composer autoload/vendor
                $status = Finding::STATUS_ACTIVE_EXPOSURE;
            }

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

            $hygiene = is_array($advisory['post_patch_hygiene'] ?? null) ? $advisory['post_patch_hygiene'] : [];
            $fallbackFixedVersion = is_string($advisory['fixed_version'] ?? null) && trim($advisory['fixed_version']) !== ''
                ? trim($advisory['fixed_version'])
                : null;
            $mitigationOnly = ($advisory['remediation_status'] ?? null) === 'MITIGATION_ONLY';
            $resolvedFixedVersion = $mitigationOnly
                ? null
                : $this->semverMatcher->resolveBranchFixedVersion(
                    $installedVersion,
                    $vulnerableRange,
                    $fallbackFixedVersion
                );
            $publishedAt = is_string($advisory['published_at'] ?? null) && trim($advisory['published_at']) !== ''
                ? trim($advisory['published_at'])
                : null;

            $findings[] = new Finding(
                $id,
                $id,
                is_string($advisory['title'] ?? null) ? $advisory['title'] : 'Third-party vulnerability',
                'third_party',
                strtoupper(is_string($advisory['severity'] ?? null) ? $advisory['severity'] : Finding::SEVERITY_IMPORTANT),
                isset($advisory['cvss_score']) && is_numeric($advisory['cvss_score']) ? (float) $advisory['cvss_score'] : null,
                null,
                $this->normalizeStringList($advisory['cves'] ?? []),
                $status,
                (bool) ($advisory['actively_exploited'] ?? false),
                null,
                false,
                false,
                is_string($advisory['remediation_status'] ?? null) ? $advisory['remediation_status'] : 'available',
                0,
                [],
                [],
                $affectedModules,
                $mitigations,
                [],
                (bool) ($hygiene['required_if_exposed'] ?? false),
                $this->normalizeStringList($hygiene['steps'] ?? []),
                $this->normalizeHttpsUrlList($advisory['reference_urls'] ?? []),
                $detectionSource,
                null,
                null,
                $composerPackage !== '' ? $composerPackage : null,
                ltrim($installedVersion, 'vV'),
                $resolvedFixedVersion,
                $publishedAt,
                is_string($advisory['cvss_source'] ?? null) ? $advisory['cvss_source'] : 'unknown',
                isset($inventory->platformRequirements[$composerPackage], $composerPackages[$composerPackage])
            );
        }

        return $findings;
    }

    /**
     * @return array<string, string>
     */
    private function getRegisteredModulePaths(): array
    {
        $paths = $this->componentRegistrar->getPaths(ComponentRegistrar::MODULE);
        $result = [];
        foreach ($paths as $name => $path) {
            if (is_string($name) && is_string($path)) {
                $result[$name] = $path;
            }
        }

        return $result;
    }

    /**
     * Reads only composer.json and etc/module.xml in this registered module directory.
     * @return array{composer_package: string|null, version: string|null}
     */
    private function inspectModule(string $moduleDir): array
    {
        $dir = rtrim($moduleDir, DIRECTORY_SEPARATOR);
        $composerPackage = null;
        $version = null;

        $composerFile = $dir . DIRECTORY_SEPARATOR . 'composer.json';
        if (is_file($composerFile) && is_readable($composerFile)) {
            $raw = @file_get_contents($composerFile);
            if ($raw !== false) {
                try {
                    $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
                    if (is_array($decoded)) {
                        if (is_string($decoded['name'] ?? null) && trim($decoded['name']) !== '') {
                            $composerPackage = strtolower(trim($decoded['name']));
                        }
                        if (is_string($decoded['version'] ?? null) && trim($decoded['version']) !== '') {
                            $version = trim($decoded['version']);
                        }
                    }
                } catch (\JsonException) {
                    // Ignore malformed third-party composer.json
                }
            }
        }

        if ($version === null) {
            $moduleXml = $dir . DIRECTORY_SEPARATOR . 'etc' . DIRECTORY_SEPARATOR . 'module.xml';
            if (is_file($moduleXml) && is_readable($moduleXml)) {
                $xmlContent = @file_get_contents($moduleXml);
                if ($xmlContent !== false
                    && preg_match('/setup_version\s*=\s*["\']([^"\']+)["\']/', $xmlContent, $matches) === 1
                ) {
                    $version = trim($matches[1]);
                }
            }
        }

        return ['composer_package' => $composerPackage, 'version' => $version];
    }

    /**
     * @param mixed $values
     * @return list<string>
     */
    private function normalizeHttpsUrlList(mixed $values): array
    {
        $urls = [];
        foreach ($this->normalizeStringList($values) as $url) {
            $trimmed = trim($url);
            if (preg_match('/^https:\/\/\S+$/i', $trimmed) === 1) {
                $urls[] = $trimmed;
            }
        }

        return $urls;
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
                $result[] = (string) $value;
            }
        }

        return $result;
    }
}
