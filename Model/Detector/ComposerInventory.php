<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Detector;

/** Per-scan projection of production packages. Never keep the full lock or cache across scans. */
final class ComposerInventory
{
    /**
     * @param array<string,string>|null $platformPackages Null permits the legacy composer.json fallback.
     * @param array<string,string> $versions
     * @param list<string> $appliedPatchReferences
     * @param array<string,true> $platformRequirements Direct requirements of installed product packages.
     */
    private function __construct(
        private readonly string $root,
        public readonly ?array $platformPackages,
        public readonly bool $complete,
        public readonly array $versions,
        public readonly array $appliedPatchReferences,
        public readonly array $platformRequirements = []
    ) {
    }

    public static function forRoot(string $root, ?self $inventory = null): self
    {
        $root = rtrim($root, DIRECTORY_SEPARATOR);
        if ($inventory !== null && $inventory->root === $root) {
            return $inventory;
        }
        $file = $root . DIRECTORY_SEPARATOR . 'composer.lock';
        if (!is_file($file) || !is_readable($file)) {
            return new self($root, null, false, [], []);
        }

        $raw = @file_get_contents($file);
        try {
            $data = $raw === false ? null : json_decode($raw, false, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            $data = null;
        }
        unset($raw);
        $entries = $data->packages ?? null;
        if (!is_array($entries)) {
            return new self($root, [], false, [], []);
        }

        // Object decoding keeps {"0": ...} distinct from a JSON list.
        $complete = $entries !== [];
        $platform = $versions = $references = $requirements = [];
        foreach ($entries as $entry) {
            $patches = $entry->extra->patches_applied ?? null;
            if (is_array($patches) || is_object($patches)) {
                foreach ($patches as $description => $path) {
                    $references[] = (string) $description;
                    if (is_string($path)) {
                        $references[] = $path;
                    }
                }
            }

            $name = $entry->name ?? null;
            $version = $entry->version ?? null;
            if (!is_string($name) || trim($name) === '' || !is_string($version) || trim($version) === '') {
                $complete = false;
                continue;
            }

            if (in_array(strtolower($name), [
                'magento/product-community-edition', 'magento/product-enterprise-edition',
                'magento/magento-cloud-metapackage', 'mage-os/product-community-edition',
            ], true) && is_object($entry->require ?? null)) {
                foreach ($entry->require as $dependency => $constraint) {
                    if (is_string($constraint) && trim($constraint) !== '') {
                        $requirements[strtolower((string) $dependency)] = true;
                    }
                }
            }

            $platform[strtolower($name)] = $version;
            $versions[strtolower(trim($name))] = trim($version);
        }

        return new self($root, $platform, $complete, $versions, $references, $requirements);
    }
}
