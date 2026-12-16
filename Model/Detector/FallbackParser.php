<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Detector;

use Magento\Framework\App\Filesystem\DirectoryList;

class FallbackParser
{
    private const PATCH_ID_PATTERN = '/\b(?:ACSD|MDVA|MC|SUPEE|VULN|APSB|CVE|MAGETWO|MAGEOS)-\d+(?:-\d+)?\b/i';

    public function __construct(
        private readonly DirectoryList $directoryList
    ) {
    }

    /**
     * @return array{
     *     applied_identifiers: list<string>,
     *     sources: array{
     *         composer_lock: list<string>,
     *         applied_patches_list: list<string>,
     *         m2_hotfixes: list<string>,
     *         composer_json: list<string>
     *     }
     * }
     */
    public function parse(?string $projectRoot = null): array
    {
        $root = rtrim($projectRoot ?? $this->directoryList->getRoot(), DIRECTORY_SEPARATOR);

        $fromLock = $this->parseComposerLock($root);
        $fromAppliedList = $this->parseAppliedPatchesList($root);
        $fromHotfixes = $this->parseHotfixesDirectory($root);
        $fromComposerJson = $this->parseComposerJson($root);

        $merged = array_values(array_unique(array_merge(
            $fromLock,
            $fromAppliedList,
            $fromHotfixes,
            $fromComposerJson
        )));

        return [
            'applied_identifiers' => $merged,
            'sources' => [
                'composer_lock' => $fromLock,
                'applied_patches_list' => $fromAppliedList,
                'm2_hotfixes' => $fromHotfixes,
                'composer_json' => $fromComposerJson,
            ],
        ];
    }

    /**
     * @return list<string>
     */
    private function parseComposerLock(string $root): array
    {
        $path = $root . DIRECTORY_SEPARATOR . 'composer.lock';
        if (!is_file($path) || !is_readable($path)) {
            return [];
        }

        $raw = file_get_contents($path);
        if ($raw === false) {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
        }

        if (!is_array($decoded) || !is_array($decoded['packages'] ?? null)) {
            return [];
        }

        $ids = [];
        foreach ($decoded['packages'] as $package) {
            if (!is_array($package)) {
                continue;
            }
            $extra = $package['extra'] ?? null;
            if (!is_array($extra) || !is_array($extra['patches_applied'] ?? null)) {
                continue;
            }
            foreach ($extra['patches_applied'] as $description => $patchPath) {
                $ids = array_merge(
                    $ids,
                    $this->extractPatchIds((string) $description),
                    is_string($patchPath) ? $this->extractPatchIds($patchPath) : []
                );
            }
        }

        return array_values(array_unique($ids));
    }

    /**
     * @return list<string>
     */
    private function parseAppliedPatchesList(string $root): array
    {
        $path = $root . DIRECTORY_SEPARATOR . 'app' . DIRECTORY_SEPARATOR . 'etc' . DIRECTORY_SEPARATOR . 'applied.patches.list';
        if (!is_file($path) || !is_readable($path)) {
            return [];
        }

        $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return [];
        }

        $stateById = [];
        foreach ($lines as $line) {
            $lineIds = $this->extractPatchIds($line);
            if ($lineIds === []) {
                continue;
            }
            $isReverted = stripos($line, 'REVERTED') !== false;
            foreach ($lineIds as $id) {
                $stateById[$id] = !$isReverted;
            }
        }

        $active = [];
        foreach ($stateById as $id => $isApplied) {
            if ($isApplied) {
                $active[] = $id;
            }
        }

        return $active;
    }

    /**
     * Non-recursive listing of top-level files inside m2-hotfixes/.
     *
     * @return list<string>
     */
    private function parseHotfixesDirectory(string $root): array
    {
        $dir = $root . DIRECTORY_SEPARATOR . 'm2-hotfixes';
        if (!is_dir($dir) || !is_readable($dir)) {
            return [];
        }

        $entries = @scandir($dir);
        if (!is_array($entries)) {
            return [];
        }

        $ids = [];
        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $fullPath = $dir . DIRECTORY_SEPARATOR . $entry;
            if (!is_file($fullPath)) {
                continue;
            }
            if (!preg_match('/\.(?:patch|diff)$/i', $entry)) {
                continue;
            }
            $ids = array_merge($ids, $this->extractPatchIds($entry));
        }

        return array_values(array_unique($ids));
    }

    /**
     * @return list<string>
     */
    private function parseComposerJson(string $root): array
    {
        $path = $root . DIRECTORY_SEPARATOR . 'composer.json';
        if (!is_file($path) || !is_readable($path)) {
            return [];
        }

        $raw = file_get_contents($path);
        if ($raw === false) {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
        }

        if (!is_array($decoded) || !is_array($decoded['extra']['patches'] ?? null)) {
            return [];
        }

        $ids = [];
        foreach ($decoded['extra']['patches'] as $packagePatches) {
            if (!is_array($packagePatches)) {
                continue;
            }
            foreach ($packagePatches as $description => $patchRef) {
                $ids = array_merge($ids, $this->extractPatchIds((string) $description));
                if (is_string($patchRef)) {
                    $ids = array_merge($ids, $this->extractPatchIds($patchRef));
                } elseif (is_array($patchRef)) {
                    foreach ($patchRef as $key => $val) {
                        $ids = array_merge($ids, $this->extractPatchIds((string) $key));
                        if (is_string($val)) {
                            $ids = array_merge($ids, $this->extractPatchIds($val));
                        }
                    }
                }
            }
        }

        return array_values(array_unique($ids));
    }

    /**
     * @return list<string>
     */
    private function extractPatchIds(string $text): array
    {
        if (preg_match_all(self::PATCH_ID_PATTERN, $text, $matches) < 1) {
            return [];
        }

        $result = [];
        foreach ($matches[0] as $match) {
            $result[] = strtoupper($match);
        }

        return array_values(array_unique($result));
    }
}
