<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Detector;

use Psr\Log\LoggerInterface;

class CodeFingerprintVerifier
{
    public const MATCH_CONTAINS_STRING = 'contains_string';
    public const MATCH_NOT_CONTAINS_STRING = 'not_contains_string';
    public const MATCH_SHA256 = 'sha256';

    public function __construct(
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Evaluates a single exact file fingerprint in O(1) without recursive disk scanning.
     *
     * Returns:
     * - true: file exists safely inside project root and satisfies fingerprint
     * - false: file exists safely inside project root and does NOT satisfy fingerprint
     * - null: path rejected (traversal / symlink escape / absolute path) or file unreadable/unsupported match_type
     */
    public function verifySingle(
        string $projectRoot,
        string $relativePath,
        string $matchType,
        string $expectedValue
    ): ?bool {
        $resolvedPath = $this->resolveSafePath($projectRoot, $relativePath);
        if ($resolvedPath === null) {
            return null;
        }

        $content = @file_get_contents($resolvedPath);
        if ($content === false) {
            return null;
        }

        return match ($matchType) {
            self::MATCH_CONTAINS_STRING => str_contains($content, $expectedValue),
            self::MATCH_NOT_CONTAINS_STRING => !str_contains($content, $expectedValue),
            self::MATCH_SHA256 => hash_equals(strtolower(trim($expectedValue)), hash('sha256', $content)),
            default => null,
        };
    }

    /**
     * Evaluates a list of file_fingerprints for a branch rule.
     *
     * Requires ALL fingerprints to match cleanly (0 failed and 0 inconclusive) before returning true,
     * preventing false negatives when a target file is missing or unreadable.
     *
     * @param string $projectRoot
     * @param list<array{relative_path?: mixed, match_type?: mixed, expected_value?: mixed}> $fileFingerprints
     * @return bool|null true if every fingerprint matches (0 inconclusive), false if any fails, null otherwise
     */
    public function verifyRuleFingerprints(string $projectRoot, array $fileFingerprints): ?bool
    {
        if ($fileFingerprints === []) {
            return null;
        }

        $evaluated = 0;
        $inconclusive = 0;
        foreach ($fileFingerprints as $fp) {
            $relativePath = is_string($fp['relative_path'] ?? null) ? $fp['relative_path'] : '';
            $matchType = is_string($fp['match_type'] ?? null) ? $fp['match_type'] : '';
            $expectedValue = is_string($fp['expected_value'] ?? null) ? $fp['expected_value'] : '';

            if ($relativePath === '' || $matchType === '') {
                $inconclusive++;
                continue;
            }

            $result = $this->verifySingle($projectRoot, $relativePath, $matchType, $expectedValue);
            if ($result === null) {
                $inconclusive++;
                continue;
            }

            $evaluated++;
            if ($result === false) {
                return false;
            }
        }

        if ($inconclusive > 0 || $evaluated === 0) {
            return null;
        }

        return true;
    }

    /**
     * Strict anti-path-traversal and anti-symlink-escape resolver.
     */
    public function resolveSafePath(string $projectRoot, string $relativePath): ?string
    {
        if ($relativePath === '' || str_contains($relativePath, "\0") || str_contains($relativePath, '\\')) {
            $this->logger->warning('[LockSonar] Rejected malformed relative_path in fingerprint check.');
            return null;
        }

        if (str_starts_with($relativePath, '/') || preg_match('/^[a-zA-Z]:/', $relativePath) === 1) {
            $this->logger->warning('[LockSonar] Rejected absolute path in fingerprint check.');
            return null;
        }

        $segments = explode('/', $relativePath);
        foreach ($segments as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') {
                $this->logger->warning('[LockSonar] Rejected path traversal segment in fingerprint check.');
                return null;
            }
        }

        $realRoot = realpath($projectRoot);
        if ($realRoot === false || !is_dir($realRoot)) {
            return null;
        }

        $candidate = $realRoot . DIRECTORY_SEPARATOR . implode(DIRECTORY_SEPARATOR, $segments);
        if (!is_file($candidate) || !is_readable($candidate)) {
            return null;
        }

        $realTarget = realpath($candidate);
        if ($realTarget === false) {
            return null;
        }

        $normalizedRoot = rtrim($realRoot, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
        if (!str_starts_with($realTarget, $normalizedRoot)) {
            $this->logger->warning('[LockSonar] Rejected symlink escaping project root in fingerprint check.');
            return null;
        }

        return $realTarget;
    }
}
