<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Detector;

class SemverMatcher
{
    /** Null denotes an unorderable development branch or malformed constraint. */
    public function satisfies(string $version, string $range): ?bool
    {
        if (trim($range) === '' || !preg_match('/^v?\d/i', trim($version))
            || preg_match('/(?:^|[.-])dev(?:$|[.+-])/i', $version)
        ) {
            return null;
        }
        try {
            return \Composer\Semver\Semver::satisfies(trim($version), trim($range));
        } catch (\UnexpectedValueException) {
            return null;
        }
    }

    /**
     * Resolves the branch-specific fixed version for an installed version within a multi-branch
     * semver range (e.g. "<7.4.27|>=8.0,<8.0.15|>=8.1,<8.1.15|>=8.2,<8.2.2").
     *
     * Finds the OR clause satisfied by $installedVersion and extracts its strict upper-bound
     * comparator (<X.Y.Z, excluding <=). Falls back to $fallbackFixedVersion when no strict
     * upper bound exists in the matching clause.
     */
    public function resolveBranchFixedVersion(
        string $installedVersion,
        string $range,
        ?string $fallbackFixedVersion = null
    ): ?string {
        $cleanVersion = $this->cleanVersion($installedVersion);
        $cleanRange = trim($range);
        $fallback = $fallbackFixedVersion !== null && trim($fallbackFixedVersion) !== ''
            ? $this->cleanVersion($fallbackFixedVersion)
            : null;

        if ($cleanVersion === '' || $cleanRange === '' || $cleanRange === '*') {
            return $fallback;
        }

        $orClauses = preg_split('/\|\|?/', $cleanRange);
        if (!is_array($orClauses)) {
            return $fallback;
        }

        foreach ($orClauses as $orClause) {
            $clause = trim($orClause);
            if ($clause === '' || !$this->satisfies($cleanVersion, $clause)) {
                continue;
            }

            $upperBound = $this->extractStrictUpperBound($clause);
            if ($upperBound !== null) {
                return $upperBound;
            }

            return $fallback;
        }

        return $fallback;
    }

    /**
     * Extracts the tightest strict upper-bound version (<X.Y.Z, excluding <=) from an AND clause.
     */
    private function extractStrictUpperBound(string $clause): ?string
    {
        $normalized = (string) preg_replace('/(<=|>=|!=|==|[<>^~=])\s+/', '$1', $clause);
        $tokens = preg_split('/[\s,]+/', trim($normalized));
        if (!is_array($tokens) || $tokens === []) {
            return null;
        }

        $bestUpper = null;
        foreach ($tokens as $token) {
            $constraint = trim($token);
            if (preg_match('/^<(?!=)(.+)$/', $constraint, $matches) === 1) {
                $candidate = $this->cleanVersion($matches[1]);
                if ($candidate !== '' && ($bestUpper === null || $this->compare($candidate, $bestUpper) < 0)) {
                    $bestUpper = $candidate;
                }
            }
        }

        return $bestUpper;
    }

    /**
     * Deterministic version comparator supporting Magento patch suffixes (-p1, -p10)
     * as higher than the base release (2.4.7-p10 > 2.4.7-p2 > 2.4.7 > 2.4.7-rc1).
     */
    public function compare(string $versionA, string $versionB): int
    {
        $a = $this->parseVersion($versionA);
        $b = $this->parseVersion($versionB);

        $maxLen = max(count($a['core']), count($b['core']));
        for ($i = 0; $i < $maxLen; $i++) {
            $partA = $a['core'][$i] ?? 0;
            $partB = $b['core'][$i] ?? 0;
            if ($partA !== $partB) {
                return $partA <=> $partB;
            }
        }

        if ($a['stage_rank'] !== $b['stage_rank']) {
            return $a['stage_rank'] <=> $b['stage_rank'];
        }

        return $a['stage_num'] <=> $b['stage_num'];
    }

    private function cleanVersion(string $version): string
    {
        return ltrim(trim($version), 'vV');
    }

    /**
     * @return array{core: list<int>, stage_rank: int, stage_num: int}
     */
    private function parseVersion(string $version): array
    {
        $clean = $this->cleanVersion($version);
        // Strip build metadata (+...)
        $plusPos = strpos($clean, '+');
        if ($plusPos !== false) {
            $clean = substr($clean, 0, $plusPos);
        }

        $corePart = $clean;
        $suffix = '';
        $dashPos = strpos($clean, '-');
        if ($dashPos !== false) {
            $corePart = substr($clean, 0, $dashPos);
            $suffix = strtolower(substr($clean, $dashPos + 1));
        }

        $core = [];
        foreach (explode('.', $corePart) as $part) {
            if (preg_match('/^(\d+)/', $part, $m) === 1) {
                $core[] = (int) $m[1];
            } else {
                $core[] = 0;
            }
        }
        while (count($core) < 3) {
            $core[] = 0;
        }

        // stage_rank: dev=0, alpha=1, beta=2, rc=3, stable(none)=4, patch(p/pl)=5
        if ($suffix === '') {
            return ['core' => $core, 'stage_rank' => 4, 'stage_num' => 0];
        }

        if (preg_match('/^(?:p|pl|patch)[\.\-_]?(\d+)$/', $suffix, $m) === 1) {
            return ['core' => $core, 'stage_rank' => 5, 'stage_num' => (int) $m[1]];
        }
        if (preg_match('/^rc[\.\-_]?(\d*)$/', $suffix, $m) === 1) {
            return ['core' => $core, 'stage_rank' => 3, 'stage_num' => (int) ($m[1] !== '' ? $m[1] : 0)];
        }
        if (preg_match('/^(?:beta|b)[\.\-_]?(\d*)$/', $suffix, $m) === 1) {
            return ['core' => $core, 'stage_rank' => 2, 'stage_num' => (int) ($m[1] !== '' ? $m[1] : 0)];
        }
        if (preg_match('/^(?:alpha|a)[\.\-_]?(\d*)$/', $suffix, $m) === 1) {
            return ['core' => $core, 'stage_rank' => 1, 'stage_num' => (int) ($m[1] !== '' ? $m[1] : 0)];
        }

        return ['core' => $core, 'stage_rank' => 0, 'stage_num' => 0];
    }
}
