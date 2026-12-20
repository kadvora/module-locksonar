<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Api\Data;

/** The age limit applies to the earlier assessment, including while scans are paused. */
final class ComparisonWindow
{
    private const RETENTION_SECONDS = 30 * 86400;
    private const MAX_BYTES = 131072;

    public static function isCurrent(string $timestamp, ?int $now = null): bool
    {
        if (str_ends_with($timestamp, 'Z')) {
            $timestamp = substr($timestamp, 0, -1) . '+00:00';
        }
        $date = \DateTimeImmutable::createFromFormat(\DateTimeInterface::ATOM, $timestamp);
        if (!$date || $date->format(\DateTimeInterface::ATOM) !== $timestamp) {
            return false;
        }
        $age = ($now ?? time()) - $date->getTimestamp();
        return $age >= 0 && $age < self::RETENTION_SECONDS;
    }

    /**
     * @param array<string,mixed> $data
     * @return array<string,mixed>
     */
    public static function prune(array $data, bool $clearComparison = false): array
    {
        if ($clearComparison || !is_array($data['_comparison'] ?? null) || !self::accepts($data['_comparison'])) {
            unset($data['_comparison']);
        }
        $limitDate = $data['_context']['oversized_previous_at'] ?? null;
        if (is_array($data['_context'] ?? null)
            && ($clearComparison || isset($data['_comparison']) || !is_string($limitDate) || !self::isCurrent($limitDate))
        ) {
            unset($data['_context']['oversized_previous_at']);
        }
        if (is_array($data['_unobserved'] ?? null)) {
            foreach ($data['_unobserved'] as $id => $entry) {
                if (is_array($entry)) {
                    // Older pending observations had no separate last-seen timestamp.
                    $last = $entry['last'] ?? $data['scanned_at'] ?? '';
                    if (!is_string($last) || !self::isCurrent($last)) {
                        unset($data['_unobserved'][$id]);
                    } else {
                        $data['_unobserved'][$id]['last'] = $last;
                    }
                }
            }
        }
        return $data;
    }

    /** @param array<string,mixed> $data */
    public static function exceedsLimit(array $data): bool
    {
        return strlen(json_encode($data, JSON_THROW_ON_ERROR)) > self::MAX_BYTES;
    }

    /** @param array<string,mixed> $data */
    public static function accepts(array $data): bool
    {
        if (count($data) !== 2 || !is_string($data['previous_at'] ?? null)
            || !self::isCurrent($data['previous_at'])
            || !is_array($data['rows'] ?? null) || !array_is_list($data['rows'])
            || self::exceedsLimit($data)
        ) {
            return false;
        }
        foreach ($data['rows'] as $row) {
            if (!is_array($row) || count($row) !== 7 || !is_string($row['id'] ?? null)
                || !in_array($row['domain'] ?? null, ['core', 'third_party'], true)
                || !in_array($row['change'] ?? null, ['new', 'present', 'verified_absent', 'not_checked'], true)
            ) {
                return false;
            }
            foreach (['status', 'source', 'previous_status', 'previous_source'] as $field) {
                if (!array_key_exists($field, $row) || ($row[$field] !== null && !is_string($row[$field]))) {
                    return false;
                }
            }
            if ($row['change'] === 'verified_absent') {
                $sources = $row['domain'] === 'core' ? ['code-fingerprint', 'patch-status'] : ['version-outside-range'];
                if ($row['status'] !== null || $row['previous_status'] === null
                    || !in_array($row['source'], $sources, true)
                ) {
                    return false;
                }
            }
        }
        return true;
    }
}
