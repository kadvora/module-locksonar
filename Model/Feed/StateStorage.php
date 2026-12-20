<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Feed;

use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Magento\Framework\FlagManager;
use Psr\Log\LoggerInterface;

class StateStorage implements StateStorageInterface
{
    public function __construct(
        private readonly FlagManager $flagManager,
        private readonly ?LoggerInterface $logger = null
    ) {
    }

    public function getLastSnapshot(): ?ScanSnapshot
    {
        $decoded = $this->readJsonFlag(self::FLAG_LAST_SNAPSHOT);
        if ($decoded === null) {
            return null;
        }

        if (!is_string($decoded['scanned_at'] ?? null) || !is_string($decoded['overall_status'] ?? null)
            || !is_array($decoded['environment'] ?? null) || !is_array($decoded['feed'] ?? null)
            || !is_array($decoded['findings'] ?? null) || !is_array($decoded['posture_results'] ?? null)
        ) {
            $this->fail('decode', self::FLAG_LAST_SNAPSHOT);
        }

        try {
            return ScanSnapshot::fromArray($decoded);
        } catch (\Throwable) {
            $this->fail('decode', self::FLAG_LAST_SNAPSHOT);
        }
    }

    public function saveLastSnapshot(ScanSnapshot $snapshot): void
    {
        $this->writeJsonFlag(self::FLAG_LAST_SNAPSHOT, $snapshot->toStorageArray());
    }

    /** Caller holds the scan lock. Leave the other state, including legacy fields, untouched. */
    public function purgeComparison(bool $manual): void
    {
        $data = $this->readJsonFlag(self::FLAG_LAST_SNAPSHOT);
        if ($data === null) {
            return;
        }
        $pruned = \Kadvora\LockSonar\Api\Data\ComparisonWindow::prune($data, $manual);
        if ($pruned !== $data) {
            $this->writeJsonFlag(self::FLAG_LAST_SNAPSHOT, $pruned);
        }
    }

    public function getLastSequence(): int
    {
        $value = $this->readFlag(self::FLAG_LAST_SEQUENCE);
        if ($value === null) {
            return 0;
        }
        if ((!is_int($value) && !is_string($value)) || (string) (int) $value !== (string) $value || (int) $value < 0) {
            $this->fail('decode', self::FLAG_LAST_SEQUENCE);
        }

        return (int) $value;
    }

    public function saveLastSequence(int $sequence, bool $allowReset = false): void
    {
        if ($sequence <= 0) {
            return;
        }

        if (!$allowReset && $sequence < $this->getLastSequence()) {
            return;
        }

        $this->writeFlag(self::FLAG_LAST_SEQUENCE, (string) $sequence);
    }

    /**
     * @inheritDoc
     */
    public function getExposureWindows(): array
    {
        $snapshot = $this->getLastSnapshot();
        if ($snapshot !== null) {
            return $snapshot->getExposureWindows();
        }
        $decoded = $this->readJsonFlag(self::FLAG_EXPOSURE_WINDOWS);
        // Legacy flat windows may have been backdated to a public advisory.
        if ($decoded === null || !array_key_exists('local_observations', $decoded)) {
            return [];
        }

        if (!is_array($decoded['local_observations'])) {
            $this->fail('decode', self::FLAG_EXPOSURE_WINDOWS);
        }
        $result = [];
        foreach ($decoded['local_observations'] as $key => $value) {
            if (is_string($key) && is_string($value) && $value !== '') {
                $result[$key] = $value;
            }
        }

        return $result;
    }

    /**
     * @inheritDoc
     */
    public function saveExposureWindows(array $windows): void
    {
        if ($this->getLastSnapshot() !== null) {
            $this->fail('write', self::FLAG_EXPOSURE_WINDOWS);
        }
        $this->writeJsonFlag(self::FLAG_EXPOSURE_WINDOWS, ['local_observations' => $windows]);
    }

    /**
     * @inheritDoc
     */
    public function getPrivilegedBaseline(): ?array
    {
        $decoded = $this->readJsonFlag(self::FLAG_PRIVILEGED_BASELINE);
        if ($decoded === null) {
            return null;
        }

        if (!is_numeric($decoded['admin_count'] ?? null) || !is_numeric($decoded['wildcard_integration_count'] ?? null)) {
            $this->fail('decode', self::FLAG_PRIVILEGED_BASELINE);
        }

        return [
            'admin_count' => (int) $decoded['admin_count'],
            'wildcard_integration_count' => (int) $decoded['wildcard_integration_count'],
            'updated_at' => is_string($decoded['updated_at'] ?? null) ? $decoded['updated_at'] : '',
        ];
    }

    /**
     * @inheritDoc
     */
    public function savePrivilegedBaseline(array $baseline): void
    {
        $this->writeJsonFlag(self::FLAG_PRIVILEGED_BASELINE, $baseline);
    }

    /**
     * @inheritDoc
     */
    public function getAlertState(): array
    {
        return $this->readJsonFlag(self::FLAG_ALERT_STATE) ?? [];
    }

    /**
     * @inheritDoc
     */
    public function saveAlertState(array $state): void
    {
        $this->writeJsonFlag(self::FLAG_ALERT_STATE, $state);
    }

    /**
     * @return array<string, mixed>|null
     */
    private function readJsonFlag(string $flagCode): ?array
    {
        $raw = $this->readFlag($flagCode);
        if ($raw === null || is_array($raw)) {
            return $raw;
        }

        if (is_string($raw)) {
            try {
                $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
                if (is_array($decoded)) {
                    return $decoded;
                }
            } catch (\JsonException) {
                // Invalid JSON and an unexpected root type are both unreadable state.
            }
        }
        $this->fail('decode', $flagCode);
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function writeJsonFlag(string $flagCode, array $payload): void
    {
        try {
            $encoded = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (\JsonException) {
            $this->fail('encode', $flagCode);
        }
        $this->writeFlag($flagCode, $encoded);
    }

    private function readFlag(string $flagCode): mixed
    {
        try {
            return $this->flagManager->getFlagData($flagCode);
        } catch (\Throwable) {
            $this->fail('read', $flagCode);
        }
    }

    private function writeFlag(string $flagCode, string $value): void
    {
        try {
            $saved = $this->flagManager->saveFlag($flagCode, $value);
        } catch (\Throwable) {
            $this->fail('write', $flagCode);
        }
        if (!$saved) {
            $this->fail('write', $flagCode);
        }
    }

    private function fail(string $operation, string $flagCode): never
    {
        $message = sprintf('State %s failed (%s).', $operation, $flagCode);
        $this->logger?->error('[LockSonar] ' . $message, []);
        throw new StateStorageException($message);
    }
}
