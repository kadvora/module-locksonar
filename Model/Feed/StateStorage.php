<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Feed;

use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Magento\Framework\FlagManager;

class StateStorage implements StateStorageInterface
{
    public function __construct(
        private readonly FlagManager $flagManager
    ) {
    }

    public function getLastSnapshot(): ?ScanSnapshot
    {
        $decoded = $this->readJsonFlag(self::FLAG_LAST_SNAPSHOT);
        if ($decoded === null) {
            return null;
        }

        return ScanSnapshot::fromArray($decoded);
    }

    public function saveLastSnapshot(ScanSnapshot $snapshot): void
    {
        $this->writeJsonFlag(self::FLAG_LAST_SNAPSHOT, $snapshot->toArray());
    }

    public function getLastSequence(): int
    {
        $value = $this->flagManager->getFlagData(self::FLAG_LAST_SEQUENCE);
        if (is_int($value)) {
            return $value;
        }
        if (is_numeric($value)) {
            return (int) $value;
        }

        return 0;
    }

    public function saveLastSequence(int $sequence, bool $allowReset = false): void
    {
        if ($sequence <= 0) {
            return;
        }

        if (!$allowReset && $sequence < $this->getLastSequence()) {
            return;
        }

        $this->flagManager->saveFlag(self::FLAG_LAST_SEQUENCE, (string) $sequence);
    }

    /**
     * @inheritDoc
     */
    public function getExposureWindows(): array
    {
        $decoded = $this->readJsonFlag(self::FLAG_EXPOSURE_WINDOWS);
        if ($decoded === null) {
            return [];
        }

        $result = [];
        foreach ($decoded as $key => $value) {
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
        $this->writeJsonFlag(self::FLAG_EXPOSURE_WINDOWS, $windows);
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

        if (!isset($decoded['admin_count'], $decoded['wildcard_integration_count'])) {
            return null;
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
        $raw = $this->flagManager->getFlagData($flagCode);
        if (is_array($raw)) {
            return $raw;
        }
        if (!is_string($raw) || trim($raw) === '') {
            return null;
        }

        try {
            $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
            return is_array($decoded) ? $decoded : null;
        } catch (\JsonException) {
            return null;
        }
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function writeJsonFlag(string $flagCode, array $payload): void
    {
        try {
            $encoded = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            $this->flagManager->saveFlag($flagCode, $encoded);
        } catch (\JsonException) {
            // Silently ignore non-encodable data to keep read-only guarantees intact.
        }
    }
}
