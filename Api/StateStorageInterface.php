<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Api;

use Kadvora\LockSonar\Api\Data\ScanSnapshot;

interface StateStorageInterface
{
    public const FLAG_LAST_SNAPSHOT = 'locksonar_last_snapshot';
    public const FLAG_LAST_SEQUENCE = 'locksonar_last_sequence';
    public const FLAG_EXPOSURE_WINDOWS = 'locksonar_exposure_windows';
    public const FLAG_PRIVILEGED_BASELINE = 'locksonar_privileged_baseline';
    public const FLAG_ALERT_STATE = 'locksonar_alert_state';

    public function getLastSnapshot(): ?ScanSnapshot;

    public function saveLastSnapshot(ScanSnapshot $snapshot): void;

    public function getLastSequence(): int;

    public function saveLastSequence(int $sequence, bool $allowReset = false): void;

    /**
     * @return array<string, string> Map of finding ID => ISO-8601 first exposed timestamp
     */
    public function getExposureWindows(): array;

    /**
     * @param array<string, string> $windows
     */
    public function saveExposureWindows(array $windows): void;

    /**
     * @return array{admin_count: int, wildcard_integration_count: int, updated_at: string}|null
     */
    public function getPrivilegedBaseline(): ?array;

    /**
     * @param array{admin_count: int, wildcard_integration_count: int, updated_at: string} $baseline
     */
    public function savePrivilegedBaseline(array $baseline): void;

    /**
     * @return array<string, mixed>
     */
    public function getAlertState(): array;

    /**
     * @param array<string, mixed> $state
     */
    public function saveAlertState(array $state): void;
}
