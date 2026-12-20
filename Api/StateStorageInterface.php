<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Api;

use Kadvora\LockSonar\Api\Data\ScanSnapshot;

/**
 * Missing flags use the documented defaults. Storage and codec failures throw
 * \Kadvora\LockSonar\Model\Feed\StateStorageException, including failed writes.
 */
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
     * @return array<string, string> First local observation by ID (domain:ID for collisions and IDs containing a colon)
     */
    public function getExposureWindows(): array;

    /**
     * @deprecated Only for legacy storage before the first snapshot. Save observations with the assessment.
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
