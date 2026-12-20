<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Feed;

use Kadvora\LockSonar\Model\Feed\StateStorage;
use Kadvora\LockSonar\Model\Feed\StateStorageException;
use Magento\Framework\FlagManager;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

final class StateStorageTest extends TestCase
{
    public function testMissingAndLegacyRecordsRemainReadable(): void
    {
        $flags = $this->createStub(FlagManager::class);
        $flags->method('getFlagData')->willReturn(null, null, ['old' => '2025-01-01'], ['event' => 1], '321');
        $storage = new StateStorage($flags);
        self::assertNull($storage->getLastSnapshot());
        self::assertSame([], $storage->getExposureWindows());
        self::assertSame(['event' => 1], $storage->getAlertState());
        self::assertSame(321, $storage->getLastSequence());
    }

    public function testSnapshotFromBeforeCoverageTrackingRemainsReadable(): void
    {
        $legacy = [
            'scanned_at' => '2025-01-02T03:04:05Z', 'overall_status' => 'MAINTENANCE_NEEDED',
            'environment' => [], 'feed' => [], 'findings' => [], 'posture_results' => [], 'errors' => [],
        ];
        $flags = $this->createStub(FlagManager::class);
        $flags->method('getFlagData')->willReturn($legacy, json_encode($legacy, JSON_THROW_ON_ERROR));
        $storage = new StateStorage($flags);
        foreach ([$storage->getLastSnapshot(), $storage->getLastSnapshot()] as $snapshot) {
            self::assertSame('2025-01-02T03:04:05Z', $snapshot->getScannedAt());
            self::assertSame('partial', $snapshot->getCoverage()['status']);
        }
    }

    public function testUnreadableStateCannotMasqueradeAsEmpty(): void
    {
        foreach (['{"private":', 'null', 'false', '{}', '[]', '', 42] as $raw) {
            $flags = $this->createStub(FlagManager::class);
            $flags->method('getFlagData')->willReturn($raw);
            try {
                (new StateStorage($flags))->getLastSnapshot();
                self::fail('Corrupted record accepted.');
            } catch (StateStorageException $error) {
                self::assertStringContainsString('decode', $error->getMessage());
                self::assertStringNotContainsString('private', $error->getMessage());
            }
        }
    }

    public function testEncodingFailureLogsOnlyTheCategoryAndFlag(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::once())->method('error')->with(
            '[LockSonar] State encode failed (locksonar_alert_state).', []
        );
        $flags = $this->createMock(FlagManager::class);
        $flags->expects(self::never())->method('saveFlag');
        $this->expectException(StateStorageException::class);
        (new StateStorage($flags, $logger))->saveAlertState(['private' => "invalid\xff"]);
    }

    public function testSequenceFailureCannotResetOrAdvanceTheHighWaterMarkSilently(): void
    {
        $flags = $this->createStub(FlagManager::class);
        $flags->method('getFlagData')->willReturn('broken', '20');
        $flags->method('saveFlag')->willReturn(false);
        $storage = new StateStorage($flags);
        try {
            $storage->getLastSequence();
            self::fail('Invalid sequence accepted.');
        } catch (StateStorageException $error) {
            self::assertStringContainsString('decode', $error->getMessage());
        }
        $this->expectException(StateStorageException::class);
        $storage->saveLastSequence(21);
    }

    public function testDriverErrorCannotEscapeIntoDiagnostics(): void
    {
        $flags = $this->createStub(FlagManager::class);
        $flags->method('saveFlag')->willThrowException(new \RuntimeException('private data'));
        try {
            (new StateStorage($flags))->saveExposureWindows([]);
            self::fail('Storage failure ignored.');
        } catch (StateStorageException $error) {
            self::assertNull($error->getPrevious());
            self::assertSame('State write failed (locksonar_exposure_windows).', $error->getMessage());
        }
    }
}
