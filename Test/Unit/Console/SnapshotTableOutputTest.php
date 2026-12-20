<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Console;

use Kadvora\LockSonar\Api\Data\EnvironmentProfile;
use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\ScanRunnerInterface;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Console\Command\ScanCommand;
use Kadvora\LockSonar\Console\Command\StatusCommand;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Output\BufferedOutput;
use Symfony\Component\Console\Tester\CommandTester;

final class SnapshotTableOutputTest extends TestCase
{
    public function testCommandsRenderSharedSnapshotDetailsAndTheirOwnFindingsColumns(): void
    {
        $snapshot = $this->populatedSnapshot();
        $expectedFindings = [
            'LockSonar Assessment' => $this->renderExpectedTable(
                ['ID', 'Severity', 'Status', 'Exploited', 'CVEs', 'Source', 'Title'],
                [
                    [
                        'finding-1', 'CRITICAL', 'ACTIVE_EXPOSURE', 'YES',
                        'CVE-2099-0001, CVE-2099-0002', 'branch-rule', 'First finding',
                    ],
                    ['finding-2', 'LOW', 'PATCHED', 'NO', '', 'code-fingerprint', 'Second finding'],
                ]
            ),
            'LockSonar Last Snapshot' => $this->renderExpectedTable(
                ['ID', 'Severity', 'Status', 'Exploited', 'Days Observed', 'CVEs', 'Title'],
                [
                    [
                        'finding-1', 'CRITICAL', 'ACTIVE_EXPOSURE', 'YES',
                        '0', 'CVE-2099-0001, CVE-2099-0002', 'First finding',
                    ],
                    ['finding-2', 'LOW', 'PATCHED', 'NO', '-', '', 'Second finding'],
                ]
            ),
        ];
        $details = implode("\n", [
            'Overall Status : CRITICAL_EXPOSURE',
            'Environment    : magento-open-source 2.4.9-p1 (branch 2.4.9, PHP 8.4.5)',
            'Patch adapter  : available',
            'Detected tools : vendor/tool-a, vendor/tool-b',
            'Threat Feed    : id=synthetic-feed seq=42 sig=VALID stale=YES',
            'Coverage       : partial',
            'Warning: Synthetic warning.',
            'Warning: Partial coverage — Synthetic coverage issue.',
            '',
            'Security Findings',
            '',
        ]);
        $timeline = "\nLocal observations\n" . $this->renderExpectedTable(
            ['ID', 'Published', 'First observed', 'Days observed'],
            [['finding-1', 'unknown', '2026-01-01T10:00:00Z', '0'], ['finding-2', 'unknown', 'unknown', 'unknown']]
        );
        $timeline .= "Comparison unavailable. A recent comparable assessment is required.\n";
        $posture = "\nDefensive Posture Checks (PCI-DSS 4.0)\n" . $this->renderExpectedTable(
            ['Check', 'Status', 'PCI Reference', 'Summary'],
            [['deploy_mode', 'PASS', 'PCI-DSS 4.0 Req 2.2.7', 'Synthetic check passed.']]
        );

        foreach ($this->commandTesters($snapshot) as $heading => $tester) {
            self::assertSame(Command::SUCCESS, $tester->execute([]));
            self::assertSame(
                "$heading (2026-01-01T10:00:00Z)\n" . $details . $expectedFindings[$heading] . $timeline . $posture,
                $tester->getDisplay(true)
            );
        }
    }

    public function testCommandsRenderFailedSnapshotWithEmptyFindingsAndPosture(): void
    {
        $snapshot = ScanSnapshot::failedAttempt(
            '2026-01-02T10:00:00Z',
            'Synthetic feed failure.',
            EnvironmentProfile::fromArray(['php_version' => '8.4.5']),
            FeedMetadata::fromArray([]),
            null
        );
        $details = implode("\n", [
            'Overall Status : MAINTENANCE_NEEDED',
            'Environment    : unknown unknown (branch unknown, PHP 8.4.5)',
            'Patch adapter  : not_checked',
            'Detected tools : none',
            'Threat Feed    : id=n/a seq=0 sig=INVALID stale=UNKNOWN',
            'Coverage       : partial',
            'Warning: Synthetic feed failure.',
            'Warning: Latest attempt failed at 2026-01-02T10:00:00Z',
            'Warning: Partial coverage — Threat feed unavailable. No assessment available.',
            '',
            'Security Findings',
            'No findings recorded in the available data.',
            'Comparison unavailable because the latest refresh failed.',
            '',
            'Defensive Posture Checks (PCI-DSS 4.0)',
            '',
        ]);
        $posture = $this->renderExpectedTable(['Check', 'Status', 'PCI Reference', 'Summary'], []);

        foreach ($this->commandTesters($snapshot) as $heading => $tester) {
            self::assertSame(Command::SUCCESS, $tester->execute(['--format' => ' TaBlE ']));
            self::assertSame("$heading (2026-01-02T10:00:00Z)\n" . $details . $posture, $tester->getDisplay(true));
        }
    }

    public function testBothCommandsIncludeAnExplicitNullComparisonWithoutABaseline(): void
    {
        $snapshot = $this->populatedSnapshot();
        $expected = json_encode($snapshot->toArray() + ['comparison' => null], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);

        foreach ($this->commandTesters($snapshot) as $tester) {
            self::assertSame(Command::SUCCESS, $tester->execute(['--format' => ' JSON ']));
            self::assertSame($expected . "\n", $tester->getDisplay(true));
        }
    }

    /** @return array<string, CommandTester> */
    private function commandTesters(ScanSnapshot $snapshot): array
    {
        $runner = $this->createStub(ScanRunnerInterface::class);
        $runner->method('run')->willReturn($snapshot);
        $storage = $this->createStub(StateStorageInterface::class);
        $storage->method('getLastSnapshot')->willReturn($snapshot);

        return [
            'LockSonar Assessment' => new CommandTester(new ScanCommand($runner)),
            'LockSonar Last Snapshot' => new CommandTester(new StatusCommand($storage)),
        ];
    }

    /**
     * @param list<string> $headers
     * @param list<list<string>> $rows
     */
    private function renderExpectedTable(array $headers, array $rows): string
    {
        $output = new BufferedOutput();
        $table = new Table($output);
        $table->setHeaders($headers)->setRows($rows)->render();

        return str_replace(PHP_EOL, "\n", $output->fetch());
    }

    private function populatedSnapshot(): ScanSnapshot
    {
        return ScanSnapshot::fromArray([
            'scanned_at' => '2026-01-01T10:00:00Z',
            'overall_status' => 'CRITICAL_EXPOSURE',
            'environment' => [
                'distribution' => 'magento-open-source',
                'distribution_version' => '2.4.9-p1',
                'branch' => '2.4.9',
                'php_version' => '8.4.5',
                'patch_status' => 'available',
                'patch_tools' => ['vendor/tool-a', 'vendor/tool-b'],
            ],
            'feed' => [
                'feed_id' => 'synthetic-feed',
                'sequence_number' => 42,
                'signature_valid' => true,
                'is_stale' => true,
            ],
            'coverage' => ['status' => 'partial', 'issues' => ['Synthetic coverage issue.']],
            'errors' => ['Synthetic warning.'],
            'findings' => [
                [
                    'id' => 'finding-1',
                    'severity' => 'CRITICAL',
                    'status' => 'ACTIVE_EXPOSURE',
                    'actively_exploited' => true,
                    'cves' => ['CVE-2099-0001', 'CVE-2099-0002'],
                    'detection_source' => 'branch-rule',
                    'first_observed_at' => '2026-01-01T10:00:00Z',
                    'exposure_days' => 0,
                    'title' => 'First finding',
                ],
                [
                    'id' => 'finding-2',
                    'severity' => 'LOW',
                    'status' => 'PATCHED',
                    'detection_source' => 'code-fingerprint',
                    'title' => 'Second finding',
                ],
            ],
            'posture_results' => [
                [
                    'check_id' => 'deploy_mode',
                    'status' => 'PASS',
                    'pci_reference' => 'PCI-DSS 4.0 Req 2.2.7',
                    'summary' => 'Synthetic check passed.',
                ],
            ],
        ]);
    }
}
