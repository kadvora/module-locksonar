<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Detector;

use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\FeedClientInterface;
use Kadvora\LockSonar\Api\NotificationDispatcherInterface;
use Kadvora\LockSonar\Api\PostureCheckInterface;
use Kadvora\LockSonar\Api\ScanRunnerInterface;
use Kadvora\LockSonar\Console\Command\ScanCommand;
use Kadvora\LockSonar\Console\Command\StatusCommand;
use Kadvora\LockSonar\Model\Detector\CodeFingerprintVerifier;
use Kadvora\LockSonar\Model\Detector\EnvironmentFingerprinter;
use Kadvora\LockSonar\Model\Detector\ExposureWindowTracker;
use Kadvora\LockSonar\Model\Detector\FallbackParser;
use Kadvora\LockSonar\Model\Detector\PatchStatusRunner;
use Kadvora\LockSonar\Model\Detector\ReachabilityEvaluator;
use Kadvora\LockSonar\Model\Detector\ScanOrchestrator;
use Kadvora\LockSonar\Model\Detector\SemverMatcher;
use Kadvora\LockSonar\Model\Detector\ThirdPartyScanner;
use Kadvora\LockSonar\Model\Feed\FeedFetchResult;
use Kadvora\LockSonar\Model\Feed\StateStorage;
use Kadvora\LockSonar\Model\Feed\StateStorageException;
use Kadvora\LockSonar\Model\Notifier\AlertDeduplicator;
use Kadvora\LockSonar\Model\Notifier\NotifierConfigProvider;
use Magento\Framework\Lock\LockManagerInterface;
use Kadvora\LockSonar\Model\Posture\PostureAuditorPool;
use Kadvora\LockSonar\Model\Report\ExecutiveReportGenerator;
use Kadvora\LockSonar\Model\Report\TechnicalBriefGenerator;
use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\FlagManager;
use Magento\Framework\Module\FullModuleList;
use Magento\Framework\Module\ModuleListInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Symfony\Component\Console\Tester\CommandTester;

final class ScanOrchestratorTest extends TestCase
{
    private string $root;
    private StateStorage $storage;
    private array $flags = [];
    private bool $throwOnFetch = false;
    private string $patchId = 'MC-1234';
    private array $extensions = [];
    private bool $stale = false;
    private bool $offline = false;
    private array $applied = ['MC-1234'];
    private array $missing = [];
    private ?bool $fingerprint = null;
    private array $fileRules = [];
    private int $dispatches = 0;
    private bool $adapterAvailable = true;
    private ?string $adapterError = null;
    private ?string $reject = null;
    private bool $changeLock = false;
    private bool $busy = false;
    private bool $failOnRead = false;
    private int $releases = 0;
    private array $checks = [
        'deploy_mode', 'admin_access_hardening', 'checkout_strict_csp',
        'env_file_hygiene', 'anonymous_rest_api', 'privileged_accounts_metadata',
    ];

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/ls_scan_' . bin2hex(random_bytes(6));
        mkdir($this->root . '/app/etc', 0700, true);
        mkdir($this->root . '/m2-hotfixes');
        $this->writeLock('2.4.9');
        $flags = $this->createStub(FlagManager::class);
        $flags->method('getFlagData')->willReturnCallback(fn ($key) => $this->failOnRead ? throw new \RuntimeException('Read failed') : ($this->flags[$key] ?? null));
        $flags->method('saveFlag')->willReturnCallback(function ($key, $data) {
            if ($key === $this->reject) {
                return false;
            }
            $this->flags[$key] = $data;
            return true;
        });
        $this->storage = new StateStorage($flags);
    }

    protected function tearDown(): void
    {
        foreach (['composer.lock', 'composer.json', 'app/etc/applied.patches.list', 'm2-hotfixes/MC-1234.patch'] as $name) {
            if (is_file($this->root . '/' . $name)) {
                unlink($this->root . '/' . $name);
            }
        }
        foreach (['/app/etc', '/app', '/m2-hotfixes', ''] as $dir) {
            rmdir($this->root . $dir);
        }
    }

    private function writeLock(string $version, array $extra = []): void
    {
        file_put_contents($this->root . '/composer.lock', json_encode(['packages' => [[
            'name' => 'magento/product-community-edition', 'version' => $version, 'extra' => $extra,
        ]]], JSON_THROW_ON_ERROR));
    }

    private function scan(string $status = 'PASS', bool $measured = true): ScanSnapshot
    {
        $dirs = $this->createStub(DirectoryList::class);
        $dirs->method('getRoot')->willReturn($this->root);
        $feed = $this->createStub(FeedClientInterface::class);
        $meta = new FeedMetadata('1', 'fixture', '2026-01-01', 1, !$this->offline, $this->stale, '2026-01-02');
        $payload = ['advisories' => [[
            'id' => 'CASE-1', 'severity' => 'CRITICAL', 'threat_intel' => ['actively_exploited' => true],
            'branch_rules' => [['branch' => '2.4.9', 'patch_identifiers' => [$this->patchId], 'file_fingerprints' => $this->fileRules]],
        ]]];
        $payload['third_party_advisories'] = $this->extensions;
        if ($this->reject === StateStorage::FLAG_LAST_SEQUENCE) {
            $feed->method('fetch')->willReturnCallback(fn () => $this->storage->saveLastSequence(3));
        } elseif ($this->changeLock) {
            $feed->method('fetch')->willReturnCallback(function () use ($payload, $meta) {
                $this->writeLock('2.4.8');
                return FeedFetchResult::success($payload, $meta);
            });
        } elseif ($this->throwOnFetch) {
            $feed->method('fetch')->willThrowException(new \RuntimeException('private diagnostic'));
        } else {
            $feed->method('fetch')->willReturn($this->offline
                ? FeedFetchResult::failure('Feed offline', $meta)
                : FeedFetchResult::success($payload, $meta));
        }
        $runner = $this->createStub(PatchStatusRunner::class);
        $runner->method('run')->willReturn([
            'available' => $this->adapterAvailable && $this->adapterError === null, 'applied' => $this->applied, 'missing' => $this->missing, 'error' => $this->adapterError,
        ]);
        $verifier = $this->createStub(CodeFingerprintVerifier::class);
        $verifier->method('verifyRuleFingerprints')->willReturn($this->fingerprint);
        $checks = [];
        foreach ($this->checks as $id) {
            $check = $this->createStub(PostureCheckInterface::class);
            $check->method('getCheckId')->willReturn($id);
            if ($id === 'privileged_accounts_metadata' && $this->reject === StateStorage::FLAG_PRIVILEGED_BASELINE) {
                $check->method('execute')->willReturnCallback(fn () => $this->storage->savePrivilegedBaseline([
                    'admin_count' => 1, 'wildcard_integration_count' => 0, 'updated_at' => '2026-01-02',
                ]));
                $checks[] = $check;
                continue;
            }
            $check->method('execute')->willReturn(new PostureResult(
                $id, $id, $id === 'privileged_accounts_metadata' ? $status : 'PASS', '', '', '',
                $id === 'privileged_accounts_metadata' ? ['measured' => $measured] : []
            ));
            $checks[] = $check;
        }
        $dispatcher = $this->createStub(NotificationDispatcherInterface::class);
        $dispatcher->method('dispatchSnapshot')->willReturnCallback(function () {
            if ($this->reject === StateStorage::FLAG_ALERT_STATE) {
                $this->storage->saveAlertState(['fixture' => 1]);
            }
            $this->dispatches++;
            return [];
        });
        $lock = $this->createStub(LockManagerInterface::class);
        $lock->method('lock')->willReturnCallback(fn ($name, $timeout) => !$this->busy && $timeout === 0);
        $lock->method('unlock')->willReturnCallback(function () {
            $this->releases++;
            return true;
        });
        $registrar = $this->createStub(\Magento\Framework\Component\ComponentRegistrarInterface::class);
        $registrar->method('getPaths')->willReturn([]);
        return (new ScanOrchestrator(
            $dirs, new EnvironmentFingerprinter($dirs), $feed, $runner, new FallbackParser($dirs), $verifier,
            new SemverMatcher(), new ThirdPartyScanner(
                $dirs, $registrar,
                new SemverMatcher(),
                new ReachabilityEvaluator($this->createStub(ModuleListInterface::class), $this->createStub(FullModuleList::class))
            ),
            new ReachabilityEvaluator($this->createStub(ModuleListInterface::class), $this->createStub(FullModuleList::class)),
            new ExposureWindowTracker(), new PostureAuditorPool($checks), $this->storage,
            new NullLogger(), $lock, $dispatcher
        ))->run();
    }

    public function testRepeatedReplacementDoesNotAcknowledgeOrReopenOriginalEvent(): void
    {
        $config = $this->createStub(NotifierConfigProvider::class);
        $config->method('getMinSeverity')->willReturn('CRITICAL');
        $config->method('isHeartbeatEnabled')->willReturn(false);
        $dedup = new AlertDeduplicator($this->storage, $config);
        $time = new \DateTimeImmutable('2026-01-02T00:00:00Z');
        $channels = ['email', 'telegram'];
        $this->applied = ['MC-5678'];
        $plan = $dedup->planDeliveries($this->scan(), $channels, $time);
        foreach ($plan as $channel => $event) {
            $dedup->beginAttempt($event, $channel, $time);
        }
        $dedup->acknowledgeAttempt($plan['email'], 'email', $time);
        $this->patchId = 'MC-5678';
        foreach ([10, 20] as $minutes) {
            $gap = $this->scan();
            self::assertSame('MAINTENANCE_NEEDED', $gap->getOverallStatus());
            self::assertSame([], $dedup->planDeliveries($gap, $channels, $time->modify("+$minutes minutes")));
        }
        $this->patchId = 'MC-1234';
        $back = $this->scan();
        self::assertSame('not_checked', $back->getComparison()['rows'][0]['change']);
        self::assertSame([], $dedup->planDeliveries($back, $channels, $time->modify('+30 minutes')));
        self::assertSame(['telegram' => 'security_alert'], $dedup->planDeliveries($back, $channels, $time->modify('+1 hour')));
    }

    private function extensionAssessment(?string $range, string $version = '1.5.0'): ScanSnapshot
    {
        $this->extensions = $range === null ? [] : [[
            'id' => 'CASE-1', 'composer_package' => 'vendor/module',
            'vulnerable_version_range' => $range, 'severity' => 'CRITICAL',
        ]];
        file_put_contents($this->root . '/composer.lock', json_encode(['packages' => [
            ['name' => 'magento/product-community-edition', 'version' => '2.4.9'],
            ['name' => 'vendor/module', 'version' => $version],
        ]], JSON_THROW_ON_ERROR));
        return $this->scan();
    }

    public function testPlatformRequirementWithoutCatalogTargetRemainsCritical(): void
    {
        $this->extensions = [[
            'id' => 'LIB-1', 'composer_package' => 'vendor/library',
            'vulnerable_version_range' => '<=3.0.59', 'fixed_version' => null, 'severity' => 'CRITICAL',
        ]];
        file_put_contents($this->root . '/composer.lock', json_encode(['packages' => [
            ['name' => 'magento/product-community-edition', 'version' => '2.4.9', 'require' => ['vendor/library' => '^3.0']],
            ['name' => 'vendor/library', 'version' => '3.0.59'],
        ]], JSON_THROW_ON_ERROR));
        $this->scan();
        $saved = $this->storage->getLastSnapshot();
        self::assertSame('CRITICAL_EXPOSURE', $saved->getOverallStatus());
        self::assertNull($saved->getFindings()[0]->getFixedVersion());
        foreach ([(new TechnicalBriefGenerator())->generateMarkdown($saved),
            (new ExecutiveReportGenerator())->generateHtml($saved)] as $report) {
            self::assertStringContainsString('Required by the platform', $report);
            self::assertStringContainsString('No fixed version listed', $report);
        }
        self::assertFalse($this->extensionAssessment('<2')->getFindings()[0]->isPlatformRequirement());
    }

    public function testRepeatedReplacementNeedsOriginalEvidenceInAllLocalOutputs(): void
    {
        foreach (['<1', null] as $intermediate) {
            $this->flags = [];
            $this->extensionAssessment('<2');
            $this->extensionAssessment($intermediate);
            $gap = $this->extensionAssessment('<1');
            self::assertSame('partial', $gap->getCoverage()['status']);
            self::assertCount(1, $gap->getUnobserved());
            self::assertSame(1, substr_count(implode(' ', $gap->getWarnings()), 'Earlier findings'));
            self::assertContains(ScanSnapshot::PENDING_EVIDENCE, $gap->getWarnings(false));
            $cli = new CommandTester(new StatusCommand($this->storage));
            $brief = new TechnicalBriefGenerator();
            $outputs = [$brief->generateJson($gap), $brief->generateMarkdown($gap),
                (new ExecutiveReportGenerator())->generateHtml($gap)];
            foreach ([[], ['--format' => 'json']] as $args) {
                self::assertSame(0, $cli->execute($args));
                $outputs[] = $cli->getDisplay();
            }
            foreach ($outputs as $output) {
                self::assertStringContainsString('MAINTENANCE_NEEDED', str_replace(' ', '_', $output));
                self::assertStringNotContainsString('PROTECTED', $output);
                self::assertStringNotContainsString('_unobserved', $output);
            }
            self::assertSame([], $this->extensionAssessment('<2', '2.1.0')->getUnobserved());
        }
    }

    public function testRepeatedReplacementControlReallyUpdatedVersion(): void
    {
        $this->extensionAssessment('<2');
        $fixed = $this->extensionAssessment('<2', '2.1.0');
        self::assertSame('verified_absent', $fixed->getComparison()['rows'][0]['change']);
        self::assertSame('PROTECTED', $fixed->getOverallStatus());
        self::assertSame('new', $this->extensionAssessment('<2')->getComparison()['rows'][0]['change']);
    }

    public function testSharedIdentifierKeepsEachObservationAndReceiptSeparate(): void
    {
        foreach (['third_party', 'core'] as $missing) {
            $this->flags = [];
            $this->applied = [];
            $both = $this->extensionAssessment('<2');
            $config = $this->createStub(NotifierConfigProvider::class);
            $config->method('getMinSeverity')->willReturn('CRITICAL');
            $config->method('isHeartbeatEnabled')->willReturn(false);
            $dedup = new AlertDeduplicator($this->storage, $config);
            $now = new \DateTimeImmutable();
            $dedup->planDeliveries($both, ['email'], $now);
            $dedup->beginAttempt('security_alert', 'email', $now);
            $dedup->acknowledgeAttempt('security_alert', 'email', $now);
            self::assertCount(2, $both->getExposureWindows());
            self::assertCount(2, $this->storage->getAlertState()['seen_exploited_map']);
            if ($missing === 'core') {
                $this->patchId = 'MC-5678';
                $this->applied = ['MC-5678'];
            }
            for ($i = 0; $i < 2; $i++) {
                $partial = $this->extensionAssessment($missing === 'core' ? '<2' : null);
                self::assertSame([$missing], array_column($partial->getUnobserved(), 'domain'));
                self::assertSame('partial', $partial->getCoverage()['status']);
                self::assertSame([], $dedup->planDeliveries($partial, ['email'], $now));
            }
            $this->patchId = 'MC-1234';
            $again = $this->extensionAssessment('<2');
            foreach ($again->getFindings() as $finding) {
                self::assertSame($missing === ($finding->getTargetType() === 'third_party' ? 'third_party' : 'core'),
                    $finding->hasObservationGap());
            }
            self::assertSame([], $dedup->planDeliveries($again, ['email'], $now));
        }
    }

    public function testSharedIdentifierExpiresIndependentlyAndOrderIsIrrelevant(): void
    {
        $this->applied = [];
        $previous = $this->extensionAssessment('<2')->toStorageArray();
        $previous['findings'] = array_reverse($previous['findings']);
        $this->flags[StateStorage::FLAG_LAST_SNAPSHOT] = json_encode($previous, JSON_THROW_ON_ERROR);
        $this->patchId = 'MC-5678';
        $this->applied = ['MC-5678'];
        $gaps = $this->extensionAssessment(null)->toStorageArray();
        self::assertCount(2, $gaps['_unobserved']);
        $gaps['_unobserved']['core:CASE-1']['last'] = gmdate('c', time() - 30 * 86400);
        $this->flags[StateStorage::FLAG_LAST_SNAPSHOT] = json_encode($gaps, JSON_THROW_ON_ERROR);
        self::assertSame(['third_party:CASE-1'], array_keys($this->scan()->getUnobserved()));
        self::assertSame([], $this->extensionAssessment('<2', '2.1.0')->getUnobserved());
    }

    public function testTwoRehearsalCyclesKeepUnverifiedChangesInValidation(): void
    {
        $cases = ['replacement', 'removed', 'offline', 'inventory', 'version'];
        $brief = new TechnicalBriefGenerator();
        $executive = new ExecutiveReportGenerator();
        foreach ([['<2', '1.5.0', $cases], ['<3', '2.5.0', array_reverse($cases)]] as [$range, $version, $order]) {
            foreach ($order as $case) {
                $this->flags = [];
                $this->extensionAssessment($range, $version);
                $this->offline = $case === 'offline';
                if ($case === 'inventory') {
                    file_put_contents($this->root . '/composer.lock', '');
                }
                $verified = $case === 'version';
                $expected = $verified ? 'Routine' : 'Validation';
                for ($i = 0; $i < ($case === 'replacement' ? 3 : 1); $i++) {
                    $assessment = match ($case) {
                        'replacement' => $this->extensionAssessment('<1', $version),
                        'removed' => $this->extensionAssessment(null, $version),
                        'version' => $this->extensionAssessment($range, '3.1.0'),
                        default => $this->scan(),
                    };
                    $json = json_decode($brief->generateJson($assessment), true, flags: JSON_THROW_ON_ERROR);
                    self::assertSame($verified, $assessment->getOverallStatus() === 'PROTECTED', $case);
                    $change = $assessment->getComparison()['rows'][0]['change'] ?? null;
                    self::assertSame($verified, $change === 'verified_absent', $case);
                    self::assertContains($expected, array_column($json['follow_up_tasks'], 'priority'));
                    self::assertStringContainsString('**' . $expected . '**', $brief->generateMarkdown($assessment));
                    self::assertStringContainsString('<strong>' . $expected . '</strong>', $executive->generateHtml($assessment));
                }
                $this->offline = false;
            }
        }
    }

    public function testRestoredObservationDistinguishesCurrentStatusFromUnverifiedChange(): void
    {
        $this->extensionAssessment('<2');
        $this->extensionAssessment(null);
        $back = $this->extensionAssessment('<2');
        $cli = new CommandTester(new StatusCommand($this->storage));
        self::assertSame(0, $cli->execute([]));
        foreach ([$cli->getDisplay(), (new TechnicalBriefGenerator())->generateMarkdown($back),
            (new ExecutiveReportGenerator())->generateHtml($back)] as $text) {
            self::assertStringContainsString('the change could not be verified', $text);
        }
        self::assertSame('ACTIVE_EXPOSURE', $back->getComparison()['rows'][0]['status']);
    }

    public function testLegacyPendingWithoutEvidenceCannotBeClearedByMatchingIdAlone(): void
    {
        $this->extensionAssessment('<2');
        $raw = $this->extensionAssessment(null)->toStorageArray();
        $raw['_unobserved'] = ['CASE-1' => ['domain' => 'third_party', 'first' => null]];
        $this->flags[StateStorage::FLAG_LAST_SNAPSHOT] = json_encode($raw, JSON_THROW_ON_ERROR);
        self::assertSame('partial', $this->extensionAssessment('<2', '2.1.0')->getCoverage()['status']);
        $restored = $this->extensionAssessment('<2');
        self::assertSame('not_checked', $restored->getComparison()['rows'][0]['change']);
        self::assertNull($restored->getFindings()[0]->getExposureDays());
    }

    public function testDurationRequiresEquivalentRuleAndScope(): void
    {
        foreach (['same', 'rule', 'scope', 'installation'] as $change) {
            $this->flags = [];
            $this->extensionAssessment('<2');
            $data = json_decode($this->flags[StateStorage::FLAG_LAST_SNAPSHOT], true);
            $first = gmdate('c', time() - 5 * 86400);
            $data['scanned_at'] = $data['findings'][0]['first_observed_at'] = $first;
            if (in_array($change, ['scope', 'installation'], true)) {
                $data['_context'][$change] = str_repeat('f', 64);
            }
            $this->flags[StateStorage::FLAG_LAST_SNAPSHOT] = json_encode($data, JSON_THROW_ON_ERROR);
            $next = $this->extensionAssessment($change === 'rule' ? '<3' : '<2');
            $row = $next->getFindings()[0];
            self::assertSame(match ($change) {
                'same' => 5, 'installation' => 0, default => null,
            }, $row->getExposureDays(), $change);
            self::assertSame($change !== 'installation', $row->getFirstExposedAt() === $first);
            if ($row->hasObservationGap()) {
                self::assertStringContainsStringIgnoringCase('observation gap', (new ExecutiveReportGenerator())->generateHtml($next));
                self::assertStringContainsStringIgnoringCase('observation gap', (new TechnicalBriefGenerator())->generateMarkdown($next));
            }
        }
    }

    public function testTwoAssessmentsCompareEvidenceAndKeepFailuresSeparate(): void
    {
        $this->applied = [];
        $first = $this->scan();
        self::assertNull($first->getComparison());
        $this->missing = ['MC-1234'];
        $next = $this->scan();
        $row = $next->getComparison()['rows'][0];
        self::assertSame('present', $row['change']);
        self::assertSame('branch-rule', $row['previous_source']);
        self::assertSame('patch-missing', $row['source']);
        self::assertSame($next->getComparison(), $this->storage->getLastSnapshot()->getComparison());
        self::assertArrayNotHasKey('_context', $next->toArray());
        self::assertArrayNotHasKey('comparison', $next->toArray());
        $this->offline = true;
        self::assertNull($this->scan()->getComparison());
        self::assertNull($this->storage->getLastSnapshot()->getComparison());
        $this->offline = false;
        $this->missing = [];
        $this->applied = ['MC-1234'];
        $absent = $this->scan()->getComparison()['rows'][0];
        self::assertSame('verified_absent', $absent['change']);
        self::assertSame('patch-missing', $absent['previous_source']);
        self::assertSame('patch-status', $absent['source']);
        self::assertNull($absent['status']);
        $this->applied = [];
        self::assertSame('new', $this->scan()->getComparison()['rows'][0]['change']);
    }

    public function testAdapterUpgradeKeepsActiveObservationsAndAcceptsOnlyProvenFixes(): void
    {
        $this->adapterAvailable = false;
        $first = $this->scan();
        $this->adapterAvailable = true;
        $this->applied = [];
        $active = $this->scan();
        self::assertSame('present', $active->getComparison()['rows'][0]['change']);
        self::assertSame(0, $active->getFindings()[0]->getExposureDays());
        self::assertSame($first->getFindings()[0]->getFirstExposedAt(), $active->getFindings()[0]->getFirstExposedAt());

        $this->adapterAvailable = false;
        self::assertSame('not_checked', $this->scan()->getComparison()['rows'][0]['change']);
        $this->adapterAvailable = true;
        $this->applied = ['MC-1234'];
        $fixed = $this->scan();
        self::assertSame('verified_absent', $fixed->getComparison()['rows'][0]['change']);
        self::assertSame('patch-status', $fixed->getComparison()['rows'][0]['source']);
        self::assertSame([], $fixed->getUnobserved());
    }

    public function testAdapterUpgradePreservesConclusiveFileEvidence(): void
    {
        $this->adapterAvailable = false;
        $this->fingerprint = false;
        $this->scan();
        $this->adapterAvailable = true;
        $current = $this->scan();
        self::assertSame('present', $current->getComparison()['rows'][0]['change']);
        self::assertSame('code-fingerprint', $current->getComparison()['rows'][0]['source']);
        self::assertFalse($current->getFindings()[0]->hasObservationGap());
    }

    public function testAdapterUpgradeCanResolveOldPendingEvidenceWithoutChangingRules(): void
    {
        $this->adapterAvailable = false;
        $this->scan();
        $this->writeLock('2.4.9', ['patches_applied' => ['MC-1234' => 'fixture']]);
        self::assertNotEmpty($this->scan()->getUnobserved());
        $this->adapterAvailable = true;
        $this->patchId = 'MC-9999';
        $this->applied = ['MC-9999'];
        self::assertNotEmpty($this->scan()->getUnobserved());
        $this->patchId = 'MC-1234';
        $this->applied = ['MC-1234'];
        self::assertSame([], $this->scan()->getUnobserved());
    }

    public function testHeartbeatRequiresCronEvenForRetriesAndSkipsRecentlyNotifiedChannels(): void
    {
        $config = $this->createStub(NotifierConfigProvider::class);
        $config->method('getMinSeverity')->willReturn('CRITICAL');
        $config->method('isHeartbeatEnabled')->willReturn(true);
        $dedup = new AlertDeduplicator($this->storage, $config);
        $now = new \DateTimeImmutable('2026-01-01T00:00:00Z');
        $this->applied = [];
        $snapshot = $this->scan();
        $channels = ['email', 'telegram'];
        self::assertSame(['email' => 'security_alert'], $dedup->planDeliveries($snapshot, ['email'], $now, false));
        $dedup->beginAttempt('security_alert', 'email', $now);
        $dedup->acknowledgeAttempt('security_alert', 'email', $now);
        $later = $now->modify('+43 seconds');
        self::assertSame([], $dedup->planDeliveries($snapshot, $channels, $later, false));
        self::assertArrayNotHasKey('last_heartbeat_at', $this->storage->getAlertState());
        self::assertSame([], $dedup->planDeliveries($snapshot, ['email'], $later, true));
        $heartbeat = ['telegram' => 'cron_heartbeat'];
        self::assertSame($heartbeat, $dedup->planDeliveries($snapshot, $channels, $later, true));
        $dedup->beginAttempt('cron_heartbeat', 'telegram', $later);
        self::assertSame([], $dedup->planDeliveries($snapshot, $channels, $later->modify('+1 hour'), false));
        self::assertSame($heartbeat, $dedup->planDeliveries($snapshot, $channels, $later->modify('+1 hour'), true));
        self::assertSame(['email' => 'cron_heartbeat'], $dedup->planDeliveries($snapshot, ['email'], $later->modify('+7 days'), true));
    }

    public function testRuleChangeAndLossOfCoverageCannotProveAbsence(): void
    {
        $this->applied = [];
        $this->scan();
        $this->fingerprint = true;
        $this->patchId = 'OTHER';
        $changed = $this->scan();
        self::assertSame('not_checked', $changed->getComparison()['rows'][0]['change']);
        self::assertSame('MAINTENANCE_NEEDED', $changed->getOverallStatus());
        $this->fingerprint = false;
        self::assertTrue($this->scan()->getFindings()[0]->hasObservationGap());
        $this->stale = true;
        $this->fingerprint = true;
        self::assertSame('not_checked', $this->scan()->getComparison()['rows'][0]['change']);
        $this->stale = false;
        $this->fingerprint = false;
        $recovered = $this->scan();
        self::assertSame('not_checked', $recovered->getComparison()['rows'][0]['change']);
        self::assertTrue($recovered->getFindings()[0]->hasObservationGap());
        $this->fingerprint = true;
        self::assertSame('verified_absent', $this->scan()->getComparison()['rows'][0]['change']);
    }

    public function testNoComparisonAcrossBranchOrLegacyOrExpiredBaseline(): void
    {
        $this->applied = [];
        $old = $this->scan();
        $this->storage->saveLastSnapshot(ScanSnapshot::fromArray($old->toArray()));
        self::assertNull($this->scan()->getComparison());
        $this->writeLock('2.4.8');
        self::assertNull($this->scan()->getComparison());
        $data = json_decode($this->flags[StateStorage::FLAG_LAST_SNAPSHOT], true);
        $data['scanned_at'] = gmdate('c', time() - 30 * 86400);
        $this->flags[StateStorage::FLAG_LAST_SNAPSHOT] = json_encode($data, JSON_THROW_ON_ERROR);
        self::assertNull($this->scan()->getComparison());
    }

    public function testLocalStatusIncludesComparisonAndTimelineWithoutPrivateEvidence(): void
    {
        $this->applied = [];
        $this->scan();
        $this->scan();
        $cli = new CommandTester(new StatusCommand($this->storage));
        self::assertSame(0, $cli->execute(['--format' => 'json']));
        $json = json_decode($cli->getDisplay(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('present', $json['comparison']['rows'][0]['change']);
        self::assertArrayNotHasKey('_context', $json);
        self::assertSame(0, $cli->execute([]));
        self::assertStringContainsString('present', $cli->getDisplay());
        self::assertStringContainsString('First observed', $cli->getDisplay());
        self::assertStringContainsString('Published', $cli->getDisplay());
    }

    public function testManualAndScheduledPurgeAreBoundedAndRespectScanLock(): void
    {
        $lock = $this->createStub(LockManagerInterface::class);
        $lock->method('lock')->willReturnCallback(fn ($key) => $key === 'locksonar_scan' && !$this->busy);
        $lock->method('unlock')->willReturn(true);
        $purger = new \Kadvora\LockSonar\Cron\HistoryPurger($this->storage, $lock);
        $cli = new CommandTester(new \Kadvora\LockSonar\Console\Command\ClearHistoryCommand($purger));
        $this->applied = [];
        $this->scan();
        $current = $this->scan();
        $purger->execute();
        self::assertNotNull($this->storage->getLastSnapshot()->getComparison());
        $this->busy = true;
        self::assertSame(1, $cli->execute([]));
        self::assertNotNull($this->storage->getLastSnapshot()->getComparison());
        $this->busy = false;
        self::assertSame(0, $cli->execute([]));
        self::assertNull($this->storage->getLastSnapshot()->getComparison());
        self::assertSame($current->toArray(), $this->storage->getLastSnapshot()->toArray());
        self::assertSame(0, $cli->execute([]));
        $this->scan();
        $data = json_decode($this->flags[StateStorage::FLAG_LAST_SNAPSHOT], true);
        $data['_comparison']['previous_at'] = gmdate('c', time() - 30 * 86400);
        $this->flags[StateStorage::FLAG_LAST_SNAPSHOT] = json_encode($data, JSON_THROW_ON_ERROR);
        self::assertNull($this->storage->getLastSnapshot()->getComparison());
        $purger->execute();
        self::assertStringNotContainsString('_comparison', $this->flags[StateStorage::FLAG_LAST_SNAPSHOT]);
        self::assertSame(3, $this->dispatches);
    }

    public function testDroppingExtensionRecordIsNotAnOutOfRangeVersion(): void
    {
        $records = [['id' => 'VENDOR-1', 'composer_package' => 'vendor/module', 'vulnerable_version_range' => '<2']];
        $this->extensions = $records;
        $write = function (string $version): void {
            file_put_contents($this->root . '/composer.lock', json_encode(['packages' => [
                ['name' => 'magento/product-community-edition', 'version' => '2.4.9'],
                ['name' => 'vendor/module', 'version' => $version],
            ]], JSON_THROW_ON_ERROR));
        };
        $write('1.0.0');
        $this->scan();
        $this->extensions = [];
        $lost = $this->scan();
        self::assertSame('not_checked', $lost->getComparison()['rows'][0]['change']);
        self::assertSame('MAINTENANCE_NEEDED', $lost->getOverallStatus());
        $gap = $this->scan();
        self::assertSame('partial', $gap->getCoverage()['status']);
        self::assertNull($gap->getComparison(), 'Two missing observations cannot imply zero unchecked findings.');
        $this->extensions = $records;
        $again = $this->scan();
        self::assertSame('not_checked', $again->getComparison()['rows'][0]['change']);
        self::assertTrue($again->getFindings()[0]->hasObservationGap());
        $write('2.1.0');
        $row = $this->scan()->getComparison()['rows'][0];
        self::assertSame('verified_absent', $row['change']);
        self::assertSame('version-outside-range', $row['source']);
        self::assertSame('third_party', $row['domain']);
    }

    public function testOversizedComparisonExplainsMissingRowsWithoutLosingCurrentAssessment(): void
    {
        $this->extensions = array_map(static fn (int $id): array => [
            'id' => 'VENDOR-' . $id, 'composer_package' => 'vendor/module', 'vulnerable_version_range' => '<2',
        ], range(1, 1000));
        file_put_contents($this->root . '/composer.lock', json_encode(['packages' => [
            ['name' => 'magento/product-community-edition', 'version' => '2.4.9'],
            ['name' => 'vendor/module', 'version' => '1.0.0'],
        ]], JSON_THROW_ON_ERROR));
        $this->scan();
        $this->scan();
        $saved = $this->storage->getLastSnapshot();
        self::assertNull($saved->getComparison());
        self::assertCount(1000, $saved->getFindings());
        $brief = new TechnicalBriefGenerator();
        $cli = new CommandTester(new StatusCommand($this->storage));
        self::assertSame(0, $cli->execute([]));
        foreach ([$brief->generateJson($saved), $brief->generateMarkdown($saved),
            (new ExecutiveReportGenerator())->generateHtml($saved), $cli->getDisplay()] as $output) {
            self::assertStringContainsString('128 KiB', $output);
            self::assertStringNotContainsString('recent comparable assessment', $output);
        }
        $runner = $this->createStub(ScanRunnerInterface::class);
        $runner->method('run')->willReturn($saved);
        foreach ([$cli, new CommandTester(new ScanCommand($runner))] as $command) {
            self::assertSame(0, $command->execute(['--format' => 'json']));
            $json = json_decode($command->getDisplay(), true, 512, JSON_THROW_ON_ERROR);
            self::assertNull($json['comparison']);
            self::assertSame('size_limit', $json['comparison_unavailable_reason']);
        }
        self::assertArrayNotHasKey('_comparison', $saved->toStorageArray());
        $expired = $saved->toStorageArray();
        $expired['_context']['oversized_previous_at'] = gmdate('c', time() - 30 * 86400);
        self::assertFalse(ScanSnapshot::fromArray($expired)->hasOversizedComparison());
        $this->offline = true;
        self::assertFalse($this->scan()->hasOversizedComparison());
        $this->offline = false;
        self::assertTrue($this->scan()->hasOversizedComparison());
        $this->storage->purgeComparison(true);
        self::assertFalse($this->storage->getLastSnapshot()->hasOversizedComparison());
        self::assertCount(1000, $this->storage->getLastSnapshot()->getFindings());
    }

    public function testHistoryRejectsFutureMalformedAndOversizedDataAtTheBoundary(): void
    {
        $now = 1800000000;
        $window = \Kadvora\LockSonar\Api\Data\ComparisonWindow::class;
        self::assertTrue($window::isCurrent(gmdate('c', $now - 30 * 86400 + 1), $now));
        self::assertFalse($window::isCurrent(gmdate('c', $now - 30 * 86400), $now));
        self::assertFalse($window::isCurrent(gmdate('c', $now + 1), $now));
        self::assertFalse($window::isCurrent('yesterday', $now));
        $this->applied = [];
        $this->scan();
        $summary = $this->scan()->getComparison();
        self::assertTrue($window::accepts($summary));
        $summary['rows'][0]['id'] = '';
        $summary['rows'][0]['id'] = str_repeat('X', 131072 - strlen(json_encode($summary, JSON_THROW_ON_ERROR)));
        self::assertTrue($window::accepts($summary));
        $summary['rows'][0]['id'] .= 'X';
        self::assertFalse($window::accepts($summary));
        $summary['rows'][0]['id'] = 'CASE-1';
        $invalid = $summary;
        $invalid['rows'][0]['change'] = 'verified_absent';
        $invalid['rows'][0]['status'] = null;
        $invalid['rows'][0]['source'] = null;
        self::assertFalse($window::accepts($invalid));
        $summary['rows'][0]['private_field'] = 'unused';
        self::assertFalse($window::accepts($summary));
    }

    public function testMissingObservationsExpireWithoutRollingTheirTimestampForward(): void
    {
        $this->applied = [];
        $this->scan();
        $this->stale = true;
        $this->applied = ['MC-1234'];
        $this->scan();
        $data = json_decode($this->flags[StateStorage::FLAG_LAST_SNAPSHOT], true);
        $data['_unobserved']['core:CASE-1']['last'] = gmdate('c', time() - 29 * 86400);
        $this->flags[StateStorage::FLAG_LAST_SNAPSHOT] = json_encode($data, JSON_THROW_ON_ERROR);
        self::assertSame($data['_unobserved'], $this->scan()->getUnobserved());
        $data['_unobserved']['core:CASE-1']['last'] = gmdate('c', time() - 30 * 86400);
        $this->flags[StateStorage::FLAG_LAST_SNAPSHOT] = json_encode($data, JSON_THROW_ON_ERROR);
        self::assertSame([], $this->storage->getLastSnapshot()->getUnobserved());
        $this->storage->purgeComparison(false);
        self::assertSame([], json_decode($this->flags[StateStorage::FLAG_LAST_SNAPSHOT], true)['_unobserved']);
    }

    public function testNumericObjectIsNotAProductionPackageList(): void
    {
        foreach (['[]', '{}', '{"0":{"name":"magento/product-community-edition","version":"2.4.9"}}'] as $value) {
            file_put_contents($this->root . '/composer.lock', '{"packages":' . $value . '}');
            $this->assertPartial($this->scan(), 'inventory');
        }
    }

    public function testLegacyFailedAttemptHasNoAssessmentOnFirstRead(): void
    {
        $this->offline = true;
        $legacy = $this->scan()->toArray();
        unset($legacy['coverage'], $legacy['failed_attempt_at'], $legacy['retained_status']);
        foreach ([null, 'Offline'] as $error) {
            $legacy['feed']['error'] = $error;
            $this->flags[StateStorage::FLAG_LAST_SNAPSHOT] = json_encode($legacy, JSON_THROW_ON_ERROR);
            $read = $this->storage->getLastSnapshot();
            self::assertFalse($read->hasAssessment());
            self::assertSame($legacy['scanned_at'], $read->getFailedAttemptAt());
            self::assertStringContainsString('Unknown', (new ExecutiveReportGenerator())->generateHtml($read));
            $brief = (new TechnicalBriefGenerator())->generateMarkdown($read);
            self::assertStringContainsString('No assessment available', $brief);
            self::assertStringNotContainsString('Active Exposures: **0**', $brief);
            $cli = new CommandTester(new StatusCommand($this->storage));
            self::assertSame(0, $cli->execute([]));
            self::assertStringContainsString('No assessment available', $cli->getDisplay());
            self::assertSame(0, $cli->execute(['--format' => 'json']));
            self::assertSame($legacy['scanned_at'], json_decode($cli->getDisplay(), true)['failed_attempt_at']);
        }
    }

    public function testObservationSurvivesInventoryGapAndNeverInventsContinuousDays(): void
    {
        $this->applied = [];
        $this->scan();
        $saved = json_decode($this->flags[StateStorage::FLAG_LAST_SNAPSHOT], true);
        $first = '2025-01-02T03:04:05+00:00';
        $saved['findings'][0]['first_observed_at'] = $first;
        $this->flags[StateStorage::FLAG_LAST_SNAPSHOT] = json_encode($saved, JSON_THROW_ON_ERROR);
        file_put_contents($this->root . '/composer.lock', '');
        $gap = $this->scan();
        self::assertSame([], $gap->getFindings());
        self::assertSame(['CASE-1' => $first], $this->storage->getExposureWindows());
        self::assertStringNotContainsString('CASE-1', json_encode($gap->toArray(), JSON_THROW_ON_ERROR));
        $this->offline = true;
        $this->scan();
        $this->offline = false;
        $this->writeLock('2.4.9');
        for ($i = 0; $i < 2; $i++) {
            $this->scan();
            $read = $this->storage->getLastSnapshot();
            self::assertSame($first, $read->getFindings()[0]->getFirstExposedAt());
            self::assertNull($read->getFindings()[0]->getExposureDays());
            self::assertSame('complete', $read->getCoverage()['status']);
            self::assertStringContainsStringIgnoringCase('observation gap', (new TechnicalBriefGenerator())->generateMarkdown($read));
            self::assertStringContainsStringIgnoringCase('observation gap', (new ExecutiveReportGenerator())->generateHtml($read));
        }
        // A missing posture check does not invalidate affirmative patch evidence.
        array_pop($this->checks);
        $this->applied = ['MC-1234'];
        $this->scan();
        self::assertSame([], $this->storage->getExposureWindows());
        $this->applied = [];
        $again = $this->scan()->getFindings()[0];
        self::assertNotSame($first, $again->getFirstExposedAt());
        self::assertSame(0, $again->getExposureDays());
    }

    public function testSeparateWindowWriteCannotSilentlyOverrideCommittedState(): void
    {
        $this->applied = [];
        $first = $this->scan()->getFindings()[0]->getFirstExposedAt();
        try {
            $this->storage->saveExposureWindows([]);
            self::fail('Separate write reported as successful.');
        } catch (StateStorageException) {
            self::assertSame(['CASE-1' => $first], $this->storage->getExposureWindows());
            self::assertArrayNotHasKey(StateStorage::FLAG_EXPOSURE_WINDOWS, $this->flags);
        }
    }

    public function testFailedAssessmentWriteCannotCommitItsObservations(): void
    {
        $this->applied = [];
        $first = $this->scan()->getFindings()[0]->getFirstExposedAt();
        $this->applied = ['MC-1234'];
        $this->reject = StateStorage::FLAG_LAST_SNAPSHOT;
        try {
            $this->scan();
            self::fail('Expected rejected snapshot');
        } catch (StateStorageException) {
            self::assertCount(1, $this->storage->getLastSnapshot()->getFindings());
            self::assertSame(['CASE-1' => $first], $this->storage->getExposureWindows());
        }
        $this->reject = null;
        $this->scan();
        self::assertSame([], $this->storage->getExposureWindows());
    }

    public function testInventoryGapDoesNotResetChannelReceiptsOrTheirExpiry(): void
    {
        $config = $this->createStub(NotifierConfigProvider::class);
        $config->method('getMinSeverity')->willReturn('CRITICAL');
        $config->method('isHeartbeatEnabled')->willReturn(false);
        $dedup = new AlertDeduplicator($this->storage, $config);
        $now = new \DateTimeImmutable('2026-01-01T00:00:00Z');
        $channels = ['email', 'telegram'];
        $this->applied = [];
        $plan = $dedup->planDeliveries($this->scan(), $channels, $now);
        self::assertSame($channels, array_keys($plan));
        foreach ($plan as $channel => $event) {
            $dedup->beginAttempt($event, $channel, $now);
        }
        $dedup->acknowledgeAttempt($plan['email'], 'email', $now);
        file_put_contents($this->root . '/composer.lock', '');
        self::assertSame([], $dedup->planDeliveries($this->scan(), $channels, $now->modify('+10 minutes')));
        $this->writeLock('2.4.9');
        $restored = $this->scan();
        self::assertSame([], $dedup->planDeliveries($restored, $channels, $now->modify('+20 minutes')));
        self::assertSame(['telegram' => 'security_alert'], $dedup->planDeliveries($restored, $channels, $now->modify('+1 hour')));
        self::assertSame([], $dedup->planDeliveries($restored, $channels, $now->modify('+7 days')));
        $this->applied = ['MC-1234'];
        self::assertSame([], $dedup->planDeliveries($this->scan(), $channels, $now->modify('+8 days')));
        $this->applied = [];
        self::assertSame($plan, $dedup->planDeliveries($this->scan(), $channels, $now->modify('+9 days')));
    }

    public function testLongGapCannotReviveAnExpiredAlertOrRepeatAcknowledgedHeartbeat(): void
    {
        $config = $this->createStub(NotifierConfigProvider::class);
        $config->method('getMinSeverity')->willReturn('CRITICAL');
        $config->method('isHeartbeatEnabled')->willReturn(true);
        $dedup = new AlertDeduplicator($this->storage, $config);
        $now = new \DateTimeImmutable('2026-01-01T00:00:00Z');
        $channels = ['email', 'telegram'];
        $this->applied = [];
        foreach ($dedup->planDeliveries($this->scan(), $channels, $now) as $channel => $event) {
            $dedup->beginAttempt($event, $channel, $now);
        }
        file_put_contents($this->root . '/composer.lock', '');
        $gap = $this->scan();
        $later = $now->modify('+10 minutes');
        $heartbeat = ['email' => 'cron_heartbeat', 'telegram' => 'cron_heartbeat'];
        self::assertSame($heartbeat, $dedup->planDeliveries($gap, $channels, $later, true));
        foreach ($heartbeat as $channel => $event) {
            $dedup->beginAttempt($event, $channel, $later);
        }
        $dedup->acknowledgeAttempt('cron_heartbeat', 'email', $later);
        self::assertSame(['telegram' => 'cron_heartbeat'], $dedup->planDeliveries($gap, $channels, $later->modify('+1 hour'), true));

        $this->writeLock('2.4.9');
        $recovered = $this->scan();
        // Security retries have expired. The heartbeat is still ten minutes short of seven days.
        self::assertSame(['telegram' => 'cron_heartbeat'], $dedup->planDeliveries($recovered, $channels, $now->modify('+7 days'), true));
        self::assertSame($heartbeat, $dedup->planDeliveries($recovered, $channels, $later->modify('+7 days'), true));
    }

    public function testHeartbeatDuringGapLeavesTheSecurityReceiptIntact(): void
    {
        $config = $this->createStub(NotifierConfigProvider::class);
        $config->method('getMinSeverity')->willReturn('CRITICAL');
        $config->method('isHeartbeatEnabled')->willReturn(true);
        $dedup = new AlertDeduplicator($this->storage, $config);
        $now = new \DateTimeImmutable('2026-01-01T00:00:00Z');
        $this->applied = [];
        $plan = $dedup->planDeliveries($this->scan(), ['email'], $now);
        $dedup->beginAttempt($plan['email'], 'email', $now);
        file_put_contents($this->root . '/composer.lock', '');
        $later = $now->modify('+2 hours');
        $partial = $this->scan();
        self::assertSame(['email' => 'cron_heartbeat'], $dedup->planDeliveries($partial, ['email'], $later, true));
        $dedup->beginAttempt('cron_heartbeat', 'email', $later);
        $dedup->acknowledgeAttempt('cron_heartbeat', 'email', $later);
        self::assertSame([], $dedup->planDeliveries($partial, ['email'], $later, true));
        $this->writeLock('2.4.9');
        self::assertSame(['email' => 'security_alert'], $dedup->planDeliveries($this->scan(), ['email'], $later, true));
        self::assertSame(1, $this->storage->getAlertState()['delivery_events']['security_alert']['channels']['email']['attempts']);
    }

    public function testStorageFailureIsNotReclassifiedByOtherStages(): void
    {
        foreach ([
            StateStorage::FLAG_LAST_SEQUENCE,
            StateStorage::FLAG_PRIVILEGED_BASELINE, StateStorage::FLAG_ALERT_STATE,
        ] as $flag) {
            $this->reject = $flag;
            try {
                $this->scan();
                self::fail('Ignored failure of ' . $flag);
            } catch (StateStorageException $error) {
                self::assertStringContainsString($flag, $error->getMessage());
                self::assertSame($flag === StateStorage::FLAG_ALERT_STATE, $this->storage->getLastSnapshot() !== null);
            }
        }
        self::assertSame(3, $this->releases);
        self::assertSame(0, $this->dispatches);
    }

    public function testRejectedSnapshotDoesNotAnnounceSuccessOrNotify(): void
    {
        $this->scan();
        self::assertArrayNotHasKey(StateStorage::FLAG_EXPOSURE_WINDOWS, $this->flags);
        $previous = $this->flags[StateStorage::FLAG_LAST_SNAPSHOT];
        $this->reject = StateStorage::FLAG_LAST_SNAPSHOT;
        $this->applied = [];
        foreach ([false, true] as $offline) {
            $this->offline = $offline;
            try {
                $this->scan();
                self::fail('Rejected snapshot reported as saved.');
            } catch (StateStorageException $error) {
                self::assertStringContainsString('write', $error->getMessage());
                self::assertSame($previous, $this->flags[StateStorage::FLAG_LAST_SNAPSHOT]);
                self::assertSame(1, $this->dispatches);
            }
        }
        self::assertSame(3, $this->releases);
    }

    public function testBothCommandsDistinguishStorageFailureFromAbsence(): void
    {
        $this->flags[StateStorage::FLAG_LAST_SNAPSHOT] = '{"private":';
        $runner = $this->createStub(ScanRunnerInterface::class);
        $runner->method('run')->willReturnCallback(fn () => $this->scan());
        foreach ([new ScanCommand($runner), new StatusCommand($this->storage)] as $command) {
            $tester = new CommandTester($command);
            self::assertSame(1, $tester->execute(['--format' => 'json']));
            self::assertSame(['status' => 'STATE_ERROR'], json_decode($tester->getDisplay(), true, 512, JSON_THROW_ON_ERROR));
            self::assertSame(1, $tester->execute([]));
            self::assertStringNotContainsString('private', $tester->getDisplay());
        }
        self::assertSame(['locksonar_last_snapshot' => '{"private":'], $this->flags);
    }

    public function testLockChangeDuringFetchIsVisibleOnlyOnNextScan(): void
    {
        $this->writeLock('2.4.9', ['patches_applied' => ['MC-1234' => 'fixture']]);
        $this->applied = [];
        $this->adapterAvailable = false;
        $this->changeLock = true;
        $first = $this->scan();
        self::assertSame('2.4.9', $first->getEnvironment()->getBranch());
        self::assertCount(0, $first->getFindings());
        $this->changeLock = false;
        self::assertSame('2.4.8', $this->scan()->getEnvironment()->getBranch());
    }

    public function testBusyScanCannotWriteOrUnlockAnotherScan(): void
    {
        $this->busy = true;
        try {
            $this->scan();
            self::fail('Concurrent scan must be declined.');
        } catch (\Kadvora\LockSonar\Model\Detector\ScanInProgress $exception) {
            self::assertSame([], $this->flags);
            self::assertSame(0, $this->releases);
            self::assertSame(0, $this->dispatches);
        }
    }

    public function testLockReleasedAfterStorageFailureAndFeedFailure(): void
    {
        $this->failOnRead = true;
        try {
            $this->scan();
            self::fail('Unexpected success');
        } catch (StateStorageException $exception) {
            self::assertSame('State read failed (locksonar_last_snapshot).', $exception->getMessage());
        }
        self::assertSame(1, $this->releases);
        $this->failOnRead = false;
        $this->offline = true;
        $this->scan();
        self::assertSame(2, $this->releases);
    }

    public function testUnmappedDistributionDoesNotReuseMagentoVersionNumbers(): void
    {
        file_put_contents($this->root . '/composer.lock',
            '{"packages":[{"name":"mage-os/product-community-edition","version":"2.4.9"}]}');
        $snapshot = $this->scan();
        self::assertSame('', $snapshot->getEnvironment()->getBranch());
        self::assertSame('2.4.9', $snapshot->getEnvironment()->toArray()['distribution_version']);
        self::assertSame('partial', $snapshot->toArray()['coverage']['status']);
        self::assertSame([], $snapshot->getFindings());
    }

    public function testAdapterChecksExitCodeAndTimeoutEvenWithValidStandardOutput(): void
    {
        $runner = new PatchStatusRunner($this->createStub(DirectoryList::class), new NullLogger(), timeoutSeconds: 1);
        $bin = $this->root . '/vendor/bin';
        mkdir($bin, 0700, true);
        $file = $bin . '/patch-status';
        $body = '<?php declare(strict_types=1); echo json_encode(["applied" => ["a"]]);';
        try {
            file_put_contents($file, $body);
            chmod($file, 0700);
            self::assertSame(['A'], $runner->run($this->root)['applied']);
            file_put_contents($file, $body . 'exit(2);');
            self::assertFalse($runner->run($this->root)['available']);
            file_put_contents($file, $body . 'sleep(3);');
            self::assertSame('patch-status timed out.', $runner->run($this->root)['error']);
        } finally {
            unlink($file);
            rmdir($bin);
            rmdir($this->root . '/vendor');
        }
    }

    public function testPatchAdapterRejectsAmbiguousResults(): void
    {
        $runner = new PatchStatusRunner($this->createStub(DirectoryList::class), new NullLogger());
        foreach (['{}', '{"unknown":true}', '{"patches":[{"id":"a","applied":"false"}]}', 'bad'] as $raw) {
            self::assertFalse($runner->parseJsonOutput($raw)['available']);
        }
        self::assertSame(['A'], $runner->parseJsonOutput('{"applied":["a"]}')['applied']);
    }

    public function testQptPresenceDoesNotMeanItWasConsulted(): void
    {
        file_put_contents($this->root . '/composer.lock',
            '{"packages":[{"name":"magento/product-community-edition","version":"2.4.9"},'
            . '{"name":"magento/quality-patches","version":"1.0"}]}');
        $this->adapterError = 'timeout';
        $snapshot = $this->scan();
        self::assertSame('failed', $snapshot->getEnvironment()->toArray()['patch_status']);
        self::assertSame('partial', $snapshot->toArray()['coverage']['status']);
        $this->adapterError = null;
        $this->adapterAvailable = false;
        $env = $this->scan()->getEnvironment()->toArray();
        self::assertSame('no_adapter', $env['patch_status']);
        self::assertContains('magento/quality-patches', $env['patch_tools']);
        $this->adapterAvailable = true;
        self::assertSame('consulted', $this->scan()->getEnvironment()->toArray()['patch_status']);
    }

    public function testCoverageSeparatesCatalogRulesFromConclusiveFileChecks(): void
    {
        $snapshot = $this->scan();
        self::assertSame([], $snapshot->getFindings());
        self::assertSame([
            'matched_core_rules' => 1,
            'conclusive_file_rules' => 0,
            'third_party_records' => 0,
        ], $snapshot->getCoverage()['evidence'] ?? null);
        $this->fingerprint = true;
        $measured = $this->scan()->getCoverage()['evidence'];
        self::assertSame(1, $measured['conclusive_file_rules']);
        $this->offline = true;
        self::assertSame($measured, $this->scan()->getCoverage()['evidence']);
        self::assertSame($measured, $this->storage->getLastSnapshot()->getCoverage()['evidence']);
    }

    public function testContradictoryAdapterRecordsInvalidateTheWholeResponse(): void
    {
        $runner = new PatchStatusRunner($this->createStub(DirectoryList::class), new NullLogger());
        foreach ([
            '{"patches":[{"id":"A","applied":true,"status":"missing"}]}',
            '{"applied":[{"id":"A","applied":false}]}',
            '{"applied":[{"id":"A","status":"reverted"}]}',
            '{"applied":["A","B"],"missing":["a"]}',
        ] as $raw) {
            $result = $runner->parseJsonOutput($raw);
            self::assertFalse($result['available']);
            self::assertSame([], $result['applied']);
        }
        self::assertSame(['A'], $runner->parseJsonOutput(
            '{"patches":[{"id":"a","applied":true,"status":"installed"}]}'
        )['applied']);
    }

    public function testMissingRequiredFileCannotBeReplacedByAdapterEvidence(): void
    {
        $this->fileRules = [['relative_path' => 'vendor/acme/Guard.php', 'match_type' => 'sha256',
            'expected_value' => str_repeat('a', 64)]];
        $this->adapterAvailable = false;
        $this->fingerprint = false;
        self::assertCount(1, $this->scan()->getFindings());
        $this->adapterAvailable = true;
        $this->fingerprint = null;
        $partial = $this->scan();
        self::assertSame('partial', $partial->getCoverage()['status']);
        self::assertCount(1, $partial->getFindings());
        self::assertSame('not_checked', $partial->getComparison()['rows'][0]['change'] ?? null);
        self::assertTrue($partial->getFindings()[0]->hasObservationGap());
        $this->fingerprint = true;
        self::assertSame('verified_absent', $this->scan()->getComparison()['rows'][0]['change'] ?? null);
    }

    public function testFallbackAloneCannotEstablishProtectionEvenOnFirstScan(): void
    {
        $this->applied = [];
        $this->writeLock('2.4.9', ['patches_applied' => ['MC-1234' => 'x']]);
        $snapshot = $this->scan();
        self::assertSame('partial', $snapshot->getCoverage()['status']);
        self::assertSame('MAINTENANCE_NEEDED', $snapshot->getOverallStatus());
        $this->adapterAvailable = false;
        $this->adapterError = 'Adapter failed';
        self::assertCount(1, $this->scan()->getFindings());
    }

    public function testNegativeFallbackEntriesAndAdobeIdentifiers(): void
    {
        $this->applied = [];
        $list = $this->root . '/app/etc/applied.patches.list';
        foreach (['MC-1234 | NOT APPLIED', 'MC-1234 | MISSING', 'MC-1234_v1.patch | REVERTED'] as $entry) {
            file_put_contents($list, $entry);
            self::assertSame('patch-missing', $this->scan()->getFindings()[0]->getDetectionSource());
        }
        $this->patchId = 'APSB25-88';
        file_put_contents($list, 'APSB25-88 | REVERTED');
        self::assertSame('patch-missing', $this->scan()->getFindings()[0]->getDetectionSource());
    }

    public function testUnknownAndMixedPatchLogRecordsCannotHideAFinding(): void
    {
        $this->applied = [];
        $this->patchId = 'APSB25-88';
        $list = $this->root . '/app/etc/applied.patches.list';
        foreach (['SKIPPED', 'PENDING', 'unknown', 'not-applied'] as $label) {
            file_put_contents($list, "APSB25-88 | APPLIED\nAPSB25-88 | $label\n");
            self::assertCount(1, $this->scan()->getFindings(), $label);
        }
        file_put_contents($list, 'ACSD-12345 APPLIED, APSB25-88 FAILED');
        self::assertSame('patch-missing', $this->scan()->getFindings()[0]->getDetectionSource());
        $this->patchId = 'ACSD-12345';
        self::assertSame('MAINTENANCE_NEEDED', $this->scan()->getOverallStatus());
    }

    public function testDeclarationDoesNotOverrideMissingPatch(): void
    {
        $this->applied = [];
        $this->missing = ['MC-1234'];
        file_put_contents($this->root . '/composer.json', '{"extra":{"patches":{"a/b":{"MC-1234":"x"}}}}');
        $snapshot = $this->scan();
        self::assertSame('CRITICAL_EXPOSURE', $snapshot->getOverallStatus());
        self::assertSame('patch-conflict', $snapshot->getFindings()[0]->getDetectionSource());
        self::assertStringContainsString('MC-1234', (new ExecutiveReportGenerator())->generateHtml($snapshot));
        $this->missing = [];
        self::assertSame('patch-declared', $this->scan()->getFindings()[0]->getDetectionSource());
    }

    public function testRevertedPatchOverridesLockAndFileName(): void
    {
        $this->applied = [];
        touch($this->root . '/m2-hotfixes/MC-1234.patch');
        self::assertCount(1, $this->scan()->getFindings());
        $this->writeLock('2.4.9', ['patches_applied' => ['MC-1234' => 'x']]);
        $fallback = $this->scan();
        self::assertCount(0, $fallback->getFindings());
        self::assertSame('not_checked', $fallback->getComparison()['rows'][0]['change']);
        self::assertSame('MAINTENANCE_NEEDED', $fallback->getOverallStatus());
        $list = $this->root . '/app/etc/applied.patches.list';
        file_put_contents($list, "MC-1234\nMC-1234 REVERTED\n");
        self::assertSame('patch-conflict', $this->scan()->getFindings()[0]->getDetectionSource());
        file_put_contents($list, "MC-1234\n", FILE_APPEND);
        $fallback = $this->scan();
        self::assertCount(0, $fallback->getFindings());
        self::assertSame('MAINTENANCE_NEEDED', $fallback->getOverallStatus());
    }

    public function testFingerprintTakesPrecedenceOverConflictingStatus(): void
    {
        $this->missing = ['MC-1234'];
        self::assertCount(1, $this->scan()->getFindings());
        $this->fingerprint = false;
        self::assertSame('code-fingerprint', $this->scan()->getFindings()[0]->getDetectionSource());
        $this->fingerprint = true;
        self::assertCount(0, $this->scan()->getFindings());
    }

    public function testInventoryAndBranchMustBeCovered(): void
    {
        unlink($this->root . '/composer.lock');
        file_put_contents($this->root . '/composer.json', '{"require":{"magento/product-community-edition":"2.4.9"}}');
        $this->assertPartial($this->scan(), 'inventory');
        file_put_contents($this->root . '/composer.lock', '{');
        $this->assertPartial($this->scan(), 'inventory');
        $this->writeLock('2.4.9-dev');
        $this->assertPartial($this->scan(), 'branch');
        $this->writeLock('4.0.0');
        $this->assertPartial($this->scan(), 'branch');
        $this->writeLock('2.4.9');
        self::assertSame('PROTECTED', $this->scan()->getOverallStatus());
    }

    public function testMissingChecksAndUnmeasuredWarningsArePartial(): void
    {
        $this->assertPartial($this->scan('WARN', false), 'privileged_accounts_metadata');
        array_pop($this->checks);
        $this->assertPartial($this->scan(), 'privileged_accounts_metadata');
        $this->checks = [];
        $this->assertPartial($this->scan(), 'deploy_mode');
    }

    public function testMeasuredWarningRequiresReviewWithoutLosingCoverage(): void
    {
        $snapshot = $this->scan('WARN');
        self::assertSame('MAINTENANCE_NEEDED', $snapshot->getOverallStatus());
        self::assertSame('complete', $snapshot->toArray()['coverage']['status']);
        self::assertSame('PROTECTED', $this->scan()->getOverallStatus());
    }

    private function assertPartial(ScanSnapshot $snapshot, string $reason): void
    {
        self::assertSame('MAINTENANCE_NEEDED', $snapshot->getOverallStatus());
        $stored = $this->storage->getLastSnapshot();
        self::assertSame('partial', $stored->toArray()['coverage']['status']);
        $brief = new TechnicalBriefGenerator();
        $json = json_decode($brief->generateJson($stored), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame($stored->toArray()['coverage'], $json['coverage']);
        foreach ([$brief->generateMarkdown($stored), (new ExecutiveReportGenerator())->generateHtml($stored)] as $text) {
            self::assertStringContainsStringIgnoringCase('partial', $text);
            self::assertStringContainsString($reason, $text);
            self::assertStringNotContainsString('checks are healthy', $text);
        }
    }

    public function testRepeatedFailureKeepsAssessmentAndWindowUntilRecovery(): void
    {
        $this->applied = [];
        $good = $this->scan();
        $windows = $this->storage->getExposureWindows();
        self::assertArrayHasKey('CASE-1', $windows);
        $data = $good->toArray();
        $data['scanned_at'] = '2026-01-02T00:00:00+00:00';
        $this->storage->saveLastSnapshot(ScanSnapshot::fromArray($data));
        $this->offline = true;
        for ($i = 0; $i < 2; $i++) {
            $failed = $this->scan();
            self::assertSame($data['scanned_at'], $failed->getScannedAt());
            self::assertSame($windows, $this->storage->getExposureWindows());
            self::assertSame('CRITICAL_EXPOSURE', $failed->getOverallStatus());
            self::assertSame(['Feed offline'], $failed->getErrors());
            self::assertNotEmpty($failed->toArray()['failed_attempt_at']);
            self::assertSame($data['findings'], $this->storage->getLastSnapshot()->toArray()['findings']);
            self::assertStringNotContainsString('>CURRENT<', (new ExecutiveReportGenerator())->generateHtml($failed));
        }
        $this->offline = false;
        $recovered = $this->scan();
        self::assertSame([], $recovered->getErrors());
        self::assertNull($recovered->toArray()['failed_attempt_at']);
        self::assertSame($windows, $this->storage->getExposureWindows());
        self::assertSame(2, $this->dispatches);
    }

    public function testTransportExceptionRecordsFailureWithoutExposingDiagnostics(): void
    {
        $this->applied = [];
        $this->scan();
        $this->throwOnFetch = true;
        $result = $this->scan();
        self::assertSame('CRITICAL_EXPOSURE', $result->getRetainedStatus());
        self::assertCount(1, $result->getFindings());
        self::assertNotEmpty($result->getErrors());
        self::assertStringNotContainsString('private diagnostic', json_encode($result->toArray(), JSON_THROW_ON_ERROR));
        self::assertSame(1, $this->dispatches);
    }

    public function testLegacySnapshotDoesNotImplyKnownCoverage(): void
    {
        $legacy = $this->scan()->toArray();
        unset($legacy['coverage'], $legacy['failed_attempt_at'], $legacy['retained_status']);
        $read = ScanSnapshot::fromArray($legacy);
        self::assertTrue($read->hasAssessment());
        self::assertSame($legacy['scanned_at'], $read->getScannedAt());
        self::assertSame('MAINTENANCE_NEEDED', $read->getOverallStatus());
        self::assertSame('partial', $read->getCoverage()['status']);
        self::assertNotEmpty($read->getWarnings());
    }

    public function testLegacyFeedFailureCannotBecomeRetainedAssessment(): void
    {
        $legacy = $this->scan()->toArray();
        unset($legacy['coverage'], $legacy['failed_attempt_at'], $legacy['retained_status']);
        $legacy['feed']['error'] = 'Rejected feed sequence';
        $legacy['errors'] = ['Rejected feed sequence'];
        $legacy['overall_status'] = 'MAINTENANCE_NEEDED';
        $this->storage->saveLastSnapshot(ScanSnapshot::fromArray($legacy));
        $this->offline = true;
        self::assertNull($this->scan()->getRetainedStatus());
    }

    public function testStaleAssessmentAndFailureReachBothConsoleFormats(): void
    {
        $this->stale = true;
        $this->assertPartial($this->scan(), 'stale');
        $this->offline = true;
        $snapshot = $this->scan();
        $runner = $this->createStub(ScanRunnerInterface::class);
        $runner->method('run')->willReturn($snapshot);
        foreach ([new ScanCommand($runner), new StatusCommand($this->storage)] as $command) {
            $tester = new CommandTester($command);
            self::assertSame(0, $tester->execute(['--format' => 'json']));
            $payload = json_decode($tester->getDisplay(), true, 512, JSON_THROW_ON_ERROR);
            self::assertSame('partial', $payload['coverage']['status']);
            self::assertSame($snapshot->getScannedAt(), $payload['scanned_at']);
            self::assertSame('MAINTENANCE_NEEDED', $payload['retained_status']);
            self::assertSame(0, $tester->execute(['--format' => 'table']));
            self::assertStringContainsString('Partial coverage', $tester->getDisplay());
            self::assertStringContainsString('previous assessment', $tester->getDisplay());
            self::assertStringContainsString('Feed offline', $tester->getDisplay());
        }
    }

    public function testProductionPackagesCannotBeReplacedByDevDependencies(): void
    {
        file_put_contents($this->root . '/composer.lock', json_encode([
            'packages' => [['name' => 'example/package', 'version' => '1.0']],
            'packages-dev' => [['name' => 'magento/product-community-edition', 'version' => '2.4.9']],
        ], JSON_THROW_ON_ERROR));
        $this->assertPartial($this->scan(), 'platform');
    }

    public function testFailedRefreshCannotShowPreviousGreenAsCurrent(): void
    {
        $this->offline = true;
        $this->assertPartial($this->scan(), 'feed');
        self::assertSame(0, $this->dispatches);
        $this->offline = false;
        self::assertSame('PROTECTED', $this->scan()->getOverallStatus());
        $this->offline = true;
        $this->assertPartial($this->scan(), 'feed');
        self::assertSame('PROTECTED', $this->storage->getLastSnapshot()->toArray()['retained_status']);
    }
}
