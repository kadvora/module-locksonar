<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Notifier;

use Kadvora\LockSonar\Api\Data\EnvironmentProfile;
use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Model\Notifier\AlertDeduplicator;
use Kadvora\LockSonar\Model\Notifier\MessageFormatter;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class MessageFormatterTest extends TestCase
{
    private const FORBIDDEN_COMMANDS = [
        'composer update',
        'composer require',
        'patch -p1',
        'git apply',
        'setup:upgrade',
    ];

    /** @return iterable<string, array{string, string}> */
    public static function heartbeatFormats(): iterable
    {
        foreach ([MessageFormatter::PROFILE_TECHNICAL, MessageFormatter::PROFILE_EXECUTIVE] as $profile) {
            yield $profile . ' plain text' => ['formatPlainText', $profile];
            yield $profile . ' HTML' => ['formatHtml', $profile];
            yield $profile . ' Telegram' => ['formatTelegramHtml', $profile];
        }
    }

    #[DataProvider('heartbeatFormats')]
    public function testHeartbeatWarnsAboutPartialAndUnknownCoverage(string $method, string $profile): void
    {
        $formatter = new MessageFormatter();
        $issue = 'Synthetic inventory at /private/inventory.json was unavailable.';
        $scenarios = [
            [$this->createHeartbeatSnapshot(ScanSnapshot::STATUS_MAINTENANCE_NEEDED, [$issue]), 'partial'],
            [$this->createHeartbeatSnapshot(ScanSnapshot::STATUS_MAINTENANCE_NEEDED, ['Only 5 of 6 controls ran.'], 5), 'partial'],
            [$this->createHeartbeatSnapshot(ScanSnapshot::STATUS_PROTECTED, null), 'unknown'],
        ];

        foreach ($scenarios as [$snapshot, $coverageStatus]) {
            foreach ([AlertDeduplicator::EVENT_SECURITY_ALERT, AlertDeduplicator::EVENT_WEEKLY_REMINDER] as $event) {
                $message = $formatter->$method($snapshot, $event, $profile);
                self::assertStringContainsString('Scan coverage is ' . $coverageStatus, $message);
                self::assertStringNotContainsString('Posture Healthy', $message);
            }
            $output = $formatter->$method($snapshot, AlertDeduplicator::EVENT_CRON_HEARTBEAT, $profile);

            self::assertStringContainsString('Scan coverage is ' . $coverageStatus, $output);
            self::assertMatchesRegularExpression('/Maintenance Recommended|MAINTENANCE_NEEDED/', $output);
            self::assertDoesNotMatchRegularExpression(
                '/Posture Healthy|No active security exposures|routine maintenance|planned maintenance\.|Protected/i',
                $output
            );
            $this->assertNoSchedulerHealthClaim($output);
            self::assertStringNotContainsString('/private/inventory.json', $output);
            self::assertStringNotContainsString(
                ScanSnapshot::STATUS_PROTECTED,
                $formatter->formatSubject($snapshot, AlertDeduplicator::EVENT_CRON_HEARTBEAT, $profile)
            );
        }
    }

    #[DataProvider('heartbeatFormats')]
    public function testCompleteHeartbeatReportsAssessmentWithoutClaimingSchedulerHealth(string $method, string $profile): void
    {
        $formatter = new MessageFormatter();
        foreach ([ScanSnapshot::STATUS_PROTECTED, ScanSnapshot::STATUS_MAINTENANCE_NEEDED] as $status) {
            $snapshot = $this->createHeartbeatSnapshot($status, [], 6);
            $output = $formatter->$method($snapshot, AlertDeduplicator::EVENT_CRON_HEARTBEAT, $profile);

            self::assertMatchesRegularExpression(
                $status === ScanSnapshot::STATUS_PROTECTED
                    ? '/Protected/i'
                    : '/Maintenance Recommended|MAINTENANCE_NEEDED/',
                $output
            );
            self::assertStringNotContainsString('Scan coverage is', $output);
            if ($status === ScanSnapshot::STATUS_MAINTENANCE_NEEDED) {
                self::assertDoesNotMatchRegularExpression('/Posture Healthy|routine maintenance/i', $output);
            }
            $this->assertNoSchedulerHealthClaim($output);
        }
    }

    #[DataProvider('heartbeatFormats')]
    public function testPartialHeartbeatPreservesRealUrgency(string $method, string $profile): void
    {
        $formatter = new MessageFormatter();
        $finding = Finding::fromArray([
            'id' => 'TEST-001',
            'advisory_id' => 'TEST-001',
            'title' => 'Synthetic critical finding',
            'severity' => Finding::SEVERITY_CRITICAL,
            'status' => Finding::STATUS_ACTIVE_EXPOSURE,
            'actively_exploited' => true,
        ]);
        $snapshot = $this->createHeartbeatSnapshot(
            ScanSnapshot::STATUS_CRITICAL_EXPOSURE,
            ['Only 5 of 6 controls ran.'],
            5,
            [$finding]
        );
        $output = $formatter->$method($snapshot, AlertDeduplicator::EVENT_CRON_HEARTBEAT, $profile);

        self::assertStringContainsString('Scan coverage is partial', $output);
        self::assertMatchesRegularExpression('/Critical Exposure Detected|CRITICAL_EXPOSURE/', $output);
        if ($profile === MessageFormatter::PROFILE_EXECUTIVE) {
            $urgency = match ($method) {
                'formatPlainText' => 'Immediate Urgency',
                'formatHtml' => 'Immediate Business Risk',
                'formatTelegramHtml' => 'Escalate immediately',
            };
            self::assertStringContainsString($urgency, $output);
            self::assertLessThan(strpos($output, 'Scan coverage is partial'), strpos($output, $urgency));
            self::assertStringNotContainsString('TEST-001', $output);
        } else {
            self::assertStringContainsString('EXPLOITED', $output);
            self::assertStringContainsString('TEST-001', $output);
        }
        $this->assertNoSchedulerHealthClaim($output);
    }

    public function testExecutiveHeartbeatPrioritizesCriticalAggregateStatusWithoutFindingDetails(): void
    {
        $formatter = new MessageFormatter();
        $snapshot = $this->createHeartbeatSnapshot(
            ScanSnapshot::STATUS_CRITICAL_EXPOSURE,
            ['Synthetic internal coverage issue.']
        );
        foreach ([
            'formatPlainText' => 'High Priority',
            'formatHtml' => 'Urgent Action Needed',
            'formatTelegramHtml' => 'Prioritize critical remediation',
        ] as $method => $urgency) {
            $output = $formatter->$method(
                $snapshot,
                AlertDeduplicator::EVENT_CRON_HEARTBEAT,
                MessageFormatter::PROFILE_EXECUTIVE
            );
            self::assertStringContainsString($urgency, $output);
            self::assertStringContainsString('Scan coverage is partial', $output);
        }
    }

    public function testUnverifiedProtectedStatusCannotReachWebhookOrSubject(): void
    {
        $formatter = new MessageFormatter();
        $snapshot = $this->createHeartbeatSnapshot(ScanSnapshot::STATUS_PROTECTED, null);
        foreach (['technical', 'executive'] as $profile) {
            $subject = $formatter->formatSubject($snapshot, 'security_alert', $profile);
            self::assertStringNotContainsStringIgnoringCase('protected', $subject);
            $payload = $formatter->buildWebhookPayload($snapshot, 'cron_heartbeat', $profile, 'Test', '');
            self::assertSame('MAINTENANCE_NEEDED', $payload['summary']['overall_status']);
        }
    }

    public function testHeartbeatExecutiveWebhookKeepsExactMinimizedContract(): void
    {
        $formatter = new MessageFormatter();
        $snapshot = $this->createHeartbeatSnapshot(
            ScanSnapshot::STATUS_MAINTENANCE_NEEDED,
            ['Synthetic internal coverage issue.'],
            5
        );
        self::assertSame(
            [
                'event_type' => 'cron_heartbeat',
                'schema_version' => '2.0',
                'generated_at' => '2026-12-16T02:00:00+00:00',
                'recipient_profile' => 'executive',
                'store_context' => ['store_label' => 'Test Store'],
                'summary' => [
                    'overall_status' => ScanSnapshot::STATUS_MAINTENANCE_NEEDED,
                    'active_critical_count' => 0,
                    'active_important_count' => 0,
                    'mitigated_disabled_count' => 0,
                    'posture_failures_count' => 0,
                ],
            ],
            $formatter->buildWebhookPayload(
                $snapshot,
                AlertDeduplicator::EVENT_CRON_HEARTBEAT,
                MessageFormatter::PROFILE_EXECUTIVE,
                'Test Store',
                'shop.example'
            )
        );
    }

    private function assertNoSchedulerHealthClaim(string $output): void
    {
        self::assertDoesNotMatchRegularExpression(
            '/active and healthy|operating normally|on schedule|monitoring is active/i',
            $output
        );
    }

    /**
     * @param list<string>|null $coverageIssues
     * @param list<Finding> $findings
     */
    private function createHeartbeatSnapshot(
        string $status,
        ?array $coverageIssues,
        int $passedControls = 0,
        array $findings = []
    ): ScanSnapshot {
        $postureResults = [];
        for ($control = 1; $control <= $passedControls; $control++) {
            $postureResults[] = new PostureResult(
                'synthetic_control_' . $control,
                'Synthetic Control',
                PostureResult::STATUS_PASS,
                'PCI-DSS 4.0',
                'Control passed.',
                ''
            );
        }

        return new ScanSnapshot(
            '2026-12-16T02:00:00+00:00',
            $status,
            new EnvironmentProfile(EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE, '2.4.9', '2.4.9', '8.4.28'),
            new FeedMetadata('1.0', 'feed', '2026-12-16T01:00:00+00:00', 10, true, false, '2026-12-16T02:00:00+00:00'),
            $findings,
            $postureResults,
            coverageIssues: $coverageIssues
        );
    }

    public function testTechnicalVsExecutiveFormattingDifferentiation(): void
    {
        $formatter = new MessageFormatter();
        $snapshot = $this->createRichSnapshot();

        $techPlain = $formatter->formatPlainText(
            $snapshot,
            AlertDeduplicator::EVENT_SECURITY_ALERT,
            MessageFormatter::PROFILE_TECHNICAL,
            'Acme EU Prod',
            'https://shop.acme.example'
        );
        $techHtml = $formatter->formatHtml(
            $snapshot,
            AlertDeduplicator::EVENT_SECURITY_ALERT,
            MessageFormatter::PROFILE_TECHNICAL,
            'Acme EU Prod',
            'https://shop.acme.example'
        );
        $techTelegram = $formatter->formatTelegramHtml(
            $snapshot,
            AlertDeduplicator::EVENT_SECURITY_ALERT,
            MessageFormatter::PROFILE_TECHNICAL,
            'Acme EU Prod',
            'https://shop.acme.example'
        );

        // Technical email/plain includes Store identity, CVEs, components, sequence_order, mitigations, and ineffective workarounds
        foreach ([$techPlain, $techHtml] as $output) {
            self::assertStringContainsString('Acme EU Prod (https://shop.acme.example)', $output);
            self::assertStringContainsString('CVE-2025-54236', $output);
            self::assertStringContainsString('Magento_Webapi', $output);
            self::assertStringContainsString('#1', $output);
            self::assertStringContainsString('Block unauthenticated REST session endpoints', $output);
            self::assertStringContainsString('Disabling GraphQL alone does NOT mitigate REST exposure', $output);
            self::assertStringContainsString('deploy_mode', $output);
        }

        // Technical Telegram keeps concise scannable cards with store URL & whitespace separation between findings
        self::assertStringContainsString('Acme EU Prod', $techTelegram);
        self::assertStringContainsString('https://shop.acme.example', $techTelegram);
        self::assertStringContainsString('CVE-2025-54236', $techTelegram);
        self::assertStringContainsString('Magento_Webapi', $techTelegram);
        self::assertStringContainsString('(#1)', $techTelegram);
        self::assertStringContainsString('Block unauthenticated REST session endpoints', $techTelegram);
        self::assertStringContainsString('deploy_mode', $techTelegram);
        self::assertStringContainsString('<blockquote>', $techTelegram);
        self::assertStringContainsString("\n\n<b>IMPORTANT</b>", $techTelegram);
        self::assertStringNotContainsString('#0', $techTelegram);
        self::assertStringNotContainsString('CVEs: N/A', $techTelegram);

        $execPlain = $formatter->formatPlainText(
            $snapshot,
            AlertDeduplicator::EVENT_SECURITY_ALERT,
            MessageFormatter::PROFILE_EXECUTIVE
        );
        $execHtml = $formatter->formatHtml(
            $snapshot,
            AlertDeduplicator::EVENT_SECURITY_ALERT,
            MessageFormatter::PROFILE_EXECUTIVE
        );
        $execTelegram = $formatter->formatTelegramHtml(
            $snapshot,
            AlertDeduplicator::EVENT_SECURITY_ALERT,
            MessageFormatter::PROFILE_EXECUTIVE
        );

        // Executive profile explains business risk & urgency without internal paths/module names/CVEs
        foreach ([$execPlain, $execHtml, $execTelegram] as $output) {
            self::assertStringContainsString('Critical', $output);
            self::assertStringNotContainsString('Magento_Webapi', $output);
            self::assertStringNotContainsString('vendor/acme/module-checkout', $output);
            self::assertStringNotContainsString('CVE-2025-54236', $output);
            self::assertStringNotContainsString('/app/etc/env.php', $output);
        }
        self::assertStringContainsString('Immediate Urgency', $execPlain);
        self::assertStringContainsString('Immediate Business Risk', $execHtml);
    }

    public function testWebhookPayloadMatchesExactContract(): void
    {
        $formatter = new MessageFormatter();
        $snapshot = $this->createRichSnapshot();

        $payload = $formatter->buildWebhookPayload(
            $snapshot,
            AlertDeduplicator::EVENT_SECURITY_ALERT,
            MessageFormatter::PROFILE_TECHNICAL,
            'Acme Flagship Store',
            'shop.acme.example'
        );

        self::assertSame(
            [
                'event_type',
                'schema_version',
                'generated_at',
                'recipient_profile',
                'store_context',
                'summary',
                'active_findings',
                'posture_alerts',
            ],
            array_keys($payload)
        );
        self::assertSame('security_alert', $payload['event_type']);
        self::assertSame('1.0', $payload['schema_version']);
        self::assertSame('2026-12-16T02:00:00+00:00', $payload['generated_at']);
        self::assertSame('technical', $payload['recipient_profile']);

        self::assertSame(
            [
                'store_label' => 'Acme Flagship Store',
                'base_url_host' => 'shop.acme.example',
                'distribution' => 'magento-open-source',
                'detected_version' => '2.4.9',
                'php_version' => '8.4.28',
            ],
            $payload['store_context']
        );

        self::assertSame(
            [
                'overall_status' => ScanSnapshot::STATUS_CRITICAL_EXPOSURE,
                'active_critical_count' => 1,
                'active_important_count' => 1,
                'mitigated_disabled_count' => 1,
                'posture_failures_count' => 1,
            ],
            $payload['summary']
        );

        self::assertCount(2, $payload['active_findings']);
        self::assertSame(
            [
                'id' => 'APSB25-94',
                'advisory_id' => 'APSB25-94',
                'cves' => ['CVE-2025-54236'],
                'severity' => 'CRITICAL',
                'actively_exploited' => true,
                'remediation_status' => 'available',
                'sequence_order' => 1,
                'exposure_days' => 5,
            ],
            $payload['active_findings'][0]
        );

        self::assertCount(2, $payload['posture_alerts']);
        self::assertSame(
            [
                'check_code' => 'deploy_mode',
                'status' => 'FAIL',
                'summary' => 'Store is running in developer mode.',
            ],
            $payload['posture_alerts'][0]
        );
        self::assertSame('privileged_accounts_metadata', $payload['posture_alerts'][1]['check_code']);
        self::assertSame('WARN', $payload['posture_alerts'][1]['status']);
    }

    public function testZeroForbiddenCommandsEvenWhenUpstreamDataContainsThem(): void
    {
        $formatter = new MessageFormatter();

        $dirtyFinding = new Finding(
            'APSB25-DIRTY',
            'APSB25-DIRTY',
            'Run composer update or patch -p1 immediately',
            'third_party',
            Finding::SEVERITY_CRITICAL,
            9.1,
            null,
            ['CVE-2025-99999'],
            Finding::STATUS_ACTIVE_EXPOSURE,
            true,
            '2025-11-01',
            true,
            true,
            'available',
            1,
            [],
            [],
            [],
            [
                ['layer' => 'waf', 'description' => 'Never run git apply or composer require on prod'],
            ],
            ['Running setup:upgrade alone does not fix this'],
            true,
            ['Rotate keys without running composer update'],
            [],
            'composer-lock',
            '2026-12-10T00:00:00+00:00',
            6,
            'vendor/dirty-pkg',
            '1.0.0',
            '1.0.1'
        );

        $dirtyPosture = new PostureResult(
            'deploy_mode',
            'Deploy Mode',
            PostureResult::STATUS_FAIL,
            'PCI-DSS 4.0',
            'Do not run setup:upgrade or git apply in production',
            'Avoid composer require and patch -p1 here'
        );

        $snapshot = new ScanSnapshot(
            '2026-12-16T02:00:00+00:00',
            ScanSnapshot::STATUS_CRITICAL_EXPOSURE,
            new EnvironmentProfile(EnvironmentProfile::DIST_MAGE_OS, '1.1.0', '1.1', '8.4.28'),
            new FeedMetadata('1.0', 'feed', '2026-12-16T01:00:00+00:00', 10, true, false, '2026-12-16T02:00:00+00:00'),
            [$dirtyFinding],
            [$dirtyPosture]
        );

        $allOutputs = [
            $formatter->formatSubject($snapshot, AlertDeduplicator::EVENT_SECURITY_ALERT, MessageFormatter::PROFILE_TECHNICAL, 'Store'),
            $formatter->formatPlainText($snapshot, AlertDeduplicator::EVENT_SECURITY_ALERT, MessageFormatter::PROFILE_TECHNICAL),
            $formatter->formatPlainText($snapshot, AlertDeduplicator::EVENT_SECURITY_ALERT, MessageFormatter::PROFILE_EXECUTIVE),
            $formatter->formatHtml($snapshot, AlertDeduplicator::EVENT_SECURITY_ALERT, MessageFormatter::PROFILE_TECHNICAL),
            $formatter->formatHtml($snapshot, AlertDeduplicator::EVENT_SECURITY_ALERT, MessageFormatter::PROFILE_EXECUTIVE),
            $formatter->formatTelegramHtml($snapshot, AlertDeduplicator::EVENT_SECURITY_ALERT, MessageFormatter::PROFILE_TECHNICAL),
            $formatter->formatTelegramHtml($snapshot, AlertDeduplicator::EVENT_SECURITY_ALERT, MessageFormatter::PROFILE_EXECUTIVE),
            json_encode(
                $formatter->buildWebhookPayload(
                    $snapshot,
                    AlertDeduplicator::EVENT_SECURITY_ALERT,
                    MessageFormatter::PROFILE_TECHNICAL,
                    'Store',
                    'store.example'
                ),
                JSON_THROW_ON_ERROR
            ),
            $formatter->formatTestPlainText('email', 'Store', 'store.example'),
            $formatter->formatTestHtml('email', 'Store', 'store.example'),
            $formatter->formatTestTelegramHtml('telegram', 'Store', 'store.example'),
        ];

        foreach ($allOutputs as $output) {
            foreach (self::FORBIDDEN_COMMANDS as $forbidden) {
                self::assertStringNotContainsStringIgnoringCase(
                    $forbidden,
                    $output,
                    sprintf('Forbidden command "%s" leaked into formatted notification output.', $forbidden)
                );
            }
        }
    }

    public function testTechnicalNotificationsSummarize51PersistedFindingsWithoutChangingTheWebhook(): void
    {
        $findings = [];
        for ($i = 1; $i <= 6; $i++) {
            $findings[] = $this->makeSummaryFinding($i, null, null, $i === 6);
        }
        for ($i = 7; $i <= 34; $i++) {
            $findings[] = $this->makeSummaryFinding($i, 'vendor/checkout', $i === 34 ? null : '1.2.0');
        }
        for ($i = 35; $i <= 47; $i++) {
            $findings[] = $this->makeSummaryFinding(
                $i,
                'vendor/payment',
                $i < 46 ? '1.3.0' : '2.0.0',
                $i === 47
            );
        }
        for ($i = 48; $i <= 51; $i++) {
            $findings[] = $this->makeSummaryFinding(
                $i,
                'vendor/shipping<script>',
                null,
                knownExploited: $i === 51
            );
        }
        // A disabled module does not add a finding or version reference to its package's active summary.
        $findings[] = $this->makeSummaryFinding(52, 'vendor/payment', '9.9.9', disabled: true);

        $snapshot = ScanSnapshot::fromArray($this->makeSummarySnapshot($findings)->toStorageArray());
        $formatter = new MessageFormatter();
        $event = AlertDeduplicator::EVENT_SECURITY_ALERT;
        foreach (['formatPlainText', 'formatHtml', 'formatTelegramHtml'] as $method) {
            $output = $formatter->$method($snapshot, $event, MessageFormatter::PROFILE_TECHNICAL);
            $visibleText = html_entity_decode(strip_tags($output), ENT_QUOTES, 'UTF-8');
            self::assertStringContainsString('28 active findings', $visibleText);
            self::assertStringContainsString('13 active findings', $visibleText);
            self::assertStringContainsString('4 active findings', $visibleText);
            self::assertStringContainsString('Installed: 1.0.0', $visibleText);
            self::assertStringContainsString('1.2.0 (1 without a reference)', $visibleText);
            self::assertStringContainsString('1.3.0, 2.0.0', $visibleText);
            self::assertStringContainsString('Fix references (per advisory): none recorded', $visibleText);
            self::assertStringNotContainsString('9.9.9', $visibleText);
            self::assertStringContainsString('TEST-051 [CISA KEV]', $visibleText);
            self::assertStringContainsString('TEST-006', $visibleText);
            self::assertStringContainsString('Patch status unverified', $visibleText);
            self::assertLessThan(strpos($visibleText, 'TEST-006'), strpos($visibleText, 'TEST-051'));
            self::assertLessThan(strpos($visibleText, 'vendor/checkout'), strpos($visibleText, 'vendor/payment'));
            self::assertStringContainsString('Scan coverage is partial', $visibleText);
            self::assertStringNotContainsString('Private inventory details', $visibleText);
            self::assertStringContainsString('deploy_mode', $visibleText);
            self::assertStringContainsString('System → Security → LockSonar', $visibleText);

            if ($method !== 'formatPlainText') {
                self::assertStringContainsString('vendor/shipping&lt;script&gt;', $output);
                self::assertStringNotContainsString('<script>', $output);
            }
            if ($method !== 'formatTelegramHtml') {
                self::assertLessThan(16000, strlen($output));
                self::assertStringNotContainsString('Check checkout edge rules', $visibleText);
                self::assertStringNotContainsString('Review the affected checkout feature', $visibleText);
                self::assertStringContainsString('+25 more', $visibleText);
                self::assertStringContainsString('TEST-001', $visibleText);
            }

            $executive = $formatter->$method($snapshot, $event, MessageFormatter::PROFILE_EXECUTIVE);
            self::assertStringContainsString('Scan coverage is partial', $executive);
            self::assertStringNotContainsString('vendor/', $executive);
            self::assertStringNotContainsString('TEST-', $executive);
            self::assertStringNotContainsString('1.3.0', $executive);
        }

        $payload = $formatter->buildWebhookPayload($snapshot, $event, MessageFormatter::PROFILE_TECHNICAL, 'Store', '');
        self::assertCount(51, $payload['active_findings']);
        self::assertSame('TEST-001', $payload['active_findings'][0]['id']);
        self::assertSame(
            [
                'id' => 'TEST-051',
                'advisory_id' => 'TEST-051',
                'cves' => [],
                'severity' => Finding::SEVERITY_IMPORTANT,
                'actively_exploited' => false,
                'remediation_status' => 'available',
                'sequence_order' => 51,
                'exposure_days' => null,
            ],
            $payload['active_findings'][50]
        );
    }

    public function testLegacyThirdPartyFindingsWithoutComposerMetadataRemainIndividual(): void
    {
        $findings = [];
        foreach (['Vendor_OldCheckout', 'Vendor_OldShipping'] as $index => $module) {
            $findings[] = Finding::fromArray([
                'id' => 'LEGACY-' . $index,
                'advisory_id' => 'LEGACY-' . $index,
                'target_type' => 'third_party',
                'severity' => Finding::SEVERITY_IMPORTANT,
                'status' => Finding::STATUS_ACTIVE_EXPOSURE,
                'affected_modules' => [$module],
            ]);
        }

        $snapshot = $this->makeSummarySnapshot($findings);
        $formatter = new MessageFormatter();
        $event = AlertDeduplicator::EVENT_SECURITY_ALERT;
        foreach (['formatPlainText', 'formatHtml', 'formatTelegramHtml'] as $method) {
            $output = $formatter->$method($snapshot, $event, MessageFormatter::PROFILE_TECHNICAL);
            self::assertStringContainsString('LEGACY-0', $output);
            self::assertStringContainsString('LEGACY-1', $output);
            self::assertStringContainsString('Vendor_OldCheckout', $output);
            self::assertStringContainsString('Vendor_OldShipping', $output);
            self::assertStringNotContainsString('Fix references (per advisory)', $output);
        }
    }

    public function testTelegramReservesCoveragePostureAndReportAccessUnderUnicodePressure(): void
    {
        $long = str_repeat('🛒🧪<>&"', 300);
        $findings = [];
        for ($i = 1; $i <= 10; $i++) {
            $findings[] = $this->makeSummaryFinding($i, null, null, title: $long);
        }
        $snapshot = $this->makeSummarySnapshot($findings, $long);
        $formatter = new MessageFormatter();
        $technical = $formatter->formatTelegramHtml($snapshot, $long, MessageFormatter::PROFILE_TECHNICAL, $long, $long);
        $executive = $formatter->formatTelegramHtml($snapshot, $long, MessageFormatter::PROFILE_EXECUTIVE, $long);
        $test = $formatter->formatTestTelegramHtml('telegram', $long, $long);

        foreach ([$technical, $executive, $test] as $output) {
            self::assertTrue(mb_check_encoding($output, 'UTF-8'));
            self::assertLessThanOrEqual(3900, strlen(mb_convert_encoding($output, 'UTF-16LE', 'UTF-8')) / 2);
            foreach (['b', 'code', 'i', 'blockquote'] as $tag) {
                self::assertSame(substr_count($output, '<' . $tag . '>'), substr_count($output, '</' . $tag . '>'));
            }
        }
        self::assertStringContainsString('Scan coverage is partial', $technical);
        self::assertStringContainsString('Scan coverage is partial', $executive);
        self::assertStringContainsString('deploy_mode', $technical);
        self::assertMatchesRegularExpression('/\+\d+ more findings/', $technical);
        self::assertStringContainsString('System → Security → LockSonar', $technical);
    }

    private function makeSummaryFinding(
        int $index,
        ?string $package,
        ?string $reference,
        bool $critical = false,
        bool $knownExploited = false,
        bool $disabled = false,
        string $title = 'Advisory title'
    ): Finding {
        $id = sprintf('TEST-%03d', $index);
        $guidance = match ($package) {
            'vendor/checkout' => 'Check checkout edge rules.',
            'vendor/payment' => 'Check payment edge rules.',
            'vendor/shipping<script>' => 'Check shipping edge rules.',
            default => '',
        };
        $mitigations = $guidance !== ''
            ? [['layer' => 'edge', 'description' => $guidance . ' ' . str_repeat('Review filter coverage. ', 20)]]
            : [];
        if ($index === 24) {
            $mitigations[] = ['layer' => 'application', 'description' => 'Review the affected checkout feature.'];
        }

        return new Finding(
            $id, $id, $title, $package === null ? 'core' : 'third_party',
            $critical ? Finding::SEVERITY_CRITICAL : Finding::SEVERITY_IMPORTANT,
            null, null, [], $disabled ? Finding::STATUS_MITIGATED_BY_DISABLED_MODULE : Finding::STATUS_ACTIVE_EXPOSURE,
            false, null, false, $knownExploited, 'available', $index, [], [], [], $mitigations, [],
            false, [], [], $package === null ? 'branch-rule' : 'composer-lock',
            composerPackage: $package, installedVersion: $package !== null ? '1.0.0' : null,
            fixedVersion: $reference
        );
    }

    /** @param list<Finding> $findings */
    private function makeSummarySnapshot(array $findings, string $postureSummary = 'Review deployment mode.'): ScanSnapshot
    {
        return new ScanSnapshot(
            '2026-12-16T02:00:00Z',
            ScanSnapshot::STATUS_CRITICAL_EXPOSURE,
            new EnvironmentProfile(EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE, '2.4.9', '2.4.9', '8.4.28'),
            new FeedMetadata('1.0', 'feed', '2026-12-16T01:00:00Z', 105, true, false, '2026-12-16T02:00:00Z'),
            $findings,
            [new PostureResult('deploy_mode', 'Deploy Mode', PostureResult::STATUS_FAIL, 'PCI-DSS 4.0', $postureSummary, '')],
            coverageIssues: ['Private inventory details']
        );
    }

    public function testTelegramHtmlTruncationPreservesValidUtf8AndBalancedHtmlTagsWith30LongFindings(): void
    {
        $formatter = new MessageFormatter();
        $findings = [];
        for ($i = 1; $i <= 30; $i++) {
            $findings[] = new Finding(
                sprintf('LSN-2026-%04d', $i),
                sprintf('APSB26-%03d', $i),
                sprintf('Vulnerabilidad crítica #%d con acentos ñ € — descripción extensa %s', $i, str_repeat('detalle técnico ', 12)),
                'core',
                Finding::SEVERITY_CRITICAL,
                9.8,
                'P1',
                [sprintf('CVE-2026-%05d', 40000 + $i)],
                Finding::STATUS_ACTIVE_EXPOSURE,
                true,
                '2026-09-01',
                true,
                true,
                'PATCH_AVAILABLE',
                $i,
                [sprintf('MDVA-%05d', 50000 + $i)],
                [],
                ['Magento_Checkout', 'Magento_Webapi'],
                [
                    ['layer' => 'waf', 'description' => 'Bloquear rutas sensibles con inspección UTF-8 — regla #' . $i . ' ' . str_repeat('mitigación ', 10)],
                ],
                ['Desactivar caché no mitiga esta exposición crítica #' . $i . ' ' . str_repeat('advertencia ', 8)],
                true,
                ['Rotar claves de integración tras remediación'],
                ['https://helpx.adobe.com/security/products/magento/apsb26-001.html'],
                'code-fingerprint',
                '2026-12-01T00:00:00Z',
                15
            );
        }

        $snapshot = new ScanSnapshot(
            '2026-12-16T02:00:00+00:00',
            ScanSnapshot::STATUS_CRITICAL_EXPOSURE,
            new EnvironmentProfile(EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE, '2.4.9', '2.4.9', '8.4.28'),
            new FeedMetadata('1.0.0', 'locksonar-community-v1', '2026-12-16T01:00:00Z', 105, true, false, '2026-12-16T02:00:00Z'),
            $findings,
            []
        );

        $telegramHtml = $formatter->formatTelegramHtml(
            $snapshot,
            AlertDeduplicator::EVENT_SECURITY_ALERT,
            MessageFormatter::PROFILE_TECHNICAL
        );

        self::assertTrue(mb_check_encoding($telegramHtml, 'UTF-8'), 'Truncated Telegram HTML must remain valid UTF-8.');
        self::assertLessThanOrEqual(3900, mb_strlen($telegramHtml, 'UTF-8'));
        self::assertStringContainsString('+25 more findings — open LockSonar Dashboard for full details', $telegramHtml);

        // Verify all Telegram HTML tags (<b>, <code>, <i>, <blockquote>) are strictly balanced
        foreach (['b', 'code', 'i', 'blockquote'] as $tag) {
            $openCount = preg_match_all('/<' . $tag . '>/', $telegramHtml);
            $closeCount = preg_match_all('/<\/' . $tag . '>/', $telegramHtml);
            self::assertSame(
                $openCount,
                $closeCount,
                sprintf('Unbalanced <%s> tags in truncated Telegram HTML.', $tag)
            );
        }
    }

    private function createRichSnapshot(): ScanSnapshot
    {
        $critical = new Finding(
            'APSB25-94',
            'APSB25-94',
            'SessionReaper Improper Input Validation',
            'core',
            Finding::SEVERITY_CRITICAL,
            9.1,
            'P1',
            ['CVE-2025-54236'],
            Finding::STATUS_ACTIVE_EXPOSURE,
            true,
            '2025-10-22',
            true,
            true,
            'available',
            1,
            ['VULN-32437'],
            [],
            ['Magento_Webapi'],
            [
                ['layer' => 'waf', 'description' => 'Block unauthenticated REST session endpoints at edge WAF'],
            ],
            ['Disabling GraphQL alone does NOT mitigate REST exposure'],
            true,
            ['Invalidate active customer/admin sessions and audit /app/etc/env.php integrity'],
            ['https://helpx.adobe.com/security/products/magento/apsb25-94.html'],
            'code-fingerprint',
            '2026-12-11T02:00:00+00:00',
            5
        );

        $important = new Finding(
            'GHSA-1234',
            'GHSA-1234',
            'Third-Party Checkout Module XSS',
            'third_party',
            Finding::SEVERITY_IMPORTANT,
            7.4,
            null,
            ['CVE-2025-40001'],
            Finding::STATUS_ACTIVE_EXPOSURE,
            false,
            null,
            false,
            false,
            'available',
            2,
            [],
            [],
            [],
            [],
            [],
            false,
            [],
            [],
            'composer-lock',
            '2026-12-14T02:00:00+00:00',
            2,
            'vendor/acme/module-checkout',
            '2.1.0',
            '2.1.4'
        );

        $mitigated = new Finding(
            'APSB25-88',
            'APSB25-88',
            'Disabled Module Advisory',
            'core',
            Finding::SEVERITY_CRITICAL,
            9.0,
            'P1',
            ['CVE-2025-11111'],
            Finding::STATUS_MITIGATED_BY_DISABLED_MODULE,
            false,
            null,
            false,
            false,
            'available',
            3,
            [],
            [],
            ['Magento_GraphQl'],
            [],
            [],
            false,
            [],
            [],
            'branch-rule'
        );

        $postureFail = new PostureResult(
            'deploy_mode',
            'Production Deployment Mode',
            PostureResult::STATUS_FAIL,
            'PCI-DSS 4.0 Req 6.4',
            'Store is running in developer mode.',
            'Switch deployment mode to production via your standard release pipeline.'
        );

        $postureWarn = new PostureResult(
            'privileged_accounts_metadata',
            'Privileged Accounts Drift',
            PostureResult::STATUS_WARN,
            'PCI-DSS 4.0 Req 7.2.4',
            'Active Admin accounts increased above baseline (+1).',
            'Verify recent admin account additions.'
        );

        $posturePass = new PostureResult(
            'env_file_hygiene',
            'Env File Hygiene',
            PostureResult::STATUS_PASS,
            'PCI-DSS 4.0 Req 3.5',
            'Permissions are compliant.',
            'No action required.'
        );

        return new ScanSnapshot(
            '2026-12-16T02:00:00+00:00',
            ScanSnapshot::STATUS_CRITICAL_EXPOSURE,
            new EnvironmentProfile(
                EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE,
                '2.4.9',
                '2.4.9',
                '8.4.28'
            ),
            new FeedMetadata(
                '1.0',
                'locksonar-community',
                '2026-12-16T01:00:00+00:00',
                105,
                true,
                false,
                '2026-12-16T02:00:00+00:00'
            ),
            [$critical, $important, $mitigated],
            [$postureFail, $postureWarn, $posturePass]
        );
    }
}
