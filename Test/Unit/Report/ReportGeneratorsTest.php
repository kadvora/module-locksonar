<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Report;

use Kadvora\LockSonar\Api\Data\EnvironmentProfile;
use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Model\Report\ExecutiveReportGenerator;
use Kadvora\LockSonar\Model\Report\TechnicalBriefGenerator;
use PHPUnit\Framework\TestCase;

final class ReportGeneratorsTest extends TestCase
{
    /** @var list<string> */
    private const FORBIDDEN_COMMANDS = [
        'composer update',
        'composer require',
        'patch -p1',
        'git apply',
        'setup:upgrade',
    ];

    public function testTechnicalBriefMarkdownContainsExpectedSectionsAndZeroForbiddenCommands(): void
    {
        $snapshot = $this->createRichSnapshot();
        $generator = new TechnicalBriefGenerator();

        $markdown = $generator->generateMarkdown($snapshot, 'Acme EU Production');

        self::assertStringContainsString('# LockSonar Security Technical Brief — Acme EU Production', $markdown);
        self::assertStringContainsString('## 1. Environment & Threat Intelligence Verification', $markdown);
        self::assertStringContainsString('## 2. Prioritized Advisories & Chronological Remediation Sequence', $markdown);
        self::assertStringContainsString('## 3. Defensive Posture Audit (PCI-DSS 4.0)', $markdown);
        self::assertStringContainsString('APSB24-40', $markdown);
        self::assertStringContainsString('CVE-2024-34102', $markdown);
        self::assertStringContainsString('Code Fingerprint Discrepancy', $markdown);
        self::assertStringContainsString('Verified Defensive Mitigations (By Layer)', $markdown);
        self::assertStringContainsString('Ineffective Workarounds to Avoid', $markdown);
        self::assertStringContainsString('Post-Patch Hygiene & Compromise Verification Checklist', $markdown);
        self::assertStringContainsString('14 day(s)', $markdown);
        self::assertStringContainsString('PCI-DSS 4.0 Req 6.4.3 / 11.6.1', $markdown);
        self::assertStringContainsString('https://helpx.adobe.com/security/products/magento/apsb24-40.html', $markdown);

        // Chronological sequence ordering (#1 must appear before #2)
        $posFirst = strpos($markdown, '### #1 — APSB24-40');
        $posSecond = strpos($markdown, '### #2 — APSB25-50');
        self::assertIsInt($posFirst);
        self::assertIsInt($posSecond);
        self::assertLessThan($posSecond, $posFirst);

        // Internal server paths must be redacted
        self::assertStringNotContainsString('/var/www/html', $markdown);
        self::assertStringNotContainsString('/home/deploy', $markdown);

        $this->assertNoForbiddenCommands($markdown);
    }

    public function testTechnicalBriefJsonIsValidAndDeploymentAgnostic(): void
    {
        $snapshot = $this->createRichSnapshot();
        $generator = new TechnicalBriefGenerator();

        $json = $generator->generateJson($snapshot, 'Acme EU Production');
        $decoded = json_decode($json, true);

        self::assertIsArray($decoded);
        self::assertSame('locksonar_technical_brief', $decoded['report_type'] ?? null);
        self::assertSame('Acme EU Production', $decoded['store_label'] ?? null);
        self::assertSame(ScanSnapshot::STATUS_CRITICAL_EXPOSURE, $decoded['overall_status'] ?? null);
        self::assertCount(3, $decoded['findings'] ?? []);
        self::assertSame('APSB24-40', $decoded['findings'][0]['advisory_id'] ?? null);
        self::assertTrue($decoded['findings'][0]['code_fingerprint_discrepancy'] ?? false);
        self::assertSame('APSB25-50', $decoded['findings'][1]['advisory_id'] ?? null);
        self::assertCount(2, $decoded['posture_checks'] ?? []);

        self::assertStringNotContainsString('/var/www/html', $json);
        $this->assertNoForbiddenCommands($json);
    }

    public function testExecutiveReportHtmlIsPrintableScriptFreeAndPathRedacted(): void
    {
        $snapshot = $this->createRichSnapshot();
        $generator = new ExecutiveReportGenerator();

        $html = $generator->generateHtml($snapshot, 'Acme <EU> Production');

        self::assertStringContainsString('<!DOCTYPE html>', $html);
        self::assertStringContainsString('@media print', $html);
        self::assertStringContainsString('Executive Security &amp; PCI-DSS 4.0 Report', $html);
        self::assertStringContainsString('Acme &lt;EU&gt; Production', $html);
        self::assertStringContainsString('CRITICAL EXPOSURE', $html);
        self::assertStringContainsString('ED25519 VERIFIED', $html);
        self::assertStringContainsString('APSB24-40', $html);
        self::assertStringContainsString('PCI-DSS 4.0 Req 6.4.3 / 11.6.1', $html);
        self::assertStringContainsString('ACTIVELY EXPLOITED', $html);
        self::assertStringContainsString('CISA KEV', $html);

        // Strict CSP & security invariants: zero <script>, zero inline event handlers, zero server paths
        self::assertStringNotContainsString('<script', strtolower($html));
        self::assertStringNotContainsString('onclick=', strtolower($html));
        self::assertStringNotContainsString('/var/www/html', $html);
        self::assertStringNotContainsString('/home/deploy', $html);

        $this->assertNoForbiddenCommands($html);
    }

    public function testExecutiveReportRendersProtectedStateCleanly(): void
    {
        $snapshot = new ScanSnapshot(
            '2026-05-01T10:00:00Z',
            ScanSnapshot::STATUS_PROTECTED,
            new EnvironmentProfile(
                EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE,
                '2.4.9',
                '2.4.9',
                '8.4.5',
                [],
                ['cweagans/composer-patches']
            ),
            new FeedMetadata(
                '1.0.0',
                'locksonar-community-v1',
                '2026-05-01T09:00:00Z',
                2026050101,
                true,
                false,
                '2026-05-01T10:00:00Z'
            ),
            [],
            [
                new PostureResult(
                    'deploy_mode',
                    'Application Deployment Mode',
                    PostureResult::STATUS_PASS,
                    'PCI-DSS 4.0 Req 2.2.7',
                    'Application is running in production mode.',
                    'Maintain production mode across all live nodes.'
                ),
            ]
        );

        $html = (new ExecutiveReportGenerator())->generateHtml($snapshot, 'Clean Store');

        self::assertStringContainsString('PROTECTED', $html);
        self::assertStringContainsString('No active or mitigated vulnerability findings', $html);
        self::assertStringNotContainsString('<script', strtolower($html));
        $this->assertNoForbiddenCommands($html);
    }

    public function testReportGeneratorsSanitizeForbiddenCommandsAndExposeValidStylesheetSha256(): void
    {
        $dirtyFinding = new Finding(
            'dirty-1',
            'APSB26-DIRTY',
            'Fix via composer update or patch -p1 immediately',
            'core',
            Finding::SEVERITY_CRITICAL,
            9.5,
            'P1',
            ['CVE-2026-99999'],
            Finding::STATUS_ACTIVE_EXPOSURE,
            true,
            '2026-01-01',
            true,
            true,
            'PATCH_AVAILABLE',
            1,
            ['MDVA-99999'],
            [],
            ['Magento_Webapi'],
            [
                ['layer' => 'waf', 'description' => 'Do not run git apply or composer require in production.'],
            ],
            ['Running setup:upgrade will not close this hole.'],
            true,
            ['Avoid composer update during incident triage.'],
            ['https://helpx.adobe.com/security/products/magento/apsb26-dirty.html'],
            'branch-rule',
            '2026-05-01T00:00:00Z',
            1
        );

        $snapshot = new ScanSnapshot(
            '2026-05-01T10:00:00Z',
            ScanSnapshot::STATUS_CRITICAL_EXPOSURE,
            new EnvironmentProfile(EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE, '2.4.9', '2.4.9', '8.4.28'),
            new FeedMetadata('1.0.0', 'locksonar-community-v1', '2026-05-01T09:00:00Z', 100, true, false, '2026-05-01T10:00:00Z'),
            [$dirtyFinding],
            [
                new PostureResult(
                    'deploy_mode',
                    'Deploy Mode',
                    PostureResult::STATUS_FAIL,
                    'PCI-DSS 4.0',
                    'Never execute setup:upgrade or patch -p1 directly.',
                    'Avoid composer require and git apply on live webheads.'
                ),
            ]
        );

        $briefGen = new TechnicalBriefGenerator();
        $execGen = new ExecutiveReportGenerator();

        $md = $briefGen->generateMarkdown($snapshot, 'Store');
        $json = $briefGen->generateJson($snapshot, 'Store');
        $html = $execGen->generateHtml($snapshot, 'Store');

        $this->assertNoForbiddenCommands($md);
        $this->assertNoForbiddenCommands($json);
        $this->assertNoForbiddenCommands($html);

        // Verify ExecutiveReportGenerator::getStylesheetSha256() matches the embedded <style> block exactly
        self::assertMatchesRegularExpression('/<style>(.*?)<\/style>/s', $html);
        preg_match('/<style>(.*?)<\/style>/s', $html, $matches);
        self::assertSame(
            base64_encode(hash('sha256', $matches[1], true)),
            $execGen->getStylesheetSha256()
        );
    }

    private function createRichSnapshot(): ScanSnapshot
    {
        $findingSecond = new Finding(
            'apsb25-50',
            'APSB25-50',
            'Isolated security patch follow-up advisory',
            'core',
            Finding::SEVERITY_IMPORTANT,
            7.5,
            '2',
            ['CVE-2025-50001'],
            Finding::STATUS_ACTIVE_EXPOSURE,
            false,
            null,
            false,
            false,
            'MITIGATION_ONLY',
            2,
            ['VULN-30111'],
            ['VULN-27015'],
            ['Magento_Webapi'],
            [
                ['layer' => 'waf', 'description' => 'Restrict unauthenticated REST schema probing at edge WAF.'],
            ],
            ['Clearing cache alone does not resolve this exposure.'],
            false,
            [],
            ['https://helpx.adobe.com/security/products/magento/apsb25-50.html'],
            'branch-rule',
            '2026-04-28T00:00:00Z',
            3
        );

        $findingFirst = new Finding(
            'apsb24-40',
            'APSB24-40',
            'CosmicSting XML External Entity (XXE) Vulnerability',
            'core',
            Finding::SEVERITY_CRITICAL,
            9.8,
            '1',
            ['CVE-2024-34102'],
            Finding::STATUS_ACTIVE_EXPOSURE,
            true,
            '2024-06-20',
            true,
            true,
            'PATCH_AVAILABLE',
            1,
            ['VULN-27015'],
            [],
            ['Magento_Webapi'],
            [
                ['layer' => 'waf', 'description' => 'Block malformed XML entity declarations on guest estimate endpoints.'],
                ['layer' => 'application_config', 'description' => 'Review XML deserialization boundaries and monitor logs.'],
            ],
            ['Changing admin URL does not block guest REST API exploitation.'],
            true,
            [
                'Rotate encryption keys after remediation using your standard key rotation procedure.',
                'Audit admin user accounts and OAuth integrations for unauthorized additions.',
            ],
            ['https://helpx.adobe.com/security/products/magento/apsb24-40.html'],
            'code-fingerprint',
            '2026-04-17T00:00:00Z',
            14
        );

        $thirdPartyFinding = new Finding(
            'tp-vendor-ext-1',
            'GHSA-xxxx-yyyy-zzzz',
            'Third-party extension input validation flaw',
            'third_party',
            Finding::SEVERITY_MODERATE,
            6.1,
            null,
            ['CVE-2025-12345'],
            Finding::STATUS_MITIGATED_BY_DISABLED_MODULE,
            false,
            null,
            false,
            false,
            'UPGRADE_REQUIRED',
            0,
            [],
            [],
            ['Vendor_Example'],
            [],
            [],
            false,
            [],
            ['https://github.com/advisories/GHSA-xxxx-yyyy-zzzz'],
            'composer-lock',
            null,
            null,
            'vendor/module-example',
            '1.2.3',
            '1.2.4',
            '2026-03-10'
        );

        return new ScanSnapshot(
            '2026-05-01T12:00:00Z',
            ScanSnapshot::STATUS_CRITICAL_EXPOSURE,
            new EnvironmentProfile(
                EnvironmentProfile::DIST_MAGENTO_OPEN_SOURCE,
                '2.4.7-p1',
                '2.4.7',
                '8.3.12',
                ['magento/quality-patches'],
                ['magento/quality-patches']
            ),
            new FeedMetadata(
                '1.0.0',
                'locksonar-community-v1',
                '2026-05-01T11:30:00Z',
                2026050101,
                true,
                false,
                '2026-05-01T12:00:00Z'
            ),
            [$findingSecond, $findingFirst, $thirdPartyFinding],
            [
                new PostureResult(
                    'checkout_strict_csp',
                    'Checkout Strict CSP Enforcement',
                    PostureResult::STATUS_FAIL,
                    'PCI-DSS 4.0 Req 6.4.3 / 11.6.1',
                    'Checkout CSP is currently in report-only mode near /var/www/html/app/etc/config.php.',
                    'Enable strict CSP enforcement on payment and checkout pages.'
                ),
                new PostureResult(
                    'deploy_mode',
                    'Application Deployment Mode',
                    PostureResult::STATUS_PASS,
                    'PCI-DSS 4.0 Req 2.2.7',
                    'Production mode is active.',
                    'Keep production mode enabled in live environments.'
                ),
            ],
            [
                'Checked local mirror under /var/www/html/var/cache and /home/deploy/mirror.',
            ]
        );
    }

    private function assertNoForbiddenCommands(string $output): void
    {
        $lower = strtolower($output);
        foreach (self::FORBIDDEN_COMMANDS as $command) {
            self::assertStringNotContainsString(
                $command,
                $lower,
                sprintf('Report output must not contain forbidden deployment command "%s".', $command)
            );
        }
    }
}
