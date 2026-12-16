<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Report;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;

final class ExecutiveReportGenerator
{
    /**
     * Deployment/patching command patterns strictly prohibited by Scope OUT.
     */
    private const FORBIDDEN_COMMAND_PATTERNS = [
        '/\bcomposer\s+update\b/i',
        '/\bcomposer\s+require\b/i',
        '/\bpatch\s+-p1\b/i',
        '/\bgit\s+apply\b/i',
        '/\bsetup:upgrade\b/i',
    ];

    public function getStylesheetSha256(): string
    {
        return base64_encode(hash('sha256', $this->getStylesheet(), true));
    }

    public function generateHtml(ScanSnapshot $snapshot, string $storeLabel = 'Magento Store'): string
    {
        $label = $this->sanitizeDynamicText(trim($storeLabel) !== '' ? trim($storeLabel) : 'Magento Store');
        $env = $snapshot->getEnvironment();
        $feed = $snapshot->getFeed();
        $findings = $snapshot->getFindings();
        $postureResults = $snapshot->getPostureResults();

        $activeExposures = 0;
        $criticalActive = 0;
        $activelyExploited = 0;
        $mitigatedDisabled = 0;
        foreach ($findings as $finding) {
            if ($finding->getStatus() === Finding::STATUS_ACTIVE_EXPOSURE) {
                $activeExposures++;
                if ($finding->getSeverity() === Finding::SEVERITY_CRITICAL) {
                    $criticalActive++;
                }
                if ($finding->isActivelyExploited() || $finding->isCisaKev()) {
                    $activelyExploited++;
                }
            } elseif ($finding->getStatus() === Finding::STATUS_MITIGATED_BY_DISABLED_MODULE) {
                $mitigatedDisabled++;
            }
        }

        $posturePass = 0;
        $postureWarn = 0;
        $postureFail = 0;
        foreach ($postureResults as $result) {
            if ($result->getStatus() === PostureResult::STATUS_PASS) {
                $posturePass++;
            } elseif ($result->getStatus() === PostureResult::STATUS_FAIL) {
                $postureFail++;
            } else {
                $postureWarn++;
            }
        }

        $overall = $snapshot->getOverallStatus();
        $statusMeta = match ($overall) {
            ScanSnapshot::STATUS_PROTECTED => [
                'label' => 'PROTECTED',
                'tone' => 'pass',
                'summary' => 'No active security exposures were detected against the cryptographically verified threat feed, and baseline defensive posture checks are healthy.',
            ],
            ScanSnapshot::STATUS_CRITICAL_EXPOSURE => [
                'label' => 'CRITICAL EXPOSURE',
                'tone' => 'fail',
                'summary' => 'Immediate attention is required. Active high-impact vulnerabilities or critical defensive posture failures were identified in this environment.',
            ],
            default => [
                'label' => 'MAINTENANCE NEEDED',
                'tone' => 'warn',
                'summary' => 'Non-critical security advisories, stale threat intelligence, or PCI-DSS 4.0 defensive posture warnings require scheduled maintenance review.',
            ],
        };

        $findingsRowsHtml = $this->renderFindingsSection($findings);
        $postureRowsHtml = $this->renderPostureSection($postureResults);
        $warningsHtml = $this->renderWarningsSection($snapshot->getErrors());

        $sigBadgeClass = $feed->isSignatureValid() ? 'badge-pass' : 'badge-fail';
        $sigBadgeText = $feed->isSignatureValid() ? 'ED25519 VERIFIED' : 'SIGNATURE UNVERIFIED';
        $freshBadgeClass = $feed->isStale() ? 'badge-warn' : 'badge-info';
        $freshBadgeText = $feed->isStale() ? 'STALE_FEED' : 'CURRENT';

        $platformSummary = sprintf(
            '%s %s (Branch %s · PHP %s)',
            $this->formatDistributionLabel($env->getDistribution()),
            $env->getBaseVersion() !== '' ? $env->getBaseVersion() : 'unknown',
            $env->getBranch() !== '' ? $env->getBranch() : 'unknown',
            $env->getPhpVersion()
        );
        $assessmentUtc = $this->formatUtcDateTime($snapshot->getScannedAt());

        return '<!DOCTYPE html>' . "\n"
            . '<html lang="en">' . "\n"
            . '<head>' . "\n"
            . '  <meta charset="UTF-8">' . "\n"
            . '  <meta name="viewport" content="width=device-width, initial-scale=1.0">' . "\n"
            . '  <link rel="icon" href="data:,">' . "\n"
            . '  <title>LockSonar Executive Security &amp; PCI-DSS 4.0 Report — ' . $this->e($label) . '</title>' . "\n"
            . '  <style>' . $this->getStylesheet() . '</style>' . "\n"
            . '</head>' . "\n"
            . '<body>' . "\n"
            . '  <div class="report-shell">' . "\n"
            . '    <header class="report-header">' . "\n"
            . '      <div class="report-brand">' . "\n"
            . '        <svg class="report-brand-mark" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="32" height="32" fill="none" aria-hidden="true">' . "\n"
            . '          <path d="M 12.5 30 V 20.5 A 8.5 8.5 0 0 1 29.5 20.5 V 30" stroke="#0F172A" stroke-width="4.8" stroke-linecap="round" />' . "\n"
            . '          <path fill-rule="evenodd" d="M 12 29.5 H 30 A 7 7 0 0 1 37 36.5 V 49.5 A 7 7 0 0 1 30 56.5 H 12 A 7 7 0 0 1 5 49.5 V 36.5 A 7 7 0 0 1 12 29.5 Z M 23 47.0 A 5.8 5.8 0 1 0 19 47.0 V 48.6 A 2 2 0 0 0 23 48.6 Z" fill="#0F172A" />' . "\n"
            . '          <circle cx="21" cy="41.5" r="3" fill="#0F766E" />' . "\n"
            . '          <path d="M 38.2 18.7 A 28.5 28.5 0 0 1 49.5 41.0" stroke="#0F766E" stroke-width="4.4" stroke-linecap="round" />' . "\n"
            . '          <path d="M 38.9 9.1 A 37 37 0 0 1 57.9 44.1" stroke="#0284C7" stroke-width="4.4" stroke-linecap="round" />' . "\n"
            . '        </svg>' . "\n"
            . '        <div>' . "\n"
            . '          <div class="eyebrow">LOCKSONAR · PASSIVE SECURITY &amp; COMPLIANCE EVIDENCE</div>' . "\n"
            . '          <h1>Executive Security &amp; PCI-DSS 4.0 Report</h1>' . "\n"
            . '          <p class="subtitle">' . $this->e($label) . ' · ' . $this->e($platformSummary) . '</p>' . "\n"
            . '        </div>' . "\n"
            . '      </div>' . "\n"
            . '      <div class="header-meta">' . "\n"
            . '        <div class="meta-row"><span>Assessment UTC</span><strong class="nowrap">' . $this->e($assessmentUtc) . '</strong></div>' . "\n"
            . '        <div class="meta-row"><span>Threat Feed</span><strong class="nowrap">' . $this->e($feed->getFeedId() !== '' ? $feed->getFeedId() : 'n/a') . ' #' . $feed->getSequenceNumber() . '</strong></div>' . "\n"
            . '        <div class="meta-row"><span>Cryptographic Proof</span><span class="badge-group"><span class="badge ' . $sigBadgeClass . '">' . $sigBadgeText . '</span> <span class="badge ' . $freshBadgeClass . '">' . $freshBadgeText . '</span></span></div>' . "\n"
            . '      </div>' . "\n"
            . '    </header>' . "\n"
            . '    <main>' . "\n"
            . '      <section class="status-banner status-' . $statusMeta['tone'] . '">' . "\n"
            . '        <div class="status-pill">' . $statusMeta['label'] . '</div>' . "\n"
            . '        <p>' . $this->e($statusMeta['summary']) . '</p>' . "\n"
            . '      </section>' . "\n"
            . '      <section class="kpi-grid">' . "\n"
            . '        <article class="kpi-card">' . "\n"
            . '          <span class="kpi-label">Active Exposures</span>' . "\n"
            . '          <strong class="kpi-value ' . ($activeExposures > 0 ? 'tone-fail' : 'tone-pass') . '">' . $activeExposures . '</strong>' . "\n"
            . '          <span class="kpi-foot">' . $criticalActive . ' critical · ' . $activelyExploited . ' exploited / KEV</span>' . "\n"
            . '        </article>' . "\n"
            . '        <article class="kpi-card">' . "\n"
            . '          <span class="kpi-label">Mitigated by Architecture</span>' . "\n"
            . '          <strong class="kpi-value tone-info">' . $mitigatedDisabled . '</strong>' . "\n"
            . '          <span class="kpi-foot">Affected modules disabled in deployment</span>' . "\n"
            . '        </article>' . "\n"
            . '        <article class="kpi-card">' . "\n"
            . '          <span class="kpi-label">PCI-DSS 4.0 Posture</span>' . "\n"
            . '          <strong class="kpi-value ' . ($postureFail > 0 ? 'tone-fail' : ($postureWarn > 0 ? 'tone-warn' : 'tone-pass')) . '">' . $posturePass . '/' . count($postureResults) . '</strong>' . "\n"
            . '          <span class="kpi-foot">' . $postureFail . ' fail · ' . $postureWarn . ' warn</span>' . "\n"
            . '        </article>' . "\n"
            . '        <article class="kpi-card">' . "\n"
            . '          <span class="kpi-label">Feed Integrity</span>' . "\n"
            . '          <strong class="kpi-value ' . ($feed->isSignatureValid() && !$feed->isStale() ? 'tone-pass' : 'tone-warn') . '">' . ($feed->isSignatureValid() ? 'Valid' : 'Check') . '</strong>' . "\n"
            . '          <span class="kpi-foot">Ed25519 · Anti-rollback seq #' . $feed->getSequenceNumber() . '</span>' . "\n"
            . '        </article>' . "\n"
            . '      </section>' . "\n"
            . $warningsHtml
            . '      <section class="report-section">' . "\n"
            . '        <h2>1. Vulnerability &amp; Patch Exposure Overview</h2>' . "\n"
            . '        <p class="section-intro">Prioritized list of applicable core platform advisories, isolated security patches, and third-party extension exposures detected via read-only inspection.</p>' . "\n"
            . $findingsRowsHtml
            . '      </section>' . "\n"
            . '      <section class="report-section">' . "\n"
            . '        <h2>2. Defensive Posture Compliance (PCI-DSS 4.0)</h2>' . "\n"
            . '        <p class="section-intro">Configuration hygiene and compensating controls assessed passively without reading secrets or mutating application state.</p>' . "\n"
            . $postureRowsHtml
            . '      </section>' . "\n"
            . '    </main>' . "\n"
            . '    <footer class="report-footer">' . "\n"
            . '      <p><strong>Audit Scope &amp; Privacy Guarantee:</strong> Generated by LockSonar in strict read-only mode. No environment secrets, credentials, payment data, or internal server filesystem paths are included in this document. Remediation must follow your approved engineering release process.</p>' . "\n"
            . '      <p class="print-hint">Use your browser\'s Print dialog (Ctrl+P / Cmd+P) and choose "Save as PDF" for archival or client delivery.</p>' . "\n"
            . '    </footer>' . "\n"
            . '  </div>' . "\n"
            . '</body>' . "\n"
            . '</html>' . "\n";
    }

    /**
     * @param list<Finding> $findings
     */
    private function renderFindingsSection(array $findings): string
    {
        if ($findings === []) {
            return '      <div class="empty-state">No active or mitigated vulnerability findings were detected in this assessment.</div>' . "\n";
        }

        $rows = [];
        foreach ($findings as $finding) {
            $severityClass = match (strtoupper($finding->getSeverity())) {
                Finding::SEVERITY_CRITICAL => 'badge-fail',
                'HIGH', Finding::SEVERITY_IMPORTANT => 'badge-warn',
                default => 'badge-info',
            };
            $statusClass = match ($finding->getStatus()) {
                Finding::STATUS_ACTIVE_EXPOSURE => 'badge-fail',
                Finding::STATUS_MITIGATED_BY_DISABLED_MODULE => 'badge-info',
                Finding::STATUS_PATCHED => 'badge-pass',
                default => 'badge-neutral',
            };

            $flags = [];
            if ($finding->isActivelyExploited()) {
                $flags[] = '<span class="badge badge-fail">ACTIVELY EXPLOITED</span>';
            }
            if ($finding->isCisaKev()) {
                $flags[] = '<span class="badge badge-fail">CISA KEV</span>';
            }
            if (strtoupper($finding->getRemediationStatus()) === 'MITIGATION_ONLY') {
                $flags[] = '<span class="badge badge-warn">MITIGATION ONLY</span>';
            }
            if ($finding->getTargetType() !== 'core') {
                $flags[] = '<span class="badge badge-neutral">THIRD-PARTY</span>';
            }

            $cveHtml = '<div class="muted">—</div>';
            if ($finding->getCves() !== []) {
                $cveTokens = [];
                foreach ($finding->getCves() as $cve) {
                    $cveTokens[] = '<span class="cve-token">' . $this->e($this->sanitizeDynamicText($cve)) . '</span>';
                }
                $cveHtml = '<div class="cve-list">' . implode(' ', $cveTokens) . '</div>';
            }
            $exposure = $finding->getExposureDays() !== null
                ? sprintf('%d day(s)', $finding->getExposureDays())
                : '—';

            $remediationNote = strtoupper($finding->getRemediationStatus()) === 'MITIGATION_ONLY'
                ? 'Apply layered defensive mitigations until vendor releases an official fix.'
                : ($finding->getPatchIdentifiers() !== []
                    ? 'Vendor patch reference: ' . implode(', ', $finding->getPatchIdentifiers())
                    : ($finding->getFixedVersion() !== null
                        ? 'Coordinate vendor release upgrade to ' . $finding->getFixedVersion()
                        : 'Coordinate remediation per official vendor bulletin.'));

            $rows[] = '            <tr>' . "\n"
                . '              <td class="advisory-cell"><strong class="advisory-id">' . $this->e($this->sanitizeDynamicText($finding->getAdvisoryId() !== '' ? $finding->getAdvisoryId() : $finding->getId())) . '</strong>' . $cveHtml . '</td>' . "\n"
                . '              <td><div>' . $this->e($this->sanitizeDynamicText($finding->getTitle())) . '</div>'
                . ($flags !== [] ? '<div class="flag-row">' . implode(' ', $flags) . '</div>' : '')
                . '</td>' . "\n"
                . '              <td class="nowrap"><span class="badge ' . $severityClass . '">' . $this->e($finding->getSeverity()) . '</span></td>' . "\n"
                . '              <td class="nowrap"><span class="badge ' . $statusClass . '">' . $this->e($this->formatStatusLabel($finding->getStatus())) . '</span></td>' . "\n"
                . '              <td class="nowrap">' . $this->e($exposure) . '</td>' . "\n"
                . '              <td>' . $this->e($this->sanitizeDynamicText($remediationNote)) . '</td>' . "\n"
                . '            </tr>';
        }

        return '        <div class="table-wrap">' . "\n"
            . '          <table class="data-table">' . "\n"
            . '            <thead>' . "\n"
            . '              <tr>' . "\n"
            . '                <th scope="col">Advisory / CVE</th>' . "\n"
            . '                <th scope="col">Description &amp; Risk Signals</th>' . "\n"
            . '                <th scope="col">Severity</th>' . "\n"
            . '                <th scope="col">Status</th>' . "\n"
            . '                <th scope="col">Exposure</th>' . "\n"
            . '                <th scope="col">Guidance</th>' . "\n"
            . '              </tr>' . "\n"
            . '            </thead>' . "\n"
            . '            <tbody>' . "\n"
            . implode("\n", $rows) . "\n"
            . '            </tbody>' . "\n"
            . '          </table>' . "\n"
            . '        </div>' . "\n";
    }

    /**
     * @param list<PostureResult> $postureResults
     */
    private function renderPostureSection(array $postureResults): string
    {
        if ($postureResults === []) {
            return '      <div class="empty-state">No defensive posture checks were recorded in this snapshot.</div>' . "\n";
        }

        $rows = [];
        foreach ($postureResults as $result) {
            $badgeClass = match ($result->getStatus()) {
                PostureResult::STATUS_PASS => 'badge-pass',
                PostureResult::STATUS_FAIL => 'badge-fail',
                default => 'badge-warn',
            };

            $rows[] = '            <tr>' . "\n"
                . '              <td><strong>' . $this->e($this->sanitizeDynamicText($result->getTitle())) . '</strong><br><span class="muted">' . $this->e($this->sanitizeDynamicText($result->getPciReference())) . '</span></td>' . "\n"
                . '              <td class="nowrap"><span class="badge ' . $badgeClass . '">' . $this->e($result->getStatus()) . '</span></td>' . "\n"
                . '              <td>' . $this->e($this->sanitizeDynamicText($result->getSummary())) . '</td>' . "\n"
                . '              <td>' . $this->e($this->sanitizeDynamicText($result->getRemediation())) . '</td>' . "\n"
                . '            </tr>';
        }

        return '        <div class="table-wrap">' . "\n"
            . '          <table class="data-table">' . "\n"
            . '            <thead>' . "\n"
            . '              <tr>' . "\n"
            . '                <th scope="col">Control &amp; PCI-DSS Reference</th>' . "\n"
            . '                <th scope="col">Result</th>' . "\n"
            . '                <th scope="col">Observed State</th>' . "\n"
            . '                <th scope="col">Recommended Action</th>' . "\n"
            . '              </tr>' . "\n"
            . '            </thead>' . "\n"
            . '            <tbody>' . "\n"
            . implode("\n", $rows) . "\n"
            . '            </tbody>' . "\n"
            . '          </table>' . "\n"
            . '        </div>' . "\n";
    }

    /**
     * @param list<string> $errors
     */
    private function renderWarningsSection(array $errors): string
    {
        if ($errors === []) {
            return '';
        }

        $items = [];
        foreach ($errors as $error) {
            $items[] = '        <li>' . $this->e($this->sanitizeDynamicText($error)) . '</li>';
        }

        return '    <section class="warning-box">' . "\n"
            . '      <strong>Assessment Notices:</strong>' . "\n"
            . '      <ul>' . "\n"
            . implode("\n", $items) . "\n"
            . '      </ul>' . "\n"
            . '    </section>' . "\n";
    }

    private function formatDistributionLabel(string $distribution): string
    {
        return match (strtolower(trim($distribution))) {
            'magento-open-source', 'open_source' => 'Magento Open Source',
            'mage-os', 'mage_os' => 'Mage-OS',
            'adobe-commerce', 'adobe_commerce', 'adobe-commerce-cloud', 'adobe_commerce_cloud' => 'Adobe Commerce',
            default => 'Magento Platform',
        };
    }

    private function formatUtcDateTime(string $isoTimestamp): string
    {
        $trimmed = trim($isoTimestamp);
        if ($trimmed === '') {
            return 'n/a';
        }

        try {
            $dt = new \DateTimeImmutable($trimmed);
            return $dt->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i') . ' UTC';
        } catch (\Throwable) {
            return $trimmed;
        }
    }

    private function formatStatusLabel(string $status): string
    {
        return match ($status) {
            Finding::STATUS_ACTIVE_EXPOSURE => 'ACTIVE EXPOSURE',
            Finding::STATUS_MITIGATED_BY_DISABLED_MODULE => 'MITIGATED (DISABLED)',
            Finding::STATUS_PATCHED => 'PATCHED',
            default => $status,
        };
    }

    private function sanitizeDynamicText(string $text): string
    {
        $sanitized = $this->sanitizeServerPaths($text);
        foreach (self::FORBIDDEN_COMMAND_PATTERNS as $pattern) {
            $replaced = preg_replace($pattern, '[deployment-action-redacted]', $sanitized);
            if (is_string($replaced)) {
                $sanitized = $replaced;
            }
        }

        return $sanitized;
    }

    private function sanitizeServerPaths(string $text): string
    {
        $sanitized = preg_replace(
            '#(?<![A-Za-z0-9_])/(?:var|home|srv|opt|usr|etc|root|tmp|mnt|app)/[^\s"\'<>|;]+#',
            '[redacted-path]',
            $text
        );

        return is_string($sanitized) ? $sanitized : $text;
    }

    private function e(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    private function getStylesheet(): string
    {
        return <<<'CSS'
:root {
  --ink: #0f172a;
  --ink-muted: #475569;
  --surface: #ffffff;
  --surface-alt: #f8fafc;
  --border: #e2e8f0;
  --fail: #b91c1c;
  --fail-bg: #fef2f2;
  --warn: #b45309;
  --warn-bg: #fffbeb;
  --pass: #047857;
  --pass-bg: #ecfdf5;
  --info: #0369a1;
  --info-bg: #f0f9ff;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  font-size: 13px;
  line-height: 1.5;
  font-variant-numeric: tabular-nums;
  color: var(--ink);
  background: #f1f5f9;
}
.report-shell {
  max-width: 1040px;
  margin: 0 auto;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 32px 36px;
}
.report-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 24px;
  border-bottom: 2px solid var(--ink);
  padding-bottom: 18px;
  margin-bottom: 20px;
}
.report-brand {
  display: flex;
  align-items: flex-start;
  gap: 14px;
  min-width: 0;
}
.report-brand-mark {
  display: block;
  width: 32px;
  height: 32px;
  margin-top: 2px;
  flex-shrink: 0;
}
.eyebrow {
  font-size: 10px;
  letter-spacing: 0.1em;
  font-weight: 700;
  color: var(--info);
  text-transform: uppercase;
  margin-bottom: 4px;
}
h1 {
  margin: 0 0 4px 0;
  font-size: 22px;
  line-height: 1.2;
  color: var(--ink);
}
h2 {
  margin: 0 0 6px 0;
  font-size: 16px;
  color: var(--ink);
}
.subtitle {
  margin: 0;
  color: var(--ink-muted);
  font-size: 13px;
}
.header-meta {
  min-width: 280px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 10px 14px;
}
.meta-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding: 3px 0;
  font-size: 12px;
}
.meta-row span:first-child { color: var(--ink-muted); }
.status-banner {
  display: flex;
  align-items: center;
  gap: 16px;
  padding: 14px 18px;
  border-radius: 6px;
  border: 1px solid var(--border);
  margin-bottom: 20px;
}
.status-banner p { margin: 0; }
.status-pass { background: var(--pass-bg); border-color: #a7f3d0; }
.status-warn { background: var(--warn-bg); border-color: #fde68a; }
.status-fail { background: var(--fail-bg); border-color: #fecaca; }
.status-pill {
  font-weight: 800;
  font-size: 11px;
  letter-spacing: 0.06em;
  padding: 5px 10px;
  border-radius: 4px;
  color: #ffffff;
  white-space: nowrap;
}
.status-pass .status-pill { background: var(--pass); }
.status-warn .status-pill { background: var(--warn); }
.status-fail .status-pill { background: var(--fail); }
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  margin-bottom: 24px;
}
.kpi-card {
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 14px;
  break-inside: avoid;
}
.kpi-label {
  display: block;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--ink-muted);
  font-weight: 600;
}
.kpi-value {
  display: block;
  font-size: 24px;
  line-height: 1.25;
  margin: 4px 0;
}
.kpi-foot {
  display: block;
  font-size: 11px;
  color: var(--ink-muted);
}
.tone-pass { color: var(--pass); }
.tone-warn { color: var(--warn); }
.tone-fail { color: var(--fail); }
.tone-info { color: var(--info); }
.warning-box {
  background: var(--warn-bg);
  border: 1px solid #fde68a;
  border-radius: 6px;
  padding: 12px 16px;
  margin-bottom: 20px;
}
.warning-box ul { margin: 6px 0 0 18px; padding: 0; }
.report-section { margin-top: 24px; }
.section-intro { margin: 0 0 12px 0; color: var(--ink-muted); }
.table-wrap {
  width: 100%;
  overflow-x: auto;
}
.data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}
.data-table th, .data-table td {
  text-align: left;
  vertical-align: top;
  padding: 10px 10px;
  border-bottom: 1px solid var(--border);
}
.data-table th {
  background: #0f172a;
  color: #ffffff;
  font-weight: 600;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  white-space: nowrap;
}
.data-table tr { break-inside: avoid; }
.nowrap { white-space: nowrap; }
.badge-group { display: inline-flex; flex-wrap: nowrap; gap: 4px; }
.advisory-cell { white-space: nowrap; }
.advisory-id { display: inline-block; white-space: nowrap; }
.cve-list { display: flex; flex-wrap: wrap; gap: 2px 6px; margin-top: 2px; max-width: 190px; white-space: normal; }
.cve-token { color: var(--ink-muted); font-size: 11px; white-space: nowrap; }
.muted { color: var(--ink-muted); font-size: 11px; }
.flag-row { margin-top: 4px; display: flex; flex-wrap: wrap; gap: 4px; }
.badge {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 4px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.04em;
  white-space: nowrap;
}
.badge-fail { background: var(--fail-bg); color: var(--fail); border: 1px solid #fecaca; }
.badge-warn { background: var(--warn-bg); color: var(--warn); border: 1px solid #fde68a; }
.badge-pass { background: var(--pass-bg); color: var(--pass); border: 1px solid #a7f3d0; }
.badge-info { background: var(--info-bg); color: var(--info); border: 1px solid #bae6fd; }
.badge-neutral { background: #f1f5f9; color: #334155; border: 1px solid #cbd5e1; }
.empty-state {
  padding: 16px;
  background: var(--pass-bg);
  border: 1px solid #a7f3d0;
  border-radius: 6px;
  color: var(--pass);
  font-weight: 600;
}
.report-footer {
  margin-top: 28px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
  font-size: 11px;
  color: var(--ink-muted);
}
.report-footer p { margin: 4px 0; }
@media (max-width: 760px) {
  .report-header { flex-direction: column; }
  .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media print {
  body { background: #ffffff; padding: 0; font-size: 11px; }
  .report-shell { border: none; border-radius: 0; padding: 0; max-width: none; }
  .table-wrap { overflow: visible; }
  .print-hint { display: none; }
  .data-table th { background: #1e293b !important; color: #ffffff !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .badge, .status-banner, .status-pill, .kpi-card, .report-brand-mark { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
}
CSS;
    }
}
