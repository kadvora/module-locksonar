<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Posture;

use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\PostureCheckInterface;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Security\SecretRedactor;
use Magento\Framework\App\ResourceConnection;
use Psr\Log\LoggerInterface;

class PrivilegedAccountsMetadataCheck implements PostureCheckInterface
{
    public const CHECK_ID = 'privileged_accounts_metadata';

    private readonly SecretRedactor $secretRedactor;

    public function __construct(
        private readonly ResourceConnection $resourceConnection,
        private readonly StateStorageInterface $stateStorage,
        private readonly LoggerInterface $logger,
        ?SecretRedactor $secretRedactor = null
    ) {
        $this->secretRedactor = $secretRedactor ?? new SecretRedactor();
    }

    public function getCheckId(): string
    {
        return self::CHECK_ID;
    }

    public function execute(): PostureResult
    {
        try {
            $connection = $this->resourceConnection->getConnection();

            $adminTable = $this->resourceConnection->getTableName('admin_user');
            $adminSelect = $connection->select()
                ->from(
                    $adminTable,
                    [
                        'active_count' => new \Zend_Db_Expr('COUNT(*)'),
                        'latest_created' => new \Zend_Db_Expr('MAX(created)'),
                    ]
                )
                ->where('is_active = ?', 1);

            $adminRow = $connection->fetchRow($adminSelect);
            $adminCount = is_array($adminRow) && isset($adminRow['active_count'])
                ? (int) $adminRow['active_count']
                : 0;
            $latestAdminCreated = is_array($adminRow) && is_string($adminRow['latest_created'] ?? null)
                ? $adminRow['latest_created']
                : null;

            $integrationTable = $this->resourceConnection->getTableName('integration');
            $roleTable = $this->resourceConnection->getTableName('authorization_role');
            $ruleTable = $this->resourceConnection->getTableName('authorization_rule');

            $integrationSelect = $connection->select()
                ->from(
                    ['i' => $integrationTable],
                    [
                        'wildcard_count' => new \Zend_Db_Expr('COUNT(DISTINCT i.integration_id)'),
                        'latest_created' => new \Zend_Db_Expr('MAX(i.created_at)'),
                    ]
                )
                ->joinInner(
                    ['r' => $roleTable],
                    "r.user_id = i.integration_id AND r.user_type = '1'",
                    []
                )
                ->joinInner(
                    ['ar' => $ruleTable],
                    'ar.role_id = r.role_id',
                    []
                )
                ->where('i.status = ?', 1)
                ->where('ar.permission = ?', 'allow')
                ->where('ar.resource_id IN (?)', ['Magento_Backend::all', 'all', '*']);

            $integrationRow = $connection->fetchRow($integrationSelect);
            $wildcardIntegrationCount = is_array($integrationRow) && isset($integrationRow['wildcard_count'])
                ? (int) $integrationRow['wildcard_count']
                : 0;
            $latestIntegrationCreated = is_array($integrationRow) && is_string($integrationRow['latest_created'] ?? null)
                ? $integrationRow['latest_created']
                : null;
        } catch (\Throwable $exception) {
            $this->logger->warning(
                '[LockSonar] Privileged accounts metadata query failed: '
                . $this->secretRedactor->redact($exception->getMessage())
            );
            return new PostureResult(
                self::CHECK_ID,
                'Privileged Accounts & Wildcard Integrations Drift',
                PostureResult::STATUS_WARN,
                'PCI-DSS 4.0 Req 7.2.4 / 8.2.2',
                'Unable to query aggregate metadata for active Admin users and wildcard integrations.',
                'Verify database connectivity and inspect Admin users and API integrations manually in the Admin panel.',
                ['measured' => false]
            );
        }

        $nowIso = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format(\DateTimeInterface::ATOM);
        $baseline = $this->stateStorage->getPrivilegedBaseline();

        if ($baseline === null) {
            $this->stateStorage->savePrivilegedBaseline([
                'admin_count' => $adminCount,
                'wildcard_integration_count' => $wildcardIntegrationCount,
                'updated_at' => $nowIso,
            ]);

            return new PostureResult(
                self::CHECK_ID,
                'Privileged Accounts & Wildcard Integrations Drift',
                PostureResult::STATUS_PASS,
                'PCI-DSS 4.0 Req 7.2.4 / 8.2.2',
                sprintf(
                    'Baseline initialized: %d active Admin account(s) and %d active full-access integration(s).',
                    $adminCount,
                    $wildcardIntegrationCount
                ),
                'Review active Admin accounts and full-access integrations periodically according to least-privilege policies.',
                [
                    'admin_count' => $adminCount,
                    'baseline_admin_count' => $adminCount,
                    'latest_admin_created' => $latestAdminCreated,
                    'wildcard_integration_count' => $wildcardIntegrationCount,
                    'baseline_wildcard_integration_count' => $wildcardIntegrationCount,
                    'latest_wildcard_integration_created' => $latestIntegrationCreated,
                    'baseline_initialized' => true,
                ]
            );
        }

        $adminDelta = $adminCount - $baseline['admin_count'];
        $integrationDelta = $wildcardIntegrationCount - $baseline['wildcard_integration_count'];

        if ($adminDelta > 0 || $integrationDelta > 0) {
            return new PostureResult(
                self::CHECK_ID,
                'Privileged Accounts & Wildcard Integrations Drift',
                PostureResult::STATUS_WARN,
                'PCI-DSS 4.0 Req 7.2.4 / 8.2.2',
                sprintf(
                    'Privileged principal count increased above baseline: active Admins %d (baseline %d, +%d), full-access integrations %d (baseline %d, +%d).',
                    $adminCount,
                    $baseline['admin_count'],
                    max(0, $adminDelta),
                    $wildcardIntegrationCount,
                    $baseline['wildcard_integration_count'],
                    max(0, $integrationDelta)
                ),
                'Audit recently created Admin users and full-access OAuth integrations to verify every addition was authorized.',
                [
                    'admin_count' => $adminCount,
                    'baseline_admin_count' => $baseline['admin_count'],
                    'latest_admin_created' => $latestAdminCreated,
                    'wildcard_integration_count' => $wildcardIntegrationCount,
                    'baseline_wildcard_integration_count' => $baseline['wildcard_integration_count'],
                    'latest_wildcard_integration_created' => $latestIntegrationCreated,
                    'baseline_initialized' => false,
                ]
            );
        }

        if ($adminDelta < 0 || $integrationDelta < 0) {
            $this->stateStorage->savePrivilegedBaseline([
                'admin_count' => $adminCount,
                'wildcard_integration_count' => $wildcardIntegrationCount,
                'updated_at' => $nowIso,
            ]);
        }

        return new PostureResult(
            self::CHECK_ID,
            'Privileged Accounts & Wildcard Integrations Drift',
            PostureResult::STATUS_PASS,
            'PCI-DSS 4.0 Req 7.2.4 / 8.2.2',
            sprintf(
                'No unexpected growth in privileged principals: %d active Admin account(s), %d active full-access integration(s).',
                $adminCount,
                $wildcardIntegrationCount
            ),
            'No action required.',
            [
                'admin_count' => $adminCount,
                'baseline_admin_count' => $adminCount,
                'latest_admin_created' => $latestAdminCreated,
                'wildcard_integration_count' => $wildcardIntegrationCount,
                'baseline_wildcard_integration_count' => $wildcardIntegrationCount,
                'latest_wildcard_integration_created' => $latestIntegrationCreated,
                'baseline_initialized' => false,
            ]
        );
    }
}
