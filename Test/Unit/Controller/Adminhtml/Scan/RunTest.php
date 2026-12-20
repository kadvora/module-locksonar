<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Controller\Adminhtml\Scan;

use Kadvora\LockSonar\Api\Data\EnvironmentProfile;
use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\Data\ScanSnapshot;
use Kadvora\LockSonar\Api\ScanRunnerInterface;
use Kadvora\LockSonar\Controller\Adminhtml\Scan\Run;
use Kadvora\LockSonar\ViewModel\DashboardViewModel;
use Magento\Backend\App\Action\Context;
use Magento\Backend\Block\Template;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Controller\Result\Json;
use Magento\Framework\Controller\Result\JsonFactory;
use Magento\Framework\Data\Form\FormKey\Validator as FormKeyValidator;
use Magento\Framework\View\LayoutFactory;
use Magento\Framework\View\LayoutInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

final class RunTest extends TestCase
{
    public function testExecuteReturnsUpdatedDashboardHtmlAndMetadataWithoutReload(): void
    {
        $request = self::createStub(RequestInterface::class);
        $context = self::createStub(Context::class);
        $context->method('getRequest')->willReturn($request);

        $capturedPayload = [];
        $jsonResult = $this->createMock(Json::class);
        $jsonResult->expects(self::once())
            ->method('setData')
            ->willReturnCallback(static function (array $data) use (&$capturedPayload, $jsonResult): Json {
                $capturedPayload = $data;
                return $jsonResult;
            });

        $jsonFactory = self::createStub(JsonFactory::class);
        $jsonFactory->method('create')->willReturn($jsonResult);

        $formKeyValidator = self::createStub(FormKeyValidator::class);
        $formKeyValidator->method('validate')->willReturn(true);

        $snapshot = new ScanSnapshot(
            scannedAt: '2026-12-16T12:30:00+00:00',
            overallStatus: ScanSnapshot::STATUS_CRITICAL_EXPOSURE,
            environment: new EnvironmentProfile(
                distribution: 'magento-open-source',
                baseVersion: '2.4.9',
                branch: '2.4.9',
                phpVersion: '8.4.28',
                patchTools: []
            ),
            feed: new FeedMetadata(
                schemaVersion: '1.0',
                feedId: 'locksonar-community-v1',
                generatedAt: '2026-12-16T02:01:33Z',
                sequenceNumber: 2026121604,
                signatureValid: true,
                isStale: false,
                fetchedAt: '2026-12-16T12:30:00Z'
            ),
            findings: [
                Finding::fromArray([
                    'id' => 'APSB26-146',
                    'advisory_id' => 'APSB26-146',
                    'title' => 'Critical Advisory',
                    'target_type' => 'core',
                    'severity' => Finding::SEVERITY_CRITICAL,
                    'status' => Finding::STATUS_ACTIVE_EXPOSURE,
                    'detection_source' => 'code-fingerprint',
                ]),
                Finding::fromArray([
                    'id' => 'APSB26-153',
                    'advisory_id' => 'APSB26-153',
                    'title' => 'Mitigated Advisory',
                    'target_type' => 'core',
                    'severity' => 'HIGH',
                    'status' => Finding::STATUS_MITIGATED_BY_DISABLED_MODULE,
                    'detection_source' => 'code-fingerprint',
                ]),
            ],
            postureResults: [
                new PostureResult('deploy_mode', 'Deploy Mode', PostureResult::STATUS_PASS, 'PCI 6.4', 'OK', 'None'),
                new PostureResult('csp', 'CSP', PostureResult::STATUS_FAIL, 'PCI 6.4.3', 'Fail', 'Enable'),
            ],
            errors: [],
            coverageIssues: ['Unknown platform or no matching core branch rule.']
        );

        $scanRunner = $this->createMock(ScanRunnerInterface::class);
        $scanRunner->expects(self::once())->method('run')->with(false)->willReturn($snapshot);

        $viewModel = self::createStub(DashboardViewModel::class);
        $viewModel->method('getSnapshotLabel')->willReturn('Last assessment 2026-12-16 12:30 UTC');

        $block = $this->createMock(Template::class);
        $block->expects(self::once())->method('toHtml')->willReturn('<section class="ls-kpi-grid">Updated</section>');

        $layout = $this->createMock(LayoutInterface::class);
        $layout->expects(self::once())
            ->method('createBlock')
            ->with(
                Template::class,
                'locksonar.dashboard.content',
                [
                    'data' => [
                        'template' => 'Kadvora_LockSonar::dashboard/content.phtml',
                        'view_model' => $viewModel,
                        'snapshot' => $snapshot,
                    ],
                ]
            )
            ->willReturn($block);

        $layoutFactory = self::createStub(LayoutFactory::class);
        $layoutFactory->method('create')->willReturn($layout);

        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::never())->method('error');

        $controller = new Run(
            $context,
            $jsonFactory,
            $formKeyValidator,
            $scanRunner,
            $layoutFactory,
            $viewModel,
            $logger
        );

        $result = $controller->execute();

        self::assertSame($jsonResult, $result);
        self::assertTrue($capturedPayload['success'] ?? false);
        self::assertSame('Last assessment 2026-12-16 12:30 UTC', $capturedPayload['last_snapshot_label'] ?? null);
        self::assertSame('<section class="ls-kpi-grid">Updated</section>', $capturedPayload['dashboard_html'] ?? null);
        self::assertSame(1, $capturedPayload['active_exposures'] ?? null);
        self::assertSame(1, $capturedPayload['mitigated_count'] ?? null);
        self::assertSame(2, $capturedPayload['findings_count'] ?? null);
        self::assertSame(1, $capturedPayload['posture_pass'] ?? null);
        self::assertSame(2, $capturedPayload['posture_total'] ?? null);
        self::assertTrue($capturedPayload['signature_valid'] ?? false);
        self::assertSame('partial', $capturedPayload['coverage']['status']);
        self::assertSame('CRITICAL_EXPOSURE', $capturedPayload['overall_status']);
        self::assertNull($capturedPayload['failed_attempt_at']);
    }

    public function testStorageFailureDoesNotReturnDashboardOrInternalDetail(): void
    {
        $context = $this->createStub(Context::class);
        $context->method('getRequest')->willReturn($this->createStub(RequestInterface::class));
        $response = $this->createMock(Json::class);
        $response->expects(self::once())->method('setHttpResponseCode')->with(500);
        $response->expects(self::once())->method('setData')->with(self::callback(
            static fn (array $body): bool => $body['success'] === false && $body['status'] === 'STATE_ERROR'
                && !isset($body['dashboard_html']) && !str_contains($body['message'], 'internal detail')
        ))->willReturnSelf();
        $factory = $this->createStub(JsonFactory::class);
        $factory->method('create')->willReturn($response);
        $validator = $this->createStub(FormKeyValidator::class);
        $validator->method('validate')->willReturn(true);
        $runner = $this->createStub(ScanRunnerInterface::class);
        $runner->method('run')->willThrowException(
            new \Kadvora\LockSonar\Model\Feed\StateStorageException('internal detail')
        );
        (new Run(
            $context, $factory, $validator, $runner, $this->createStub(LayoutFactory::class),
            $this->createStub(DashboardViewModel::class), $this->createStub(LoggerInterface::class)
        ))->execute();
    }

    public function testExecuteRejectsInvalidFormKeyWith403(): void
    {
        $request = self::createStub(RequestInterface::class);
        $context = self::createStub(Context::class);
        $context->method('getRequest')->willReturn($request);

        $capturedPayload = [];
        $jsonResult = $this->createMock(Json::class);
        $jsonResult->expects(self::once())->method('setHttpResponseCode')->with(403);
        $jsonResult->expects(self::once())
            ->method('setData')
            ->willReturnCallback(static function (array $data) use (&$capturedPayload, $jsonResult): Json {
                $capturedPayload = $data;
                return $jsonResult;
            });

        $jsonFactory = self::createStub(JsonFactory::class);
        $jsonFactory->method('create')->willReturn($jsonResult);

        $formKeyValidator = self::createStub(FormKeyValidator::class);
        $formKeyValidator->method('validate')->willReturn(false);

        $scanRunner = $this->createMock(ScanRunnerInterface::class);
        $scanRunner->expects(self::never())->method('run');

        $layoutFactory = $this->createMock(LayoutFactory::class);
        $layoutFactory->expects(self::never())->method('create');

        $viewModel = self::createStub(DashboardViewModel::class);
        $logger = self::createStub(LoggerInterface::class);

        $controller = new Run(
            $context,
            $jsonFactory,
            $formKeyValidator,
            $scanRunner,
            $layoutFactory,
            $viewModel,
            $logger
        );

        $controller->execute();

        self::assertFalse($capturedPayload['success'] ?? true);
        self::assertArrayNotHasKey('dashboard_html', $capturedPayload);
    }
}
