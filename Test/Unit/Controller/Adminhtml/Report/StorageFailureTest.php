<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Controller\Adminhtml\Report;

use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Controller\Adminhtml\Report\Brief;
use Kadvora\LockSonar\Controller\Adminhtml\Report\Executive;
use Kadvora\LockSonar\Model\Feed\StateStorageException;
use Kadvora\LockSonar\Model\Report\ExecutiveReportGenerator;
use Kadvora\LockSonar\Model\Report\TechnicalBriefGenerator;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Controller\Result\Raw;
use Magento\Framework\Controller\Result\RawFactory;
use PHPUnit\Framework\TestCase;

final class StorageFailureTest extends TestCase
{
    public function testReportsDistinguishMissingFromUnreadableState(): void
    {
        foreach ([404, 500] as $status) {
            $storage = $this->createStub(StateStorageInterface::class);
            if ($status === 500) {
                $storage->method('getLastSnapshot')->willThrowException(new StateStorageException('internal detail'));
            } else {
                $storage->method('getLastSnapshot')->willReturn(null);
            }
            $context = $this->createStub(Context::class);
            $config = $this->createStub(ScopeConfigInterface::class);
            $response = $this->createMock(Raw::class);
            $response->expects(self::exactly(2))->method('setHttpResponseCode')->with($status);
            $response->expects(self::exactly(2))->method('setContents')->with(self::callback(
                static fn (string $body): bool => !str_contains($body, 'internal detail')
                    && str_contains($body, $status === 500 ? 'Unable to read' : 'No LockSonar')
            ));
            $factory = $this->createStub(RawFactory::class);
            $factory->method('create')->willReturn($response);
            (new Brief($context, $factory, $storage, $config, new TechnicalBriefGenerator()))->execute();
            (new Executive($context, $factory, $storage, $config, new ExecutiveReportGenerator()))->execute();
        }
    }
}
