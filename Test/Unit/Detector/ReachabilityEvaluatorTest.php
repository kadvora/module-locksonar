<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Detector;

use Kadvora\LockSonar\Api\Data\Finding;
use Kadvora\LockSonar\Model\Detector\ReachabilityEvaluator;
use Magento\Framework\Module\FullModuleList;
use Magento\Framework\Module\ModuleListInterface;
use PHPUnit\Framework\TestCase;

final class ReachabilityEvaluatorTest extends TestCase
{
    public function testEmptyAffectedModulesIsActiveExposure(): void
    {
        $enabled = $this->createStub(ModuleListInterface::class);
        $full = $this->createStub(FullModuleList::class);
        $evaluator = new ReachabilityEvaluator($enabled, $full);

        self::assertSame(Finding::STATUS_ACTIVE_EXPOSURE, $evaluator->evaluate([]));
    }

    public function testAllAffectedModulesDisabledIsMitigated(): void
    {
        $enabled = $this->createStub(ModuleListInterface::class);
        $enabled->method('has')->willReturn(false);

        $full = $this->createStub(FullModuleList::class);
        $full->method('has')->willReturnMap([
            ['Magento_GraphQl', true],
            ['Magento_CustomerGraphQl', true],
        ]);

        $evaluator = new ReachabilityEvaluator($enabled, $full);

        self::assertSame(
            Finding::STATUS_MITIGATED_BY_DISABLED_MODULE,
            $evaluator->evaluate(['Magento_GraphQl', 'Magento_CustomerGraphQl'])
        );
    }

    public function testAnyActiveAffectedModuleIsActiveExposure(): void
    {
        $enabled = $this->createStub(ModuleListInterface::class);
        $enabled->method('has')->willReturnMap([
            ['Magento_GraphQl', false],
            ['Magento_Checkout', true],
        ]);

        $full = $this->createStub(FullModuleList::class);
        $full->method('has')->willReturn(true);

        $evaluator = new ReachabilityEvaluator($enabled, $full);

        self::assertSame(
            Finding::STATUS_ACTIVE_EXPOSURE,
            $evaluator->evaluate(['Magento_GraphQl', 'Magento_Checkout'])
        );
    }

    public function testOverrideStateMapEvaluation(): void
    {
        $enabled = $this->createStub(ModuleListInterface::class);
        $full = $this->createStub(FullModuleList::class);
        $evaluator = new ReachabilityEvaluator($enabled, $full);

        self::assertSame(
            Finding::STATUS_MITIGATED_BY_DISABLED_MODULE,
            $evaluator->evaluate(['Vendor_ModuleA'], ['Vendor_ModuleA' => 0])
        );
        self::assertSame(
            Finding::STATUS_ACTIVE_EXPOSURE,
            $evaluator->evaluate(['Vendor_ModuleA', 'Vendor_ModuleB'], ['Vendor_ModuleA' => 0, 'Vendor_ModuleB' => 1])
        );
    }
}
