<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Config\Source;

use Kadvora\LockSonar\Api\Data\Finding;
use Magento\Framework\Data\OptionSourceInterface;

final class MinSeverity implements OptionSourceInterface
{
    /**
     * @return list<array{value: string, label: \Magento\Framework\Phrase}>
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => Finding::SEVERITY_CRITICAL, 'label' => __('CRITICAL only')],
            ['value' => Finding::SEVERITY_IMPORTANT, 'label' => __('IMPORTANT and above (Recommended)')],
            ['value' => Finding::SEVERITY_MODERATE, 'label' => __('MODERATE and above')],
            ['value' => Finding::SEVERITY_LOW, 'label' => __('LOW and above (All findings)')],
        ];
    }
}
