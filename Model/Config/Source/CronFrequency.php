<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;

final class CronFrequency implements OptionSourceInterface
{
    /**
     * @return list<array{value: string, label: \Magento\Framework\Phrase}>
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => '1h', 'label' => __('Every 1 hour (High Vigilance)')],
            ['value' => '6h', 'label' => __('Every 6 hours (Recommended)')],
            ['value' => '12h', 'label' => __('Every 12 hours')],
            ['value' => '24h', 'label' => __('Every 24 hours (Daily)')],
        ];
    }
}
