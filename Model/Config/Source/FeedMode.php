<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;

final class FeedMode implements OptionSourceInterface
{
    /**
     * @return list<array{value: string, label: \Magento\Framework\Phrase}>
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => 'community', 'label' => __('Community (Signed Public Threat Feed)')],
            ['value' => 'pro', 'label' => __('Pro (Authenticated Rapid-Response Feed)')],
        ];
    }
}
