<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;

final class EmailTransportMode implements OptionSourceInterface
{
    /**
     * @return list<array{value: string, label: \Magento\Framework\Phrase}>
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => 'magento_native', 'label' => __('Magento Native Mail Transport')],
            ['value' => 'standalone_api', 'label' => __('Standalone Transactional Email API (HTTPS)')],
            ['value' => 'standalone_smtp', 'label' => __('Standalone SMTP Relay (Encrypted DSN)')],
        ];
    }
}
