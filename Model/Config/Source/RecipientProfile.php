<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;

final class RecipientProfile implements OptionSourceInterface
{
    /**
     * @return list<array{value: string, label: \Magento\Framework\Phrase}>
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => 'technical', 'label' => __('Technical (DevOps / Sysadmin — CVEs, Mitigations, Hygiene)')],
            ['value' => 'executive', 'label' => __('Executive (Merchant / Agency — Risk Summary & PCI Posture)')],
        ];
    }
}
