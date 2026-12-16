<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;

final class StandaloneEmailProvider implements OptionSourceInterface
{
    /**
     * @return list<array{value: string, label: \Magento\Framework\Phrase}>
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => 'resend', 'label' => __('Resend')],
            ['value' => 'postmark', 'label' => __('Postmark')],
            ['value' => 'sendgrid', 'label' => __('SendGrid')],
            ['value' => 'brevo', 'label' => __('Brevo (Sendinblue)')],
            ['value' => 'custom', 'label' => __('Custom HTTPS JSON Endpoint')],
        ];
    }
}
