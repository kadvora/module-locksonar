<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Block\Adminhtml\System\Config;

use Magento\Config\Block\System\Config\Form\Field;
use Magento\Framework\Data\Form\Element\AbstractElement;

class TestAlertButton extends Field
{
    private string $channelCode = 'email';
    private string $buttonHtmlId = 'locksonar_test_alert_btn';

    /**
     * @var string
     */
    protected $_template = 'Kadvora_LockSonar::system/config/test_alert_button.phtml';

    public function render(AbstractElement $element): string
    {
        $element->unsetData('scope');
        $element->unsetData('can_use_website_value');
        $element->unsetData('can_use_default_value');

        return parent::render($element);
    }

    protected function _getElementHtml(AbstractElement $element): string
    {
        $this->channelCode = $this->resolveChannelCode($element);
        $this->buttonHtmlId = 'locksonar_test_' . $this->channelCode . '_btn';

        return $this->_toHtml();
    }

    public function getChannelCode(): string
    {
        return $this->channelCode;
    }

    public function getButtonHtmlId(): string
    {
        return $this->buttonHtmlId;
    }

    public function getAjaxUrl(): string
    {
        return $this->getUrl('locksonar/alert/test');
    }

    public function getButtonLabel(): string
    {
        return match ($this->channelCode) {
            'email' => (string) __('Send Test Email Alert'),
            'telegram' => (string) __('Send Test Telegram Alert'),
            'webhook' => (string) __('Send Test Webhook Alert'),
            'cloud_relay' => (string) __('Send Test Cloud Relay Alert'),
            default => (string) __('Send Test Alert'),
        };
    }

    private function resolveChannelCode(AbstractElement $element): string
    {
        $originalData = $element->getData('original_data');
        if (is_array($originalData) && isset($originalData['channel']) && is_string($originalData['channel'])) {
            $candidate = strtolower(trim($originalData['channel']));
            if (in_array($candidate, ['email', 'telegram', 'webhook', 'cloud_relay'], true)) {
                return $candidate;
            }
        }

        $htmlId = strtolower((string) $element->getHtmlId());
        if (str_contains($htmlId, 'telegram')) {
            return 'telegram';
        }
        if (str_contains($htmlId, 'webhook')) {
            return 'webhook';
        }
        if (str_contains($htmlId, 'cloud_relay')) {
            return 'cloud_relay';
        }

        return 'email';
    }
}
