<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Controller\Adminhtml\Alert;

use Kadvora\LockSonar\Api\NotificationDispatcherInterface;
use Kadvora\LockSonar\Model\Security\SecretRedactor;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\JsonFactory;
use Magento\Framework\Controller\ResultInterface;
use Magento\Framework\Data\Form\FormKey\Validator as FormKeyValidator;
use Psr\Log\LoggerInterface;

class Test extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Kadvora_LockSonar::config';

    private const ALLOWED_CHANNELS = [
        'email',
        'telegram',
        'webhook',
        'cloud_relay',
    ];

    private readonly SecretRedactor $secretRedactor;

    public function __construct(
        Context $context,
        private readonly JsonFactory $resultJsonFactory,
        private readonly FormKeyValidator $formKeyValidator,
        private readonly NotificationDispatcherInterface $notificationDispatcher,
        private readonly LoggerInterface $logger,
        ?SecretRedactor $secretRedactor = null
    ) {
        parent::__construct($context);
        $this->secretRedactor = $secretRedactor ?? new SecretRedactor();
    }

    public function execute(): ResultInterface
    {
        $result = $this->resultJsonFactory->create();
        $result->setHeader('Cache-Control', 'no-store, no-cache, must-revalidate', true);
        $result->setHeader('X-Content-Type-Options', 'nosniff', true);

        if (!$this->formKeyValidator->validate($this->getRequest())) {
            $result->setHttpResponseCode(403);
            return $result->setData([
                'success' => false,
                'channel' => '',
                'message' => (string) __('Invalid form key. Refresh the page and try again.'),
                'http_status' => 403,
            ]);
        }

        $channel = strtolower(trim((string) $this->getRequest()->getParam('channel', '')));
        if (!in_array($channel, self::ALLOWED_CHANNELS, true)) {
            $result->setHttpResponseCode(400);
            return $result->setData([
                'success' => false,
                'channel' => $channel,
                'message' => (string) __('Unsupported alert channel specified.'),
                'http_status' => 400,
            ]);
        }

        try {
            $delivery = $this->notificationDispatcher->sendTestAlert($channel);
            $safeMessage = $delivery->isSuccess()
                ? $delivery->getMessage()
                : $this->secretRedactor->redact($delivery->getMessage());

            return $result->setData([
                'success' => $delivery->isSuccess(),
                'channel' => $delivery->getChannel(),
                'message' => $safeMessage,
                'http_status' => $delivery->getHttpStatus(),
            ]);
        } catch (\Throwable $exception) {
            $this->logger->error(
                sprintf(
                    '[LockSonar] Test alert dispatch error (%s): %s',
                    $channel,
                    $this->secretRedactor->redact($exception->getMessage())
                )
            );
            $result->setHttpResponseCode(500);
            return $result->setData([
                'success' => false,
                'channel' => $channel,
                'message' => (string) __('Unable to dispatch test alert. Check var/log/locksonar.log for details.'),
                'http_status' => 500,
            ]);
        }
    }
}
