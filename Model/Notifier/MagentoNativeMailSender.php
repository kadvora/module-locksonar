<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Notifier;

use Magento\Framework\Mail\AddressConverter;
use Magento\Framework\Mail\EmailMessageInterfaceFactory;
use Magento\Framework\Mail\MimeInterface;
use Magento\Framework\Mail\MimeMessageInterfaceFactory;
use Magento\Framework\Mail\MimePartInterfaceFactory;
use Magento\Framework\Mail\TransportInterfaceFactory;

class MagentoNativeMailSender
{
    public function __construct(
        private readonly EmailMessageInterfaceFactory $emailMessageFactory,
        private readonly MimeMessageInterfaceFactory $mimeMessageFactory,
        private readonly MimePartInterfaceFactory $mimePartFactory,
        private readonly AddressConverter $addressConverter,
        private readonly TransportInterfaceFactory $transportFactory
    ) {
    }

    /**
     * Send an email using Magento's native mail transport (2.4.6-2.4.9+ compatible)
     * without requiring an XML email template.
     *
     * @param string $fromEmail
     * @param string $fromName
     * @param list<string> $recipients
     * @param string $subject
     * @param string $plainBody
     * @param string $htmlBody
     */
    public function send(
        string $fromEmail,
        string $fromName,
        array $recipients,
        string $subject,
        string $plainBody,
        string $htmlBody
    ): void {
        $bodyContent = trim($htmlBody) !== '' ? $htmlBody : $plainBody;
        $contentType = trim($htmlBody) !== '' ? MimeInterface::TYPE_HTML : MimeInterface::TYPE_TEXT;

        $mimePart = $this->mimePartFactory->create([
            'content' => $bodyContent,
            'type' => $contentType,
            'charset' => 'utf-8',
        ]);

        $mimeMessage = $this->mimeMessageFactory->create([
            'parts' => [$mimePart],
        ]);

        $toAddresses = [];
        foreach ($recipients as $recipient) {
            $toAddresses[] = $this->addressConverter->convert($recipient);
        }

        $fromAddress = $this->addressConverter->convert($fromEmail, $fromName);

        $emailMessage = $this->emailMessageFactory->create([
            'body' => $mimeMessage,
            'to' => $toAddresses,
            'from' => [$fromAddress],
            'subject' => str_replace(["\r", "\n"], ' ', $subject),
            'encoding' => 'utf-8',
        ]);

        $transport = $this->transportFactory->create([
            'message' => $emailMessage,
        ]);

        $transport->sendMessage();
    }
}
