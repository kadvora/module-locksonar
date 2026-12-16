<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Security;

use Kadvora\LockSonar\Model\Security\SecretRedactor;
use PHPUnit\Framework\TestCase;

final class SecretRedactorTest extends TestCase
{
    public function testPreservesNormalEnglishWordsLikeBothWhileRedactingTelegramBotTokens(): void
    {
        $redactor = new SecretRedactor();

        $normalText = 'Failed to connect on both primary and bottom fallback nodes during bootstrap.';
        self::assertSame($normalText, $redactor->redact($normalText));

        $telegramUrlError = 'Could not resolve host for https://api.telegram.org/bot99887766:AAH_SUPER_SECRET_TOKEN-123/sendMessage on both sockets';
        $redacted = $redactor->redact($telegramUrlError);

        self::assertStringContainsString('both sockets', $redacted);
        self::assertStringNotContainsString('99887766:AAH_SUPER_SECRET_TOKEN-123', $redacted);
        self::assertStringContainsString('https://api.telegram.org/[REDACTED_BOT_TOKEN]/sendMessage', $redacted);

        $standaloneToken = 'Telegram token bot123456:AbCdEf_09-z rejected';
        $redactedStandalone = $redactor->redact($standaloneToken);
        self::assertStringNotContainsString('123456:AbCdEf_09-z', $redactedStandalone);
        self::assertStringContainsString('[REDACTED_BOT_TOKEN]', $redactedStandalone);
    }

    public function testRedactsDsnCredentialsDecodedAndEncodedPasswords(): void
    {
        $redactor = new SecretRedactor();
        $dsn = 'smtps://mailer:TopSecretP%40ss%21@smtp.example.com:465';
        $secrets = $redactor->extractDsnSecrets($dsn);

        $error = 'Auth rejected for smtps://mailer:TopSecretP%40ss%21@smtp.example.com:465 '
            . '(decoded=TopSecretP@ss!, encoded=TopSecretP%40ss%21)';
        $redacted = $redactor->redact($error, $secrets);

        self::assertStringNotContainsString('TopSecret', $redacted);
        self::assertStringNotContainsString('TopSecretP@ss!', $redacted);
        self::assertStringNotContainsString('TopSecretP%40ss%21', $redacted);
        self::assertStringContainsString('[REDACTED]', $redacted);

        // Even without passing knownSecrets, DSN user:pass@ is scrubbed generically
        $unlistedDsnError = 'Cannot open smtp+starttls://admin:MyRawSecret99@mail.corp.example:587';
        $genericRedacted = $redactor->redact($unlistedDsnError);
        self::assertStringNotContainsString('MyRawSecret99', $genericRedacted);
        self::assertSame('Cannot open smtp+starttls://[REDACTED]@mail.corp.example:587', $genericRedacted);
    }

    public function testRedactsAuthHeadersAndWebhookPathsAndQueries(): void
    {
        $redactor = new SecretRedactor();

        $headerLeak = 'Upstream error Authorization: Bearer sk_live_999888777, X-Postmark-Server-Token: pm_secret_123, api-key: xkeysib_456';
        $redactedHeaders = $redactor->redact($headerLeak);

        self::assertStringNotContainsString('sk_live_999888777', $redactedHeaders);
        self::assertStringNotContainsString('pm_secret_123', $redactedHeaders);
        self::assertStringNotContainsString('xkeysib_456', $redactedHeaders);

        $webhookUrl = 'https://hooks.slack.com/services/T0001/B0002/SECRETTOKEN999?token=qs_secret';
        self::assertSame('https://hooks.slack.com/[REDACTED]', $redactor->redactUrl($webhookUrl));

        $webhookError = 'Timeout posting to ' . $webhookUrl . ' (path /services/T0001/B0002/SECRETTOKEN999?token=qs_secret)';
        $redactedWebhook = $redactor->redact($webhookError, [], [$webhookUrl]);

        self::assertStringNotContainsString('SECRETTOKEN999', $redactedWebhook);
        self::assertStringNotContainsString('qs_secret', $redactedWebhook);
        self::assertStringContainsString('https://hooks.slack.com/[REDACTED]', $redactedWebhook);
    }
}
