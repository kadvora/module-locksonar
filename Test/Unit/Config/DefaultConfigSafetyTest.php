<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Config;

use Kadvora\LockSonar\Model\Config\ConfigProvider;
use Kadvora\LockSonar\Model\Config\Source\CronFrequency;
use Kadvora\LockSonar\Model\Config\Source\EmailTransportMode;
use Kadvora\LockSonar\Model\Config\Source\FeedMode;
use Kadvora\LockSonar\Model\Config\Source\MinSeverity;
use Kadvora\LockSonar\Model\Config\Source\RecipientProfile;
use Kadvora\LockSonar\Model\Config\Source\StandaloneEmailProvider;
use Kadvora\LockSonar\Model\Notifier\NotifierConfigProvider;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Data\OptionSourceInterface;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Store\Model\StoreManagerInterface;
use PHPUnit\Framework\TestCase;

final class DefaultConfigSafetyTest extends TestCase
{
    private const YESNO_SOURCE_MODEL = 'Magento\\Config\\Model\\Config\\Source\\Yesno';
    private const ENCRYPTED_BACKEND_MODEL = 'Magento\\Config\\Model\\Config\\Backend\\Encrypted';

    public function testAdvancedFieldsKeepOriginalFeedStoragePaths(): void
    {
        $xml = $this->loadXml(dirname(__DIR__, 3) . '/etc/adminhtml/system.xml');
        $fields = $xml->xpath('/config/system/section[@id="locksonar"]/group[@id="feed_advanced"]/field');
        self::assertCount(5, $fields);
        foreach ($fields as $field) {
            self::assertSame('locksonar/feed/' . (string) $field['id'], (string) $field->config_path);
        }
    }

    public function testAllFeatureAndChannelTogglesDefaultToDisabled(): void
    {
        $defaults = $this->loadConfigXmlDefaults();

        $expectedDisabledToggles = [
            'general/enabled',
            'general/heartbeat_enabled',
            'general/weekly_critical_reminder',
            'feed/allow_private_network',
            'alerts_email/enabled',
            'alerts_telegram/enabled',
            'alerts_webhook/enabled',
            'alerts_cloud_relay/enabled',
        ];

        foreach ($expectedDisabledToggles as $path) {
            self::assertArrayHasKey(
                $path,
                $defaults,
                sprintf('Default toggle locksonar/%s must be explicitly declared in etc/config.xml.', $path)
            );
            self::assertSame(
                '0',
                $defaults[$path],
                sprintf('Default toggle locksonar/%s must be disabled ("0") on fresh installs.', $path)
            );
        }
    }

    public function testAllSecretRecipientAndEndpointFieldsDefaultToEmpty(): void
    {
        $defaults = $this->loadConfigXmlDefaults();

        $expectedEmptyFields = [
            'feed/bearer_token',
            'alerts_email/recipients',
            'alerts_email/from_email',
            'alerts_email/api_endpoint',
            'alerts_email/api_key',
            'alerts_email/smtp_dsn',
            'alerts_telegram/bot_token',
            'alerts_telegram/chat_id',
            'alerts_webhook/endpoint_url',
            'alerts_webhook/hmac_secret',
            'alerts_cloud_relay/endpoint_url',
            'alerts_cloud_relay/api_key',
            'alerts_cloud_relay/store_identifier',
            'alerts_cloud_relay/destination_phone',
        ];

        foreach ($expectedEmptyFields as $path) {
            self::assertArrayHasKey(
                $path,
                $defaults,
                sprintf('Sensitive/recipient field locksonar/%s must be declared in etc/config.xml.', $path)
            );
            self::assertSame(
                '',
                $defaults[$path],
                sprintf('Sensitive/recipient field locksonar/%s must be empty by default.', $path)
            );
        }
    }

    public function testEverySelectDefaultMatchesItsSourceModelOptions(): void
    {
        $defaults = $this->loadConfigXmlDefaults();

        /** @var array<string, OptionSourceInterface> $sourceMap */
        $sourceMap = [
            'general/cron_frequency' => new CronFrequency(),
            'general/min_severity' => new MinSeverity(),
            'feed/mode' => new FeedMode(),
            'alerts_email/recipient_profile' => new RecipientProfile(),
            'alerts_email/transport_mode' => new EmailTransportMode(),
            'alerts_email/api_provider' => new StandaloneEmailProvider(),
            'alerts_telegram/recipient_profile' => new RecipientProfile(),
            'alerts_webhook/recipient_profile' => new RecipientProfile(),
            'alerts_cloud_relay/recipient_profile' => new RecipientProfile(),
        ];

        foreach ($sourceMap as $path => $sourceModel) {
            self::assertArrayHasKey(
                $path,
                $defaults,
                sprintf('Select default locksonar/%s must be explicitly declared in etc/config.xml.', $path)
            );

            $validValues = $this->extractOptionValues($sourceModel);
            self::assertContains(
                $defaults[$path],
                $validValues,
                sprintf(
                    'Default "%s" for locksonar/%s is not a valid option in %s (allowed: %s).',
                    $defaults[$path],
                    $path,
                    $sourceModel::class,
                    implode(', ', $validValues)
                )
            );
        }
    }

    public function testSystemXmlSelectFieldsAndEncryptedSecretsStayInSyncWithConfigXml(): void
    {
        $defaults = $this->loadConfigXmlDefaults();
        $systemXml = $this->loadXml(dirname(__DIR__, 3) . '/etc/adminhtml/system.xml');

        $sectionNodes = $systemXml->xpath('/config/system/section[@id="locksonar"]');
        self::assertIsArray($sectionNodes);
        self::assertCount(1, $sectionNodes);

        foreach ($sectionNodes[0]->group as $group) {
            $groupId = (string) ($group['id'] ?? '');
            foreach ($group->field as $field) {
                $fieldId = (string) ($field['id'] ?? '');
                $fieldType = (string) ($field['type'] ?? '');
                $path = isset($field->config_path)
                    ? substr((string) $field->config_path, strlen('locksonar/'))
                    : $groupId . '/' . $fieldId;

                if ($fieldType === 'obscure') {
                    self::assertSame(
                        self::ENCRYPTED_BACKEND_MODEL,
                        trim((string) $field->backend_model),
                        sprintf('Obscure field locksonar/%s must use Encrypted backend model.', $path)
                    );
                    self::assertSame(
                        '',
                        $defaults[$path] ?? '',
                        sprintf('Obscure field locksonar/%s must default to empty.', $path)
                    );
                }

                if ($fieldType === 'select') {
                    self::assertArrayHasKey(
                        $path,
                        $defaults,
                        sprintf('Select field locksonar/%s declared in system.xml must have a default in config.xml.', $path)
                    );

                    $sourceModelClass = trim((string) $field->source_model);
                    self::assertNotSame('', $sourceModelClass);

                    if ($sourceModelClass === self::YESNO_SOURCE_MODEL) {
                        self::assertSame(
                            '0',
                            $defaults[$path],
                            sprintf('Yesno field locksonar/%s must default to "0" (safe-off).', $path)
                        );
                    } else {
                        self::assertTrue(
                            class_exists($sourceModelClass),
                            sprintf('Source model %s for locksonar/%s must exist.', $sourceModelClass, $path)
                        );
                        $instance = new $sourceModelClass();
                        self::assertInstanceOf(OptionSourceInterface::class, $instance);
                        self::assertContains(
                            $defaults[$path],
                            $this->extractOptionValues($instance),
                            sprintf('Default "%s" for locksonar/%s must exist in %s.', $defaults[$path], $path, $sourceModelClass)
                        );
                    }
                }
            }
        }
    }

    public function testConfigProvidersDefaultSafelyToDisabledAndValidValuesWhenUnset(): void
    {
        $scopeConfig = $this->createStub(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')->willReturn(null);
        $scopeConfig->method('isSetFlag')->willReturn(false);

        $encryptor = $this->createStub(EncryptorInterface::class);
        $encryptor->method('decrypt')->willReturnArgument(0);

        $storeManager = $this->createStub(StoreManagerInterface::class);

        $configProvider = new ConfigProvider($scopeConfig, $encryptor);
        self::assertFalse($configProvider->isEnabled());
        self::assertFalse($configProvider->isHeartbeatEnabled());
        self::assertFalse($configProvider->isPrivateFeedNetworkAllowed());
        self::assertNull($configProvider->getBearerToken());
        self::assertContains($configProvider->getCronFrequency(), $this->extractOptionValues(new CronFrequency()));
        self::assertContains($configProvider->getMinSeverity(), $this->extractOptionValues(new MinSeverity()));
        self::assertContains($configProvider->getFeedMode(), $this->extractOptionValues(new FeedMode()));

        $notifierConfig = new NotifierConfigProvider($scopeConfig, $encryptor, $storeManager);
        self::assertFalse($notifierConfig->isHeartbeatEnabled());
        self::assertFalse($notifierConfig->isWeeklyCriticalReminderEnabled());
        self::assertFalse($notifierConfig->isEmailEnabled());
        self::assertFalse($notifierConfig->isTelegramEnabled());
        self::assertFalse($notifierConfig->isWebhookEnabled());
        self::assertFalse($notifierConfig->isCloudRelayEnabled());
        self::assertContains($notifierConfig->getMinSeverity(), $this->extractOptionValues(new MinSeverity()));
        self::assertContains(
            $notifierConfig->getEmailTransportMode(),
            $this->extractOptionValues(new EmailTransportMode())
        );
        $profileValues = $this->extractOptionValues(new RecipientProfile());
        self::assertContains($notifierConfig->getEmailRecipientProfile(), $profileValues);
        self::assertContains($notifierConfig->getTelegramRecipientProfile(), $profileValues);
        self::assertContains($notifierConfig->getWebhookRecipientProfile(), $profileValues);
        self::assertContains($notifierConfig->getCloudRelayRecipientProfile(), $profileValues);
    }

    /**
     * @return array<string, string>
     */
    private function loadConfigXmlDefaults(): array
    {
        $xml = $this->loadXml(dirname(__DIR__, 3) . '/etc/config.xml');
        $nodes = $xml->xpath('/config/default/locksonar');
        self::assertIsArray($nodes);
        self::assertCount(1, $nodes);

        $defaults = [];
        foreach ($nodes[0]->children() as $groupName => $groupNode) {
            foreach ($groupNode->children() as $fieldName => $fieldNode) {
                $defaults[$groupName . '/' . $fieldName] = trim((string) $fieldNode);
            }
        }

        return $defaults;
    }

    private function loadXml(string $path): \SimpleXMLElement
    {
        self::assertFileExists($path);
        $contents = file_get_contents($path);
        self::assertIsString($contents);

        $previous = libxml_use_internal_errors(true);
        $xml = simplexml_load_string($contents);
        libxml_clear_errors();
        libxml_use_internal_errors($previous);

        self::assertInstanceOf(\SimpleXMLElement::class, $xml, sprintf('Failed to parse XML: %s', $path));

        return $xml;
    }

    /**
     * @return list<string>
     */
    private function extractOptionValues(OptionSourceInterface $sourceModel): array
    {
        $values = [];
        foreach ($sourceModel->toOptionArray() as $option) {
            if (is_array($option) && isset($option['value']) && is_scalar($option['value'])) {
                $values[] = (string) $option['value'];
            }
        }

        return $values;
    }
}
