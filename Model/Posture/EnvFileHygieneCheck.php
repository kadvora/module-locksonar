<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Posture;

use Kadvora\LockSonar\Api\Data\PostureResult;
use Kadvora\LockSonar\Api\PostureCheckInterface;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\Filesystem\DirectoryList;

class EnvFileHygieneCheck implements PostureCheckInterface
{
    public const CHECK_ID = 'env_file_hygiene';

    public function __construct(
        private readonly DirectoryList $directoryList,
        private readonly DeploymentConfig $deploymentConfig
    ) {
    }

    public function getCheckId(): string
    {
        return self::CHECK_ID;
    }

    public function execute(?string $envFilePathOverride = null): PostureResult
    {
        $envFilePath = $envFilePathOverride
            ?? (rtrim($this->directoryList->getRoot(), DIRECTORY_SEPARATOR)
                . DIRECTORY_SEPARATOR . 'app'
                . DIRECTORY_SEPARATOR . 'etc'
                . DIRECTORY_SEPARATOR . 'env.php');

        $cryptKeyCount = $this->countCryptKeyEntries();

        if (!is_file($envFilePath)) {
            return new PostureResult(
                self::CHECK_ID,
                'app/etc/env.php Permissions & Crypt Key Hygiene',
                PostureResult::STATUS_WARN,
                'PCI-DSS 4.0 Req 3.5.1 / 3.6.1',
                'Deployment configuration file app/etc/env.php was not found on disk.',
                'Ensure deployment configuration permissions are restricted to the application owner and group (0640 or 0600).',
                [
                    'env_file_present' => false,
                    'measured' => false,
                    'permissions_octal' => null,
                    'world_readable' => null,
                    'world_writable' => null,
                    'group_writable' => null,
                    'crypt_key_count' => $cryptKeyCount,
                ]
            );
        }

        clearstatcache(true, $envFilePath);
        $perms = @fileperms($envFilePath);
        if ($perms === false) {
            return new PostureResult(
                self::CHECK_ID,
                'app/etc/env.php Permissions & Crypt Key Hygiene',
                PostureResult::STATUS_WARN,
                'PCI-DSS 4.0 Req 3.5.1 / 3.6.1',
                'Unable to inspect POSIX file permissions on app/etc/env.php.',
                'Verify filesystem permissions on app/etc/env.php are restricted to 0640 or 0600.',
                [
                    'env_file_present' => true,
                    'measured' => false,
                    'permissions_octal' => null,
                    'world_readable' => null,
                    'world_writable' => null,
                    'group_writable' => null,
                    'crypt_key_count' => $cryptKeyCount,
                ]
            );
        }

        $modeBits = $perms & 0777;
        $worldReadable = ($perms & 0004) !== 0;
        $worldWritable = ($perms & 0002) !== 0;
        $groupWritable = ($perms & 0020) !== 0;
        $octal = sprintf('%04o', $modeBits);

        if ($worldReadable || $worldWritable) {
            return new PostureResult(
                self::CHECK_ID,
                'app/etc/env.php Permissions & Crypt Key Hygiene',
                PostureResult::STATUS_FAIL,
                'PCI-DSS 4.0 Req 3.5.1 / 3.6.1',
                sprintf(
                    'app/etc/env.php has overly permissive POSIX mode (%s): world-readable=%s, world-writable=%s.',
                    $octal,
                    $worldReadable ? 'yes' : 'no',
                    $worldWritable ? 'yes' : 'no'
                ),
                'Restrict POSIX permissions on app/etc/env.php to 0640 or 0600 so unprivileged local users cannot read encryption keys or credentials.',
                [
                    'env_file_present' => true,
                    'permissions_octal' => $octal,
                    'world_readable' => $worldReadable,
                    'world_writable' => $worldWritable,
                    'group_writable' => $groupWritable,
                    'crypt_key_count' => $cryptKeyCount,
                ]
            );
        }

        if ($cryptKeyCount < 1) {
            return new PostureResult(
                self::CHECK_ID,
                'app/etc/env.php Permissions & Crypt Key Hygiene',
                PostureResult::STATUS_FAIL,
                'PCI-DSS 4.0 Req 3.5.1 / 3.6.1',
                sprintf('app/etc/env.php permissions are safe (%s), but no active crypt key entries were detected.', $octal),
                'Verify that cryptographic key configuration is properly initialized in the environment configuration.',
                [
                    'env_file_present' => true,
                    'permissions_octal' => $octal,
                    'world_readable' => false,
                    'world_writable' => false,
                    'group_writable' => $groupWritable,
                    'crypt_key_count' => 0,
                ]
            );
        }

        if ($groupWritable) {
            return new PostureResult(
                self::CHECK_ID,
                'app/etc/env.php Permissions & Crypt Key Hygiene',
                PostureResult::STATUS_WARN,
                'PCI-DSS 4.0 Req 3.5.1 / 3.6.1',
                sprintf(
                    'app/etc/env.php is group-writable (POSIX mode %s), allowing non-owner group members to modify deployment configuration.',
                    $octal
                ),
                'Restrict POSIX permissions on app/etc/env.php to 0640 or 0600 so group access is read-only or disabled.',
                [
                    'env_file_present' => true,
                    'permissions_octal' => $octal,
                    'world_readable' => false,
                    'world_writable' => false,
                    'group_writable' => true,
                    'crypt_key_count' => $cryptKeyCount,
                ]
            );
        }

        return new PostureResult(
            self::CHECK_ID,
            'app/etc/env.php Permissions & Crypt Key Hygiene',
            PostureResult::STATUS_PASS,
            'PCI-DSS 4.0 Req 3.5.1 / 3.6.1',
            sprintf(
                'app/etc/env.php permissions are properly restricted (%s) with %d configured crypt key %s.',
                $octal,
                $cryptKeyCount,
                $cryptKeyCount === 1 ? 'entry' : 'entries'
            ),
            'No action required.',
            [
                'env_file_present' => true,
                'permissions_octal' => $octal,
                'world_readable' => false,
                'world_writable' => false,
                'group_writable' => false,
                'crypt_key_count' => $cryptKeyCount,
            ]
        );
    }

    /**
     * Pure helper that counts non-empty lines in crypt/key and returns ONLY an integer.
     * The secret value is never stored, logged, or returned.
     */
    private function countCryptKeyEntries(): int
    {
        try {
            $value = $this->deploymentConfig->get('crypt/key');
        } catch (\Throwable) {
            return 0;
        }

        if (!is_string($value) || $value === '') {
            return 0;
        }

        $lines = preg_split('/\r\n|\r|\n/', $value);
        if (!is_array($lines)) {
            return 0;
        }

        $count = 0;
        foreach ($lines as $line) {
            if (trim($line) !== '') {
                $count++;
            }
        }

        return $count;
    }
}
