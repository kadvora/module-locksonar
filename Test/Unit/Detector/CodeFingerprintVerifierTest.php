<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Detector;

use Kadvora\LockSonar\Model\Detector\CodeFingerprintVerifier;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

final class CodeFingerprintVerifierTest extends TestCase
{
    private string $tempRoot;
    private string $outsideDir;
    private CodeFingerprintVerifier $verifier;

    protected function setUp(): void
    {
        $suffix = bin2hex(random_bytes(6));
        $this->tempRoot = sys_get_temp_dir() . '/locksonar_fp_root_' . $suffix;
        $this->outsideDir = sys_get_temp_dir() . '/locksonar_fp_outside_' . $suffix;

        mkdir($this->tempRoot . '/vendor/magento/module-sample', 0750, true);
        mkdir($this->outsideDir, 0750, true);

        $this->verifier = new CodeFingerprintVerifier(new NullLogger());
    }

    protected function tearDown(): void
    {
        $this->removeDirectory($this->tempRoot);
        $this->removeDirectory($this->outsideDir);
    }

    public function testContainsStringAndNotContainsString(): void
    {
        $relPath = 'vendor/magento/module-sample/Sample.php';
        file_put_contents($this->tempRoot . '/' . $relPath, "<?php\n// patched_guard_token\n");

        self::assertNull($this->verifier->verifySingle(
            $this->tempRoot, $relPath, CodeFingerprintVerifier::MATCH_CONTAINS_STRING, ''
        ));
        self::assertTrue($this->verifier->verifySingle(
            $this->tempRoot,
            $relPath,
            CodeFingerprintVerifier::MATCH_CONTAINS_STRING,
            'patched_guard_token'
        ));

        self::assertFalse($this->verifier->verifySingle(
            $this->tempRoot,
            $relPath,
            CodeFingerprintVerifier::MATCH_CONTAINS_STRING,
            'missing_token'
        ));

        self::assertTrue($this->verifier->verifySingle(
            $this->tempRoot,
            $relPath,
            CodeFingerprintVerifier::MATCH_NOT_CONTAINS_STRING,
            'vulnerable_legacy_call'
        ));
    }

    public function testSha256MatchAndMismatch(): void
    {
        $relPath = 'vendor/magento/module-sample/HashTarget.php';
        $content = "<?php\nreturn 'fixed';\n";
        file_put_contents($this->tempRoot . '/' . $relPath, $content);
        $expectedHash = hash('sha256', $content);

        self::assertTrue($this->verifier->verifySingle(
            $this->tempRoot,
            $relPath,
            CodeFingerprintVerifier::MATCH_SHA256,
            $expectedHash
        ));

        self::assertFalse($this->verifier->verifySingle(
            $this->tempRoot,
            $relPath,
            CodeFingerprintVerifier::MATCH_SHA256,
            str_repeat('0', 64)
        ));
    }

    public function testRejectsTraversalAbsolutePathAndEscapingSymlink(): void
    {
        $outsideSecret = $this->outsideDir . '/secret.txt';
        file_put_contents($outsideSecret, 'TOP_SECRET_OUTSIDE');

        $symlinkPath = $this->tempRoot . '/vendor/magento/module-sample/escaped_link.php';
        symlink($outsideSecret, $symlinkPath);

        self::assertNull($this->verifier->verifySingle(
            $this->tempRoot,
            '../' . basename($this->outsideDir) . '/secret.txt',
            CodeFingerprintVerifier::MATCH_CONTAINS_STRING,
            'TOP_SECRET_OUTSIDE'
        ));

        self::assertNull($this->verifier->verifySingle(
            $this->tempRoot,
            $outsideSecret,
            CodeFingerprintVerifier::MATCH_CONTAINS_STRING,
            'TOP_SECRET_OUTSIDE'
        ));

        self::assertNull($this->verifier->verifySingle(
            $this->tempRoot,
            "vendor/magento/module-sample/Sample.php\0.txt",
            CodeFingerprintVerifier::MATCH_CONTAINS_STRING,
            'anything'
        ));

        self::assertNull($this->verifier->verifySingle(
            $this->tempRoot,
            'vendor/magento/module-sample/escaped_link.php',
            CodeFingerprintVerifier::MATCH_CONTAINS_STRING,
            'TOP_SECRET_OUTSIDE'
        ));
    }

    public function testVerifyRuleFingerprintsRequiresAllMatchesAndDoesNotReturnTrueOnPartialNull(): void
    {
        $existingFile = 'vendor/magento/module-sample/Patched.php';
        file_put_contents($this->tempRoot . '/' . $existingFile, "<?php\n// fixed_marker_1\n// fixed_marker_2\n");

        // All fingerprints match -> true
        self::assertTrue($this->verifier->verifyRuleFingerprints($this->tempRoot, [
            [
                'relative_path' => $existingFile,
                'match_type' => CodeFingerprintVerifier::MATCH_CONTAINS_STRING,
                'expected_value' => 'fixed_marker_1',
            ],
            [
                'relative_path' => $existingFile,
                'match_type' => CodeFingerprintVerifier::MATCH_CONTAINS_STRING,
                'expected_value' => 'fixed_marker_2',
            ],
        ]));

        // One matches (true) and second file is missing (null) -> MUST return null (NOT true!)
        self::assertNull($this->verifier->verifyRuleFingerprints($this->tempRoot, [
            [
                'relative_path' => $existingFile,
                'match_type' => CodeFingerprintVerifier::MATCH_CONTAINS_STRING,
                'expected_value' => 'fixed_marker_1',
            ],
            [
                'relative_path' => 'vendor/magento/module-sample/DoesNotExist.php',
                'match_type' => CodeFingerprintVerifier::MATCH_CONTAINS_STRING,
                'expected_value' => 'other_marker',
            ],
        ]));

        // One matches (true) and second uses unsupported match_type (null) -> MUST return null
        self::assertNull($this->verifier->verifyRuleFingerprints($this->tempRoot, [
            [
                'relative_path' => $existingFile,
                'match_type' => CodeFingerprintVerifier::MATCH_CONTAINS_STRING,
                'expected_value' => 'fixed_marker_1',
            ],
            [
                'relative_path' => $existingFile,
                'match_type' => 'regex',
                'expected_value' => '/fixed_marker_1/',
            ],
        ]));

        // One is missing (null) and second explicitly fails (false) -> MUST return false
        self::assertFalse($this->verifier->verifyRuleFingerprints($this->tempRoot, [
            [
                'relative_path' => 'vendor/magento/module-sample/DoesNotExist.php',
                'match_type' => CodeFingerprintVerifier::MATCH_CONTAINS_STRING,
                'expected_value' => 'other_marker',
            ],
            [
                'relative_path' => $existingFile,
                'match_type' => CodeFingerprintVerifier::MATCH_CONTAINS_STRING,
                'expected_value' => 'missing_patch_token',
            ],
        ]));
    }

    public function testRejectsSensitiveAndNonCodeFilesInsideProjectRoot(): void
    {
        mkdir($this->tempRoot . '/app/etc', 0755, true);
        file_put_contents($this->tempRoot . '/app/etc/env.php', "<?php return ['crypt' => ['key' => 'super-secret']];");
        file_put_contents($this->tempRoot . '/.env', 'SECRET=123');
        file_put_contents($this->tempRoot . '/auth.json', '{"http-basic":{}}');
        mkdir($this->tempRoot . '/vendor/example', 0755, true);
        file_put_contents($this->tempRoot . '/vendor/example/private.key', 'SECRET_KEY');

        self::assertNull($this->verifier->verifySingle($this->tempRoot, 'app/etc/env.php', CodeFingerprintVerifier::MATCH_CONTAINS_STRING, 'super-secret'));
        self::assertNull($this->verifier->verifySingle($this->tempRoot, '.env', CodeFingerprintVerifier::MATCH_CONTAINS_STRING, 'SECRET'));
        self::assertNull($this->verifier->verifySingle($this->tempRoot, 'auth.json', CodeFingerprintVerifier::MATCH_CONTAINS_STRING, 'http-basic'));
        self::assertNull($this->verifier->verifySingle($this->tempRoot, 'vendor/example/private.key', CodeFingerprintVerifier::MATCH_CONTAINS_STRING, 'SECRET_KEY'));
    }

    private function removeDirectory(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = scandir($dir);
        if (!is_array($items)) {
            return;
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . DIRECTORY_SEPARATOR . $item;
            if (is_link($path) || is_file($path)) {
                @unlink($path);
            } elseif (is_dir($path)) {
                $this->removeDirectory($path);
            }
        }
        @rmdir($dir);
    }
}
