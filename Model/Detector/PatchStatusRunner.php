<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Detector;

use Kadvora\LockSonar\Model\Security\SecretRedactor;
use Magento\Framework\App\Filesystem\DirectoryList;
use Psr\Log\LoggerInterface;

class PatchStatusRunner
{
    public const TIMEOUT_SECONDS = 15;
    public const MAX_STDOUT_BYTES = 2097152; // 2 MB
    public const MAX_STDERR_BYTES = 8192;    // 8 KB

    private readonly SecretRedactor $secretRedactor;

    public function __construct(
        private readonly DirectoryList $directoryList,
        private readonly LoggerInterface $logger,
        ?SecretRedactor $secretRedactor = null
    ) {
        $this->secretRedactor = $secretRedactor ?? new SecretRedactor();
    }

    /**
     * @return array{available: bool, applied: list<string>, missing: list<string>, error: string|null}
     */
    public function run(?string $projectRoot = null): array
    {
        $root = $projectRoot ?? $this->directoryList->getRoot();
        $realRoot = realpath($root);
        if ($realRoot === false) {
            return $this->unavailable('Project root could not be resolved.');
        }

        $candidate = $realRoot . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'patch-status';
        if (!is_file($candidate) || !is_executable($candidate)) {
            return $this->unavailable(null);
        }

        $realBinary = realpath($candidate);
        if ($realBinary === false || !str_starts_with($realBinary, $realRoot . DIRECTORY_SEPARATOR)) {
            $this->logger->warning('[LockSonar] Rejected patch-status binary outside project root.');
            return $this->unavailable('patch-status binary escaped project root.');
        }

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];

        $phpCli = $this->resolvePhpCliBinary();
        $command = $phpCli !== null
            ? [$phpCli, $realBinary, '--format=json']
            : [$realBinary, '--format=json'];
        $process = @proc_open($command, $descriptors, $pipes, $realRoot);
        if (!is_resource($process)) {
            $this->logger->warning('[LockSonar] Unable to start patch-status process.');
            return $this->unavailable('Unable to start patch-status process.');
        }

        fclose($pipes[0]);
        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);

        $stdout = '';
        $stderr = '';
        $stdoutOverflow = false;
        $deadline = microtime(true) + self::TIMEOUT_SECONDS;
        $timedOut = false;

        while (true) {
            $status = proc_get_status($process);
            $stdoutChunk = (string) stream_get_contents($pipes[1]);
            if ($stdoutChunk !== '') {
                if (strlen($stdout) + strlen($stdoutChunk) > self::MAX_STDOUT_BYTES) {
                    $stdoutOverflow = true;
                    proc_terminate($process, 9);
                    break;
                }
                $stdout .= $stdoutChunk;
            }

            $stderrChunk = (string) stream_get_contents($pipes[2]);
            if ($stderrChunk !== '' && strlen($stderr) < self::MAX_STDERR_BYTES) {
                $stderr .= substr($stderrChunk, 0, self::MAX_STDERR_BYTES - strlen($stderr));
            }

            if (!$status['running']) {
                break;
            }

            $remaining = $deadline - microtime(true);
            if ($remaining <= 0.0) {
                $timedOut = true;
                proc_terminate($process, 9);
                break;
            }

            $read = [$pipes[1], $pipes[2]];
            $write = null;
            $except = null;
            $sec = (int) floor($remaining);
            $usec = (int) (($remaining - $sec) * 1000000);
            @stream_select($read, $write, $except, $sec, $usec);
        }

        if (!$stdoutOverflow) {
            $tailStdout = (string) stream_get_contents($pipes[1], self::MAX_STDOUT_BYTES - strlen($stdout) + 1);
            if (strlen($stdout) + strlen($tailStdout) > self::MAX_STDOUT_BYTES) {
                $stdoutOverflow = true;
            } else {
                $stdout .= $tailStdout;
            }
        }
        if (strlen($stderr) < self::MAX_STDERR_BYTES) {
            $stderr .= (string) stream_get_contents($pipes[2], self::MAX_STDERR_BYTES - strlen($stderr));
        }
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($process);

        if ($stdoutOverflow) {
            $this->logger->warning('[LockSonar] patch-status output exceeded maximum allowed buffer.');
            return $this->unavailable('patch-status output exceeded maximum allowed size.');
        }

        if ($timedOut) {
            $this->logger->warning('[LockSonar] patch-status timed out after 15 seconds.');
            return $this->unavailable('patch-status timed out.');
        }

        if ($exitCode !== 0 && trim($stdout) === '') {
            $this->logger->warning(
                '[LockSonar] patch-status exited non-zero: ' . $this->secretRedactor->redact(trim($stderr))
            );
            return $this->unavailable('patch-status exited with code ' . $exitCode);
        }

        return $this->parseJsonOutput($stdout);
    }

    /**
     * Tolerant JSON adapter supporting common patch-status output structures.
     *
     * @return array{available: bool, applied: list<string>, missing: list<string>, error: string|null}
     */
    public function parseJsonOutput(string $rawJson): array
    {
        $trimmed = trim($rawJson);
        if ($trimmed === '') {
            return $this->unavailable('Empty output from patch-status.');
        }

        try {
            $decoded = json_decode($trimmed, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $exception) {
            $this->logger->warning('[LockSonar] Invalid JSON from patch-status: ' . $exception->getMessage());
            return $this->unavailable('Invalid JSON output from patch-status.');
        }

        if (!is_array($decoded)) {
            return $this->unavailable('Unexpected JSON structure from patch-status.');
        }

        $applied = [];
        $missing = [];

        if (is_array($decoded['applied'] ?? null)) {
            foreach ($decoded['applied'] as $item) {
                if (is_string($item) && $item !== '') {
                    $applied[] = strtoupper(trim($item));
                } elseif (is_array($item) && is_string($item['id'] ?? null)) {
                    $applied[] = strtoupper(trim($item['id']));
                }
            }
        }

        if (is_array($decoded['missing'] ?? null)) {
            foreach ($decoded['missing'] as $item) {
                if (is_string($item) && $item !== '') {
                    $missing[] = strtoupper(trim($item));
                } elseif (is_array($item) && is_string($item['id'] ?? null)) {
                    $missing[] = strtoupper(trim($item['id']));
                }
            }
        }

        $entries = is_array($decoded['patches'] ?? null)
            ? $decoded['patches']
            : (array_is_list($decoded) ? $decoded : []);

        foreach ($entries as $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $id = $entry['id'] ?? $entry['patch_id'] ?? $entry['name'] ?? null;
            if (!is_string($id) || trim($id) === '') {
                continue;
            }
            $normalizedId = strtoupper(trim($id));

            if (isset($entry['applied'])) {
                if ((bool) $entry['applied']) {
                    $applied[] = $normalizedId;
                } else {
                    $missing[] = $normalizedId;
                }
            } elseif (is_string($entry['status'] ?? null)) {
                $status = strtolower(trim($entry['status']));
                if (in_array($status, ['applied', 'installed', 'patched', 'present'], true)) {
                    $applied[] = $normalizedId;
                } elseif (in_array($status, ['missing', 'not_applied', 'not applied', 'reverted'], true)) {
                    $missing[] = $normalizedId;
                }
            }
        }

        return [
            'available' => true,
            'applied' => array_values(array_unique($applied)),
            'missing' => array_values(array_unique($missing)),
            'error' => null,
        ];
    }

    /**
     * Resolves a PHP CLI executable safe under both CLI and PHP-FPM SAPIs.
     */
    private function resolvePhpCliBinary(): ?string
    {
        if (PHP_SAPI === 'cli' && PHP_BINARY !== '' && is_file(PHP_BINARY) && is_executable(PHP_BINARY)) {
            return PHP_BINARY;
        }

        $candidates = [
            PHP_BINDIR . DIRECTORY_SEPARATOR . 'php',
            '/usr/local/bin/php',
            '/usr/bin/php',
        ];

        foreach ($candidates as $candidate) {
            if ($candidate !== '' && is_file($candidate) && is_executable($candidate)) {
                return $candidate;
            }
        }

        return null;
    }

    /**
     * @return array{available: bool, applied: list<string>, missing: list<string>, error: string|null}
     */
    private function unavailable(?string $error): array
    {
        return [
            'available' => false,
            'applied' => [],
            'missing' => [],
            'error' => $error,
        ];
    }
}
