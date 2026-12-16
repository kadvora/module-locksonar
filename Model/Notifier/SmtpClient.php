<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Notifier;

use Kadvora\LockSonar\Model\Security\OutboundUrlGuard;

class SmtpClient
{
    public const DEFAULT_TIMEOUT_SECONDS = 5;
    public const MAX_TIMEOUT_SECONDS = 5;

    /** @var list<int> */
    public const ALLOWED_PORTS = [25, 465, 587, 1025, 2525];

    private readonly OutboundUrlGuard $urlGuard;

    public function __construct(?OutboundUrlGuard $urlGuard = null)
    {
        $this->urlGuard = $urlGuard ?? new OutboundUrlGuard();
    }

    /**
     * Parse an SMTP DSN into normalized connection parameters.
     *
     * Supported schemes:
     * - smtp://[user:pass@]host[:port]
     * - smtp+starttls://[user:pass@]host[:port]
     * - smtps://[user:pass@]host[:port]
     *
     * @return array{scheme: string, host: string, port: int, username: string|null, password: string|null}
     * @throws \InvalidArgumentException
     */
    public function parseDsn(string $dsn): array
    {
        $trimmed = trim($dsn);
        if ($trimmed === '') {
            throw new \InvalidArgumentException('SMTP DSN is empty.');
        }

        $parts = parse_url($trimmed);
        if (!is_array($parts)) {
            throw new \InvalidArgumentException('Malformed SMTP DSN.');
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if (!in_array($scheme, ['smtp', 'smtp+starttls', 'smtps'], true)) {
            throw new \InvalidArgumentException('Unsupported SMTP DSN scheme.');
        }

        $host = trim((string) ($parts['host'] ?? ''));
        if ($host === '' || preg_match('/[\r\n\s]/', $host) === 1) {
            throw new \InvalidArgumentException('Invalid SMTP host in DSN.');
        }

        $defaultPort = match ($scheme) {
            'smtps' => 465,
            'smtp+starttls' => 587,
            default => 25,
        };
        $port = isset($parts['port']) ? (int) $parts['port'] : $defaultPort;
        if ($port < 1 || $port > 65535) {
            throw new \InvalidArgumentException('Invalid SMTP port in DSN.');
        }

        $username = isset($parts['user']) && $parts['user'] !== ''
            ? rawurldecode((string) $parts['user'])
            : null;
        $password = isset($parts['pass'])
            ? rawurldecode((string) $parts['pass'])
            : null;

        if ($scheme === 'smtp' && ($username !== null || $password !== null)) {
            throw new \InvalidArgumentException(
                'Plaintext smtp:// DSN with authentication credentials is prohibited; use smtps:// or smtp+starttls://.'
            );
        }

        return [
            'scheme' => $scheme,
            'host' => $host,
            'port' => $port,
            'username' => $username,
            'password' => $password,
        ];
    }

    /**
     * Send a MIME multipart/alternative email over native PHP sockets.
     *
     * @param string $dsn
     * @param string $fromEmail
     * @param string $fromName
     * @param list<string> $recipients
     * @param string $subject
     * @param string $plainBody
     * @param string $htmlBody
     * @param int $timeoutSeconds
     * @throws \RuntimeException|\InvalidArgumentException
     */
    public function send(
        string $dsn,
        string $fromEmail,
        string $fromName,
        array $recipients,
        string $subject,
        string $plainBody,
        string $htmlBody,
        int $timeoutSeconds = self::DEFAULT_TIMEOUT_SECONDS
    ): void {
        $config = $this->parseDsn($dsn);
        $cleanFrom = $this->validateEmail($fromEmail, 'sender');

        if ($recipients === []) {
            throw new \InvalidArgumentException('At least one email recipient is required.');
        }

        $cleanRecipients = [];
        foreach ($recipients as $recipient) {
            $cleanRecipients[] = $this->validateEmail($recipient, 'recipient');
        }

        $validation = $this->urlGuard->validateHostAndPort(
            $config['host'],
            $config['port'],
            self::ALLOWED_PORTS,
            true
        );
        if (!$validation->isValid()) {
            throw new \InvalidArgumentException(
                $validation->getError() ?? 'SMTP target host or port is blocked by SSRF guardrails.'
            );
        }

        $timeout = min(max($timeoutSeconds, 1), self::MAX_TIMEOUT_SECONDS);
        $transportPrefix = $config['scheme'] === 'smtps' ? 'tls://' : 'tcp://';
        $remote = sprintf('%s%s:%d', $transportPrefix, $validation->formatSocketHost(), $config['port']);

        $contextOptions = [];
        if ($config['scheme'] === 'smtps' || $config['scheme'] === 'smtp+starttls') {
            $contextOptions['ssl'] = [
                'verify_peer' => true,
                'verify_peer_name' => true,
                'allow_self_signed' => false,
                'peer_name' => $config['host'],
                'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT,
            ];
        }

        $context = stream_context_create($contextOptions);
        $errno = 0;
        $errstr = '';
        $socket = @stream_socket_client(
            $remote,
            $errno,
            $errstr,
            $timeout,
            STREAM_CLIENT_CONNECT,
            $context
        );

        if (!is_resource($socket)) {
            throw new \RuntimeException(
                sprintf(
                    'SMTP connection to %s:%d failed (%d): %s',
                    $config['host'],
                    $config['port'],
                    $errno,
                    $errstr !== '' ? $errstr : 'unable to connect'
                )
            );
        }

        stream_set_timeout($socket, $timeout);

        try {
            $this->expectResponse($socket, [220]);

            $ehloHost = $this->resolveClientHost();
            $ehloResponse = $this->sendCommand($socket, 'EHLO ' . $ehloHost, [250]);

            if ($config['scheme'] === 'smtp+starttls') {
                $this->sendCommand($socket, 'STARTTLS', [220]);
                $cryptoEnabled = @stream_socket_enable_crypto(
                    $socket,
                    true,
                    STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT
                );
                if ($cryptoEnabled !== true) {
                    throw new \RuntimeException('SMTP STARTTLS negotiation failed.');
                }
                $ehloResponse = $this->sendCommand($socket, 'EHLO ' . $ehloHost, [250]);
            }

            if ($config['username'] !== null) {
                $this->authenticate(
                    $socket,
                    $ehloResponse,
                    $config['username'],
                    $config['password'] ?? ''
                );
            }

            $this->sendCommand($socket, 'MAIL FROM:<' . $cleanFrom . '>', [250]);

            foreach ($cleanRecipients as $recipient) {
                $this->sendCommand($socket, 'RCPT TO:<' . $recipient . '>', [250, 251]);
            }

            $this->sendCommand($socket, 'DATA', [354]);

            $mimeMessage = $this->buildMimeMessage(
                $cleanFrom,
                $fromName,
                $cleanRecipients,
                $subject,
                $plainBody,
                $htmlBody,
                $ehloHost
            );
            $dotStuffed = preg_replace('/^\./m', '..', $mimeMessage);
            $payload = (is_string($dotStuffed) ? $dotStuffed : $mimeMessage) . "\r\n.\r\n";

            $this->writeAll($socket, $payload);
            $this->expectResponse($socket, [250]);

            try {
                $this->sendCommand($socket, 'QUIT', [221]);
            } catch (\Throwable) {
                // Ignore QUIT errors after message acceptance
            }
        } finally {
            fclose($socket);
        }
    }

    /**
     * @param resource $socket
     */
    private function authenticate($socket, string $ehloResponse, string $username, string $password): void
    {
        $upperEhlo = strtoupper($ehloResponse);
        $supportsLogin = str_contains($upperEhlo, 'AUTH') && str_contains($upperEhlo, 'LOGIN');
        $supportsPlain = str_contains($upperEhlo, 'AUTH') && str_contains($upperEhlo, 'PLAIN');

        if ($supportsPlain || !$supportsLogin) {
            $token = base64_encode("\0" . $username . "\0" . $password);
            $this->writeAll($socket, 'AUTH PLAIN ' . $token . "\r\n");
            $response = $this->readResponse($socket);
            if ($response['code'] === 235) {
                return;
            }
            if (!$supportsLogin) {
                throw new \RuntimeException(
                    sprintf('SMTP AUTH PLAIN failed with status %d.', $response['code'])
                );
            }
        }

        $this->sendCommand($socket, 'AUTH LOGIN', [334]);
        $this->writeAll($socket, base64_encode($username) . "\r\n");
        $userResp = $this->readResponse($socket);
        if ($userResp['code'] !== 334) {
            throw new \RuntimeException(
                sprintf('SMTP AUTH LOGIN username rejected with status %d.', $userResp['code'])
            );
        }

        $this->writeAll($socket, base64_encode($password) . "\r\n");
        $passResp = $this->readResponse($socket);
        if ($passResp['code'] !== 235) {
            throw new \RuntimeException(
                sprintf('SMTP AUTH LOGIN password rejected with status %d.', $passResp['code'])
            );
        }
    }

    /**
     * @param resource $socket
     * @param list<int> $expectedCodes
     */
    private function sendCommand($socket, string $command, array $expectedCodes): string
    {
        $this->writeAll($socket, $command . "\r\n");
        return $this->expectResponse($socket, $expectedCodes);
    }

    /**
     * @param resource $socket
     * @param list<int> $expectedCodes
     */
    private function expectResponse($socket, array $expectedCodes): string
    {
        $response = $this->readResponse($socket);
        if (!in_array($response['code'], $expectedCodes, true)) {
            throw new \RuntimeException(
                sprintf('Unexpected SMTP response code %d.', $response['code'])
            );
        }

        return $response['message'];
    }

    private const MAX_RESPONSE_LINES = 64;
    private const MAX_RESPONSE_BYTES = 16384;

    /**
     * @param resource $socket
     * @return array{code: int, message: string}
     */
    private function readResponse($socket, int $timeoutSeconds = 6): array
    {
        $lines = [];
        $code = 0;
        $totalBytes = 0;
        $deadline = microtime(true) + max(1, $timeoutSeconds);

        while (true) {
            if (microtime(true) >= $deadline) {
                throw new \RuntimeException('SMTP server response exceeded global deadline.');
            }
            if (count($lines) >= self::MAX_RESPONSE_LINES) {
                throw new \RuntimeException('SMTP server response exceeded maximum line limit.');
            }

            $line = fgets($socket, 2048);
            if ($line === false) {
                $meta = stream_get_meta_data($socket);
                if (!empty($meta['timed_out'])) {
                    throw new \RuntimeException('SMTP server response timed out.');
                }
                throw new \RuntimeException('SMTP connection closed unexpectedly.');
            }

            $totalBytes += strlen($line);
            if ($totalBytes > self::MAX_RESPONSE_BYTES) {
                throw new \RuntimeException('SMTP server response exceeded maximum size limit.');
            }

            $lines[] = rtrim($line, "\r\n");
            if (strlen($line) >= 3 && ctype_digit(substr($line, 0, 3))) {
                $code = (int) substr($line, 0, 3);
                if (strlen($line) < 4 || $line[3] !== '-') {
                    break;
                }
            } else {
                break;
            }
        }

        return [
            'code' => $code,
            'message' => implode("\n", $lines),
        ];
    }

    /**
     * @param resource $socket
     */
    private function writeAll($socket, string $data): void
    {
        $length = strlen($data);
        $writtenTotal = 0;

        while ($writtenTotal < $length) {
            $written = @fwrite($socket, substr($data, $writtenTotal));
            if ($written === false || $written === 0) {
                throw new \RuntimeException('Failed to write to SMTP socket.');
            }
            $writtenTotal += $written;
        }
    }

    /**
     * @param list<string> $recipients
     */
    private function buildMimeMessage(
        string $fromEmail,
        string $fromName,
        array $recipients,
        string $subject,
        string $plainBody,
        string $htmlBody,
        string $clientHost
    ): string {
        $boundary = 'locksonar_' . bin2hex(random_bytes(12));
        $cleanFromName = $this->encodeHeaderValue($fromName, true);
        $fromHeader = $cleanFromName !== ''
            ? sprintf('%s <%s>', $cleanFromName, $fromEmail)
            : $fromEmail;

        $headers = [
            'Date: ' . gmdate('D, d M Y H:i:s +0000'),
            'Message-ID: <' . bin2hex(random_bytes(12)) . '@' . $clientHost . '>',
            'From: ' . $fromHeader,
            'To: ' . implode(', ', $recipients),
            'Subject: ' . $this->encodeHeaderValue($subject),
            'MIME-Version: 1.0',
            'Content-Type: multipart/alternative; boundary="' . $boundary . '"',
        ];

        $parts = [
            '--' . $boundary,
            'Content-Type: text/plain; charset=UTF-8',
            'Content-Transfer-Encoding: base64',
            '',
            rtrim(chunk_split(base64_encode($plainBody), 76, "\r\n"), "\r\n"),
            '--' . $boundary,
            'Content-Type: text/html; charset=UTF-8',
            'Content-Transfer-Encoding: base64',
            '',
            rtrim(chunk_split(base64_encode($htmlBody), 76, "\r\n"), "\r\n"),
            '--' . $boundary . '--',
        ];

        return implode("\r\n", $headers) . "\r\n\r\n" . implode("\r\n", $parts);
    }

    private function encodeHeaderValue(string $value, bool $isAddressDisplayName = false): string
    {
        $clean = trim(str_replace(["\r", "\n"], ' ', $value));
        if ($clean === '') {
            return '';
        }

        if (preg_match('/[^\x20-\x7E]/', $clean) === 1) {
            return '=?UTF-8?B?' . base64_encode($clean) . '?=';
        }

        if ($isAddressDisplayName && preg_match('/[()<>\[\]:;@\\\\,"]/', $clean) === 1) {
            return '=?UTF-8?B?' . base64_encode($clean) . '?=';
        }

        return $clean;
    }

    private function validateEmail(string $email, string $role): string
    {
        $clean = trim($email);
        if ($clean === ''
            || preg_match('/[\r\n]/', $clean) === 1
            || filter_var($clean, FILTER_VALIDATE_EMAIL) === false
        ) {
            throw new \InvalidArgumentException(sprintf('Invalid SMTP %s email address.', $role));
        }

        return $clean;
    }

    private function resolveClientHost(): string
    {
        $hostname = gethostname();
        if (is_string($hostname) && preg_match('/^[a-zA-Z0-9.-]+$/', $hostname) === 1) {
            return $hostname;
        }

        return 'localhost';
    }
}
