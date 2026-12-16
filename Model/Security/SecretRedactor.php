<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Security;

class SecretRedactor
{
    /**
     * Redacts secrets, credentials, Telegram bot tokens, auth headers, and webhook paths/queries from text.
     *
     * @param string $text
     * @param list<string|null> $knownSecrets
     * @param list<string|null> $secretUrls
     */
    public function redact(string $text, array $knownSecrets = [], array $secretUrls = []): string
    {
        if ($text === '') {
            return '';
        }

        $result = $text;

        // 1. Redact full secret URLs (e.g. Slack/Teams/Discord webhooks) preserving scheme + host only.
        foreach ($secretUrls as $url) {
            if (!is_string($url) || trim($url) === '') {
                continue;
            }
            $cleanUrl = trim($url);
            $safeUrl = $this->redactUrl($cleanUrl);
            $result = str_replace($cleanUrl, $safeUrl, $result);

            $parts = parse_url($cleanUrl);
            if (is_array($parts)) {
                $pathAndQuery = (string) ($parts['path'] ?? '');
                if (isset($parts['query']) && $parts['query'] !== '') {
                    $pathAndQuery .= '?' . $parts['query'];
                }
                if (isset($parts['fragment']) && $parts['fragment'] !== '') {
                    $pathAndQuery .= '#' . $parts['fragment'];
                }
                if (strlen($pathAndQuery) > 1 && $pathAndQuery !== '/[REDACTED]') {
                    $result = str_replace($pathAndQuery, '/[REDACTED]', $result);
                }
            }
        }

        // 2. Redact known secrets (longest first to avoid partial match artifacts).
        $expandedSecrets = [];
        foreach ($knownSecrets as $secret) {
            if (!is_string($secret) || trim($secret) === '') {
                continue;
            }
            $trimmedSecret = trim($secret);
            $expandedSecrets[] = $trimmedSecret;

            if (str_contains($trimmedSecret, '://') && str_contains($trimmedSecret, '@')) {
                foreach ($this->extractDsnSecrets($trimmedSecret) as $dsnSecret) {
                    $expandedSecrets[] = $dsnSecret;
                }
            } else {
                $decoded = rawurldecode($trimmedSecret);
                if ($decoded !== '' && $decoded !== $trimmedSecret) {
                    $expandedSecrets[] = $decoded;
                }
                $encoded = rawurlencode($decoded);
                if ($encoded !== '' && $encoded !== $trimmedSecret) {
                    $expandedSecrets[] = $encoded;
                }
            }
        }

        $expandedSecrets = array_values(array_unique(array_filter(
            $expandedSecrets,
            static fn (string $candidate): bool => $candidate !== ''
        )));
        usort(
            $expandedSecrets,
            static fn (string $a, string $b): int => strlen($b) <=> strlen($a)
        );

        foreach ($expandedSecrets as $secret) {
            $result = str_replace($secret, '[REDACTED]', $result);
        }

        // 3. Redact credentials embedded in URLs or DSNs: scheme://user:pass@host -> scheme://[REDACTED]@host
        $dsnReplaced = preg_replace(
            '#([a-z][a-z0-9+.-]*://)([^/\s@]+@)#i',
            '$1[REDACTED]@',
            $result
        );
        if (is_string($dsnReplaced)) {
            $result = $dsnReplaced;
        }

        // 4. Redact Telegram bot tokens ONLY (bot<digits>:<token>) without corrupting words like "both".
        $telegramReplaced = preg_replace(
            '/(\/|^|\b)bot[0-9]+:[0-9A-Za-z_-]+/i',
            '$1[REDACTED_BOT_TOKEN]',
            $result
        );
        if (is_string($telegramReplaced)) {
            $result = $telegramReplaced;
        }

        // 5. Redact Bearer, X-Postmark-Server-Token, and api-key header/field values.
        $headerPatterns = [
            '/(Authorization\s*:\s*Bearer\s+)[^\s,"\';]+/i' => '$1[REDACTED]',
            '/\b(Bearer\s+)[A-Za-z0-9._~+\/=-]{6,}/i' => '$1[REDACTED]',
            '/(X-Postmark-Server-Token\s*[:=]\s*["\']?)[^\s,"\';}]+/i' => '$1[REDACTED]',
            '/((?:^|[\s,{;"\'])api[-_]?key\s*[:=]\s*["\']?)[^\s,"\';}]+/i' => '$1[REDACTED]',
        ];

        foreach ($headerPatterns as $pattern => $replacement) {
            $replaced = preg_replace($pattern, $replacement, $result);
            if (is_string($replaced)) {
                $result = $replaced;
            }
        }

        return $result;
    }

    /**
     * Redacts credentials, path, query, and fragment of a URL, preserving only scheme + host (+ port if present).
     */
    public function redactUrl(string $url): string
    {
        $parts = parse_url(trim($url));
        if (!is_array($parts)) {
            return '[REDACTED_URL]';
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $host = trim((string) ($parts['host'] ?? ''));
        if ($scheme === '' || $host === '') {
            return '[REDACTED_URL]';
        }

        $portSuffix = isset($parts['port']) ? ':' . (int) $parts['port'] : '';

        return sprintf('%s://%s%s/[REDACTED]', $scheme, $host, $portSuffix);
    }

    /**
     * Extracts raw DSN plus both decoded and URL-encoded password forms for comprehensive scrubbing.
     *
     * @return list<string>
     */
    public function extractDsnSecrets(?string $dsn): array
    {
        if ($dsn === null || trim($dsn) === '') {
            return [];
        }

        $trimmed = trim($dsn);
        $secrets = [$trimmed];
        $parts = parse_url($trimmed);
        if (!is_array($parts)) {
            return $secrets;
        }

        if (isset($parts['pass']) && $parts['pass'] !== '') {
            $rawPass = (string) $parts['pass'];
            $decodedPass = rawurldecode($rawPass);
            $encodedPass = rawurlencode($decodedPass);

            $secrets[] = $rawPass;
            if ($decodedPass !== '') {
                $secrets[] = $decodedPass;
            }
            if ($encodedPass !== '') {
                $secrets[] = $encodedPass;
            }
        }

        if (isset($parts['user'], $parts['pass']) && $parts['user'] !== '' && $parts['pass'] !== '') {
            $secrets[] = $parts['user'] . ':' . $parts['pass'];
            $secrets[] = rawurldecode((string) $parts['user']) . ':' . rawurldecode((string) $parts['pass']);
        }

        return array_values(array_unique(array_filter(
            $secrets,
            static fn (string $value): bool => $value !== ''
        )));
    }
}
