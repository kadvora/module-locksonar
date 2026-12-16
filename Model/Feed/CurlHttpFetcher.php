<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Feed;

use Kadvora\LockSonar\Model\Config\ConfigProvider;
use Kadvora\LockSonar\Model\Security\OutboundUrlGuard;
use Kadvora\LockSonar\Model\Security\SecretRedactor;

class CurlHttpFetcher implements HttpFetcherInterface
{
    public const MAX_TIMEOUT_SECONDS = 5;
    public const MAX_RESPONSE_BYTES = 10485760; // 10 MB

    private readonly OutboundUrlGuard $urlGuard;
    private readonly SecretRedactor $secretRedactor;
    private readonly ?ConfigProvider $configProvider;

    public function __construct(
        ?OutboundUrlGuard $urlGuard = null,
        ?SecretRedactor $secretRedactor = null,
        ?ConfigProvider $configProvider = null
    ) {
        $this->urlGuard = $urlGuard ?? new OutboundUrlGuard();
        $this->secretRedactor = $secretRedactor ?? new SecretRedactor();
        $this->configProvider = $configProvider;
    }

    /**
     * @inheritDoc
     */
    public function get(string $url, array $headers = [], int $timeoutSeconds = 5): HttpResponse
    {
        $trimmedUrl = trim($url);
        $allowPrivate = $this->configProvider !== null && $this->configProvider->isPrivateFeedNetworkAllowed();
        $allowedSchemes = $allowPrivate ? ['https', 'http'] : ['https'];
        $allowedPorts = $allowPrivate ? [80, 443] : [443];

        $validation = $this->urlGuard->validateUrl($trimmedUrl, $allowedSchemes, $allowedPorts, $allowPrivate);
        if (!$validation->isValid()) {
            return new HttpResponse(
                0,
                '',
                $validation->getError() ?? 'Feed URL rejected by SSRF guardrails.'
            );
        }

        $effectiveTimeout = min(max($timeoutSeconds, 1), self::MAX_TIMEOUT_SECONDS);
        $handle = curl_init($trimmedUrl);
        if ($handle === false) {
            return new HttpResponse(0, '', 'Failed to initialize cURL handle.');
        }

        $headerLines = ['Accept: application/json, application/octet-stream'];
        $knownSecrets = [];
        foreach ($headers as $name => $value) {
            $cleanName = trim(str_replace(["\r", "\n"], '', $name));
            $cleanValue = trim(str_replace(["\r", "\n"], '', $value));
            if ($cleanName !== '') {
                $headerLines[] = $cleanName . ': ' . $cleanValue;
                if (strtolower($cleanName) === 'authorization' && $cleanValue !== '') {
                    $knownSecrets[] = $cleanValue;
                }
            }
        }

        $responseBody = '';
        $sizeLimitExceeded = false;
        $maxBytes = self::MAX_RESPONSE_BYTES;

        $options = [
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_HTTPGET => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_CONNECTTIMEOUT => $effectiveTimeout,
            CURLOPT_TIMEOUT => $effectiveTimeout,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HTTPHEADER => $headerLines,
            CURLOPT_USERAGENT => 'Kadvora-LockSonar/1.0',
            CURLOPT_WRITEFUNCTION => static function (
                mixed $ch,
                string $chunk
            ) use (&$responseBody, &$sizeLimitExceeded, $maxBytes): int {
                $chunkLen = strlen($chunk);
                if (strlen($responseBody) + $chunkLen > $maxBytes) {
                    $sizeLimitExceeded = true;
                    return 0;
                }
                $responseBody .= $chunk;
                return $chunkLen;
            },
        ];

        if (!$validation->isIpLiteral()) {
            $resolveEntry = $validation->getCurlResolveEntry();
            if ($resolveEntry !== '') {
                $options[CURLOPT_RESOLVE] = [$resolveEntry];
            }
        }

        if (defined('CURLOPT_PROTOCOLS_STR')) {
            $options[CURLOPT_PROTOCOLS_STR] = $allowPrivate ? 'http,https' : 'https';
        } elseif (defined('CURLOPT_PROTOCOLS')) {
            $options[CURLOPT_PROTOCOLS] = $allowPrivate ? (CURLPROTO_HTTP | CURLPROTO_HTTPS) : CURLPROTO_HTTPS;
        }

        curl_setopt_array($handle, $options);

        $executed = curl_exec($handle);
        $curlError = curl_error($handle);
        $statusCode = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        unset($handle);

        if ($sizeLimitExceeded) {
            return new HttpResponse(
                $statusCode,
                '',
                sprintf('Feed response exceeded maximum allowed size of %d bytes.', self::MAX_RESPONSE_BYTES)
            );
        }

        if ($executed === false || $curlError !== '') {
            $rawError = $curlError !== '' ? $curlError : 'cURL request failed.';
            return new HttpResponse($statusCode, '', $this->secretRedactor->redact($rawError, $knownSecrets));
        }

        return new HttpResponse($statusCode, $responseBody, null);
    }
}
