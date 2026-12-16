<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Notifier;

use Kadvora\LockSonar\Model\Feed\HttpResponse;
use Kadvora\LockSonar\Model\Security\OutboundUrlGuard;
use Kadvora\LockSonar\Model\Security\SecretRedactor;

class CurlHttpPostClient implements HttpPostClientInterface
{
    public const MAX_TIMEOUT_SECONDS = 4;
    public const MAX_RESPONSE_BYTES = 262144; // 256 KB

    private readonly OutboundUrlGuard $urlGuard;
    private readonly SecretRedactor $secretRedactor;

    public function __construct(
        ?OutboundUrlGuard $urlGuard = null,
        ?SecretRedactor $secretRedactor = null
    ) {
        $this->urlGuard = $urlGuard ?? new OutboundUrlGuard();
        $this->secretRedactor = $secretRedactor ?? new SecretRedactor();
    }

    /**
     * @inheritDoc
     */
    public function postJson(
        string $url,
        string $jsonBody,
        array $headers = [],
        int $timeoutSeconds = self::MAX_TIMEOUT_SECONDS
    ): HttpResponse {
        $trimmedUrl = trim($url);
        $validation = $this->urlGuard->validateUrl($trimmedUrl, ['https'], [443], false);
        if (!$validation->isValid()) {
            return new HttpResponse(
                0,
                '',
                $validation->getError() ?? 'Outbound URL rejected by SSRF guardrails.'
            );
        }

        $effectiveTimeout = min(max($timeoutSeconds, 1), self::MAX_TIMEOUT_SECONDS);
        $handle = curl_init($trimmedUrl);
        if ($handle === false) {
            return new HttpResponse(0, '', 'Failed to initialize cURL handle.');
        }

        $headerLines = [];
        $knownSecrets = [];
        $hasContentType = false;
        $hasAccept = false;
        foreach ($headers as $name => $value) {
            $cleanName = trim(str_replace(["\r", "\n"], '', $name));
            $cleanValue = trim(str_replace(["\r", "\n"], '', $value));
            if ($cleanName === '') {
                continue;
            }
            $lowerName = strtolower($cleanName);
            if ($lowerName === 'content-type') {
                $hasContentType = true;
            } elseif ($lowerName === 'accept') {
                $hasAccept = true;
            } elseif (in_array($lowerName, ['authorization', 'x-postmark-server-token', 'api-key', 'x-api-key'], true)) {
                if ($cleanValue !== '') {
                    $knownSecrets[] = $cleanValue;
                }
            }
            $headerLines[] = $cleanName . ': ' . $cleanValue;
        }

        if (!$hasContentType) {
            $headerLines[] = 'Content-Type: application/json; charset=utf-8';
        }
        if (!$hasAccept) {
            $headerLines[] = 'Accept: application/json';
        }

        $responseBody = '';
        $sizeLimitExceeded = false;
        $maxBytes = self::MAX_RESPONSE_BYTES;

        $options = [
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $jsonBody,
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
            $options[CURLOPT_PROTOCOLS_STR] = 'https';
        } elseif (defined('CURLOPT_PROTOCOLS')) {
            $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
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
                sprintf('Response exceeded maximum allowed size of %d bytes.', self::MAX_RESPONSE_BYTES)
            );
        }

        if ($executed === false || $curlError !== '') {
            $rawError = $curlError !== '' ? $curlError : 'cURL POST request failed.';
            $sanitizedError = $this->secretRedactor->redact($rawError, $knownSecrets);
            return new HttpResponse($statusCode, '', $sanitizedError);
        }

        return new HttpResponse($statusCode, $responseBody, null);
    }
}
