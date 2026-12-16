<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Notifier;

use Kadvora\LockSonar\Model\Feed\HttpResponse;

class CurlHttpPostClient implements HttpPostClientInterface
{
    public const MAX_TIMEOUT_SECONDS = 4;

    /**
     * @inheritDoc
     */
    public function postJson(
        string $url,
        string $jsonBody,
        array $headers = [],
        int $timeoutSeconds = self::MAX_TIMEOUT_SECONDS
    ): HttpResponse {
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        if (!in_array($scheme, ['http', 'https'], true)) {
            return new HttpResponse(0, '', 'Unsupported URL scheme.');
        }

        $effectiveTimeout = min(max($timeoutSeconds, 1), self::MAX_TIMEOUT_SECONDS);
        $handle = curl_init($url);
        if ($handle === false) {
            return new HttpResponse(0, '', 'Failed to initialize cURL handle.');
        }

        $headerLines = [];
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
            }
            $headerLines[] = $cleanName . ': ' . $cleanValue;
        }

        if (!$hasContentType) {
            $headerLines[] = 'Content-Type: application/json; charset=utf-8';
        }
        if (!$hasAccept) {
            $headerLines[] = 'Accept: application/json';
        }

        $options = [
            CURLOPT_RETURNTRANSFER => true,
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
        ];

        if (defined('CURLOPT_PROTOCOLS')) {
            $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTP | CURLPROTO_HTTPS;
        }

        curl_setopt_array($handle, $options);

        $body = curl_exec($handle);
        $curlError = curl_error($handle);
        $statusCode = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        unset($handle);

        if ($body === false || $curlError !== '') {
            $sanitizedError = $this->sanitizeError($curlError !== '' ? $curlError : 'cURL POST request failed.');
            return new HttpResponse($statusCode, '', $sanitizedError);
        }

        return new HttpResponse($statusCode, (string) $body, null);
    }

    private function sanitizeError(string $error): string
    {
        $sanitized = preg_replace('/bot[0-9A-Za-z:_-]+/i', 'bot[REDACTED]', $error);
        return is_string($sanitized) ? $sanitized : 'cURL POST request failed.';
    }
}
