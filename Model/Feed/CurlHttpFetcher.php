<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Feed;

class CurlHttpFetcher implements HttpFetcherInterface
{
    public const MAX_TIMEOUT_SECONDS = 5;

    /**
     * @inheritDoc
     */
    public function get(string $url, array $headers = [], int $timeoutSeconds = 5): HttpResponse
    {
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        if (!in_array($scheme, ['http', 'https'], true)) {
            return new HttpResponse(0, '', 'Unsupported URL scheme.');
        }

        $effectiveTimeout = min(max($timeoutSeconds, 1), self::MAX_TIMEOUT_SECONDS);
        $handle = curl_init($url);
        if ($handle === false) {
            return new HttpResponse(0, '', 'Failed to initialize cURL handle.');
        }

        $headerLines = ['Accept: application/json, application/octet-stream'];
        foreach ($headers as $name => $value) {
            $cleanName = str_replace(["\r", "\n"], '', $name);
            $cleanValue = str_replace(["\r", "\n"], '', $value);
            if ($cleanName !== '') {
                $headerLines[] = $cleanName . ': ' . $cleanValue;
            }
        }

        curl_setopt_array($handle, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPGET => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_CONNECTTIMEOUT => $effectiveTimeout,
            CURLOPT_TIMEOUT => $effectiveTimeout,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HTTPHEADER => $headerLines,
            CURLOPT_USERAGENT => 'Kadvora-LockSonar/1.0',
        ]);

        if (defined('CURLOPT_PROTOCOLS')) {
            curl_setopt($handle, CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
        }

        $body = curl_exec($handle);
        $curlError = curl_error($handle);
        $statusCode = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        curl_close($handle);

        if ($body === false || $curlError !== '') {
            return new HttpResponse($statusCode, '', $curlError !== '' ? $curlError : 'cURL request failed.');
        }

        return new HttpResponse($statusCode, (string) $body, null);
    }
}
