<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Notifier;

use Kadvora\LockSonar\Model\Feed\HttpResponse;

interface HttpPostClientInterface
{
    /**
     * Send an HTTP POST request with a raw JSON payload.
     *
     * @param string $url
     * @param string $jsonBody
     * @param array<string, string> $headers
     * @param int $timeoutSeconds
     */
    public function postJson(
        string $url,
        string $jsonBody,
        array $headers = [],
        int $timeoutSeconds = 4
    ): HttpResponse;
}
