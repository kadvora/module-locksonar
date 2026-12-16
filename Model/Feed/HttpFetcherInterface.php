<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Feed;

interface HttpFetcherInterface
{
    /**
     * @param string $url
     * @param array<string, string> $headers
     * @param int $timeoutSeconds
     */
    public function get(string $url, array $headers = [], int $timeoutSeconds = 5): HttpResponse;
}
