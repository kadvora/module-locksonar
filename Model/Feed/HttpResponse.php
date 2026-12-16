<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Feed;

final class HttpResponse
{
    public function __construct(
        private readonly int $statusCode,
        private readonly string $body,
        private readonly ?string $error = null
    ) {
    }

    public function getStatusCode(): int
    {
        return $this->statusCode;
    }

    public function getBody(): string
    {
        return $this->body;
    }

    public function getError(): ?string
    {
        return $this->error;
    }

    public function isSuccessful(): bool
    {
        return $this->error === null && $this->statusCode >= 200 && $this->statusCode < 300;
    }
}
