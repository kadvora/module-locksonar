<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Feed;

use Kadvora\LockSonar\Api\Data\FeedMetadata;

final class FeedFetchResult
{
    /**
     * @param bool $success
     * @param array<string, mixed>|null $payload
     * @param FeedMetadata $metadata
     * @param string|null $error
     */
    private function __construct(
        private readonly bool $success,
        private readonly ?array $payload,
        private readonly FeedMetadata $metadata,
        private readonly ?string $error
    ) {
    }

    /**
     * @param array<string, mixed> $payload
     */
    public static function success(array $payload, FeedMetadata $metadata): self
    {
        return new self(true, $payload, $metadata, null);
    }

    public static function failure(string $error, FeedMetadata $metadata): self
    {
        return new self(false, null, $metadata, $error);
    }

    public function isSuccess(): bool
    {
        return $this->success;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getPayload(): ?array
    {
        return $this->payload;
    }

    public function getMetadata(): FeedMetadata
    {
        return $this->metadata;
    }

    public function getError(): ?string
    {
        return $this->error;
    }
}
