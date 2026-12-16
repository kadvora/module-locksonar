<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Api\Data;

final class FeedMetadata
{
    public function __construct(
        private readonly string $schemaVersion,
        private readonly string $feedId,
        private readonly string $generatedAt,
        private readonly int $sequenceNumber,
        private readonly bool $signatureValid,
        private readonly bool $isStale,
        private readonly string $fetchedAt,
        private readonly ?string $error = null
    ) {
    }

    public function getSchemaVersion(): string
    {
        return $this->schemaVersion;
    }

    public function getFeedId(): string
    {
        return $this->feedId;
    }

    public function getGeneratedAt(): string
    {
        return $this->generatedAt;
    }

    public function getSequenceNumber(): int
    {
        return $this->sequenceNumber;
    }

    public function isSignatureValid(): bool
    {
        return $this->signatureValid;
    }

    public function isStale(): bool
    {
        return $this->isStale;
    }

    public function getFetchedAt(): string
    {
        return $this->fetchedAt;
    }

    public function getError(): ?string
    {
        return $this->error;
    }

    /**
     * @return array{
     *     schema_version: string,
     *     feed_id: string,
     *     generated_at: string,
     *     sequence_number: int,
     *     signature_valid: bool,
     *     is_stale: bool,
     *     fetched_at: string,
     *     error: string|null
     * }
     */
    public function toArray(): array
    {
        return [
            'schema_version' => $this->schemaVersion,
            'feed_id' => $this->feedId,
            'generated_at' => $this->generatedAt,
            'sequence_number' => $this->sequenceNumber,
            'signature_valid' => $this->signatureValid,
            'is_stale' => $this->isStale,
            'fetched_at' => $this->fetchedAt,
            'error' => $this->error,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            (string) ($data['schema_version'] ?? ''),
            (string) ($data['feed_id'] ?? ''),
            (string) ($data['generated_at'] ?? ''),
            (int) ($data['sequence_number'] ?? 0),
            (bool) ($data['signature_valid'] ?? false),
            (bool) ($data['is_stale'] ?? false),
            (string) ($data['fetched_at'] ?? ''),
            isset($data['error']) && $data['error'] !== '' ? (string) $data['error'] : null
        );
    }
}
