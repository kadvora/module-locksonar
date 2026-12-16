<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Api\Data;

final class PostureResult
{
    public const STATUS_PASS = 'PASS';
    public const STATUS_WARN = 'WARN';
    public const STATUS_FAIL = 'FAIL';

    /**
     * @param string $checkId
     * @param string $title
     * @param string $status
     * @param string $pciReference
     * @param string $summary
     * @param string $remediation
     * @param array<string, int|float|string|bool|null> $metadata
     */
    public function __construct(
        private readonly string $checkId,
        private readonly string $title,
        private readonly string $status,
        private readonly string $pciReference,
        private readonly string $summary,
        private readonly string $remediation,
        private readonly array $metadata = []
    ) {
    }

    public function getCheckId(): string
    {
        return $this->checkId;
    }

    public function getTitle(): string
    {
        return $this->title;
    }

    public function getStatus(): string
    {
        return $this->status;
    }

    public function getPciReference(): string
    {
        return $this->pciReference;
    }

    public function getSummary(): string
    {
        return $this->summary;
    }

    public function getRemediation(): string
    {
        return $this->remediation;
    }

    /**
     * @return array<string, int|float|string|bool|null>
     */
    public function getMetadata(): array
    {
        return $this->metadata;
    }

    /**
     * @return array{
     *     check_id: string,
     *     title: string,
     *     status: string,
     *     pci_reference: string,
     *     summary: string,
     *     remediation: string,
     *     metadata: array<string, int|float|string|bool|null>
     * }
     */
    public function toArray(): array
    {
        return [
            'check_id' => $this->checkId,
            'title' => $this->title,
            'status' => $this->status,
            'pci_reference' => $this->pciReference,
            'summary' => $this->summary,
            'remediation' => $this->remediation,
            'metadata' => $this->metadata,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $metadata = [];
        if (is_array($data['metadata'] ?? null)) {
            foreach ($data['metadata'] as $key => $value) {
                if (is_string($key) && (is_scalar($value) || $value === null)) {
                    $metadata[$key] = $value;
                }
            }
        }

        return new self(
            (string) ($data['check_id'] ?? ''),
            (string) ($data['title'] ?? ''),
            strtoupper((string) ($data['status'] ?? self::STATUS_WARN)),
            (string) ($data['pci_reference'] ?? ''),
            (string) ($data['summary'] ?? ''),
            (string) ($data['remediation'] ?? ''),
            $metadata
        );
    }
}
