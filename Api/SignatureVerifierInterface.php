<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Api;

interface SignatureVerifierInterface
{
    /**
     * Verifies an Ed25519 detached signature over the EXACT raw payload bytes BEFORE JSON decoding.
     */
    public function verifyPayload(string $rawPayload, string $signature, string $publicKeyHex): bool;

    /**
     * Enforces monotonic non-decreasing sequence_number (anti-rollback) unless explicitly reset.
     */
    public function verifySequence(int $newSequenceNumber, int $lastSequenceNumber, bool $allowReset = false): bool;
}
