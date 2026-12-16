<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Feed;

use Kadvora\LockSonar\Api\SignatureVerifierInterface;

class SignatureVerifier implements SignatureVerifierInterface
{
    public function verifyPayload(string $rawPayload, string $signature, string $publicKeyHex): bool
    {
        if ($rawPayload === '' || $signature === '' || $publicKeyHex === '') {
            return false;
        }

        $publicKeyBytes = $this->decodePublicKey($publicKeyHex);
        if ($publicKeyBytes === null) {
            return false;
        }

        $signatureBytes = $this->decodeSignature($signature);
        if ($signatureBytes === null) {
            return false;
        }

        try {
            return sodium_crypto_sign_verify_detached($signatureBytes, $rawPayload, $publicKeyBytes);
        } catch (\SodiumException) {
            return false;
        }
    }

    public function verifySequence(int $newSequenceNumber, int $lastSequenceNumber, bool $allowReset = false): bool
    {
        if ($newSequenceNumber < 1) {
            return false;
        }

        if ($allowReset) {
            return true;
        }

        return $newSequenceNumber >= $lastSequenceNumber;
    }

    private function decodePublicKey(string $publicKeyHex): ?string
    {
        $cleanHex = trim($publicKeyHex);
        if (strlen($cleanHex) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES * 2 || !ctype_xdigit($cleanHex)) {
            return null;
        }

        $decoded = hex2bin($cleanHex);
        if ($decoded === false || strlen($decoded) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            return null;
        }

        return $decoded;
    }

    private function decodeSignature(string $signature): ?string
    {
        if (strlen($signature) === SODIUM_CRYPTO_SIGN_BYTES) {
            return $signature;
        }

        $trimmed = trim($signature);

        if (strlen($trimmed) === SODIUM_CRYPTO_SIGN_BYTES * 2 && ctype_xdigit($trimmed)) {
            $hexDecoded = hex2bin($trimmed);
            if ($hexDecoded !== false && strlen($hexDecoded) === SODIUM_CRYPTO_SIGN_BYTES) {
                return $hexDecoded;
            }
        }

        $base64Decoded = base64_decode($trimmed, true);
        if ($base64Decoded !== false && strlen($base64Decoded) === SODIUM_CRYPTO_SIGN_BYTES) {
            return $base64Decoded;
        }

        return null;
    }
}
