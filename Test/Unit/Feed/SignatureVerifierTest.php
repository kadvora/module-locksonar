<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Feed;

use Kadvora\LockSonar\Model\Feed\SignatureVerifier;
use PHPUnit\Framework\TestCase;

final class SignatureVerifierTest extends TestCase
{
    private SignatureVerifier $verifier;

    protected function setUp(): void
    {
        $this->verifier = new SignatureVerifier();
    }

    public function testValidEd25519SignaturePassesInHexBase64AndBinary(): void
    {
        $keypair = sodium_crypto_sign_keypair();
        $secretKey = sodium_crypto_sign_secretkey($keypair);
        $publicKeyHex = bin2hex(sodium_crypto_sign_publickey($keypair));

        $payload = '{"schema_version":"1.0","feed_id":"community","sequence_number":42}';
        $rawSig = sodium_crypto_sign_detached($payload, $secretKey);

        self::assertTrue($this->verifier->verifyPayload($payload, $rawSig, $publicKeyHex));
        self::assertTrue($this->verifier->verifyPayload($payload, bin2hex($rawSig) . "\n", $publicKeyHex));
        self::assertTrue($this->verifier->verifyPayload($payload, base64_encode($rawSig) . "\n", $publicKeyHex));
    }

    public function testSingleModifiedByteFailsVerification(): void
    {
        $keypair = sodium_crypto_sign_keypair();
        $secretKey = sodium_crypto_sign_secretkey($keypair);
        $publicKeyHex = bin2hex(sodium_crypto_sign_publickey($keypair));

        $payload = '{"schema_version":"1.0","feed_id":"community","sequence_number":42}';
        $sigHex = bin2hex(sodium_crypto_sign_detached($payload, $secretKey));

        $tamperedPayload = '{"schema_version":"1.0","feed_id":"community","sequence_number":43}';
        self::assertFalse($this->verifier->verifyPayload($tamperedPayload, $sigHex, $publicKeyHex));
    }

    public function testInvalidPublicKeyOrSignatureFailsSafely(): void
    {
        $payload = '{"sequence_number":1}';
        self::assertFalse($this->verifier->verifyPayload($payload, 'not-a-signature', 'not-hex'));
        self::assertFalse($this->verifier->verifyPayload('', str_repeat('aa', 64), str_repeat('bb', 32)));
    }

    public function testAntiRollbackSequenceVerification(): void
    {
        self::assertTrue($this->verifier->verifySequence(10, 9, false));
        self::assertTrue($this->verifier->verifySequence(10, 10, false));
        self::assertFalse($this->verifier->verifySequence(9, 10, false));
        self::assertTrue($this->verifier->verifySequence(1, 10, true));
        self::assertFalse($this->verifier->verifySequence(0, 0, true));
        self::assertFalse($this->verifier->verifySequence(-5, 0, true));
    }
}
