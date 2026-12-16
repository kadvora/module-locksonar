<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Feed;

use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\FeedClientInterface;
use Kadvora\LockSonar\Api\SignatureVerifierInterface;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Config\ConfigProvider;
use Psr\Log\LoggerInterface;

class FeedClient implements FeedClientInterface
{
    public function __construct(
        private readonly ConfigProvider $configProvider,
        private readonly HttpFetcherInterface $httpFetcher,
        private readonly SignatureVerifierInterface $signatureVerifier,
        private readonly StateStorageInterface $stateStorage,
        private readonly LoggerInterface $logger
    ) {
    }

    public function fetch(bool $allowFeedReset = false): FeedFetchResult
    {
        $fetchedAt = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format(\DateTimeInterface::ATOM);
        $publicKeyHex = $this->configProvider->getPublicKeyHex();

        if ($publicKeyHex === '') {
            return $this->fail('Threat feed public key (Ed25519) is not configured.', $fetchedAt);
        }

        $headers = [];
        $bearerToken = $this->configProvider->getBearerToken();
        if ($bearerToken !== null) {
            $headers['Authorization'] = 'Bearer ' . $bearerToken;
        }

        $feedResponse = $this->httpFetcher->get(
            $this->configProvider->getFeedUrl(),
            $headers,
            CurlHttpFetcher::MAX_TIMEOUT_SECONDS
        );
        if (!$feedResponse->isSuccessful()) {
            $reason = $feedResponse->getError() ?? ('HTTP ' . $feedResponse->getStatusCode());
            return $this->fail('Failed to fetch threat feed payload: ' . $reason, $fetchedAt);
        }

        $signatureResponse = $this->httpFetcher->get(
            $this->configProvider->getSignatureUrl(),
            $headers,
            CurlHttpFetcher::MAX_TIMEOUT_SECONDS
        );
        if (!$signatureResponse->isSuccessful()) {
            $reason = $signatureResponse->getError() ?? ('HTTP ' . $signatureResponse->getStatusCode());
            return $this->fail('Failed to fetch threat feed signature: ' . $reason, $fetchedAt);
        }

        $rawPayload = $feedResponse->getBody();
        $rawSignature = $signatureResponse->getBody();

        // Mandatory cryptographic verification over exact raw payload bytes BEFORE any json_decode.
        if (!$this->signatureVerifier->verifyPayload($rawPayload, $rawSignature, $publicKeyHex)) {
            return $this->fail('Threat feed Ed25519 signature verification failed.', $fetchedAt);
        }

        try {
            $decoded = json_decode($rawPayload, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $exception) {
            return $this->fail('Threat feed JSON decoding failed: ' . $exception->getMessage(), $fetchedAt);
        }

        if (!is_array($decoded)) {
            return $this->fail('Threat feed JSON root must be an object.', $fetchedAt);
        }

        $sequenceNumber = isset($decoded['sequence_number']) && is_int($decoded['sequence_number'])
            ? $decoded['sequence_number']
            : (isset($decoded['sequence_number']) && is_numeric($decoded['sequence_number'])
                ? (int) $decoded['sequence_number']
                : 0);

        $lastSequence = $this->stateStorage->getLastSequence();
        if (!$this->signatureVerifier->verifySequence($sequenceNumber, $lastSequence, $allowFeedReset)) {
            return $this->fail(
                sprintf(
                    'Threat feed anti-rollback check failed: received sequence %d < last sequence %d.',
                    $sequenceNumber,
                    $lastSequence
                ),
                $fetchedAt,
                $sequenceNumber,
                true
            );
        }

        $generatedAt = is_string($decoded['generated_at'] ?? null) ? $decoded['generated_at'] : '';
        $isStale = $this->calculateStaleness($generatedAt, $this->configProvider->getStaleThresholdHours());

        $metadata = new FeedMetadata(
            is_string($decoded['schema_version'] ?? null) ? $decoded['schema_version'] : '',
            is_string($decoded['feed_id'] ?? null) ? $decoded['feed_id'] : '',
            $generatedAt,
            $sequenceNumber,
            true,
            $isStale,
            $fetchedAt,
            null
        );

        $this->stateStorage->saveLastSequence($sequenceNumber);

        return FeedFetchResult::success($decoded, $metadata);
    }

    private function calculateStaleness(string $generatedAt, int $staleThresholdHours): bool
    {
        if ($generatedAt === '') {
            return true;
        }

        try {
            $generatedTime = new \DateTimeImmutable($generatedAt);
            $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
            $ageSeconds = $now->getTimestamp() - $generatedTime->getTimestamp();
            return $ageSeconds > ($staleThresholdHours * 3600);
        } catch (\Throwable) {
            return true;
        }
    }

    private function fail(
        string $message,
        string $fetchedAt,
        int $sequenceNumber = 0,
        bool $signatureValid = false
    ): FeedFetchResult {
        $this->logger->error('[LockSonar] ' . $message);

        $metadata = new FeedMetadata(
            '',
            '',
            '',
            $sequenceNumber,
            $signatureValid,
            true,
            $fetchedAt,
            $message
        );

        return FeedFetchResult::failure($message, $metadata);
    }
}
