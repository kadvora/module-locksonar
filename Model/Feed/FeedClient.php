<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Feed;

use Kadvora\LockSonar\Api\Data\FeedMetadata;
use Kadvora\LockSonar\Api\FeedClientInterface;
use Kadvora\LockSonar\Api\SignatureVerifierInterface;
use Kadvora\LockSonar\Api\StateStorageInterface;
use Kadvora\LockSonar\Model\Config\ConfigProvider;
use Kadvora\LockSonar\Model\Security\SecretRedactor;
use Psr\Log\LoggerInterface;

class FeedClient implements FeedClientInterface
{
    private readonly SecretRedactor $secretRedactor;

    public function __construct(
        private readonly ConfigProvider $configProvider,
        private readonly HttpFetcherInterface $httpFetcher,
        private readonly SignatureVerifierInterface $signatureVerifier,
        private readonly StateStorageInterface $stateStorage,
        private readonly LoggerInterface $logger,
        ?SecretRedactor $secretRedactor = null
    ) {
        $this->secretRedactor = $secretRedactor ?? new SecretRedactor();
    }

    public function fetch(bool $allowFeedReset = false): FeedFetchResult
    {
        $fetchedAt = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format(\DateTimeInterface::ATOM);
        $publicKeyHex = $this->configProvider->getPublicKeyHex();

        if ($publicKeyHex === '') {
            return $this->fail('Threat feed public key (Ed25519) is not configured.', $fetchedAt);
        }

        $feedUrl = $this->configProvider->getFeedUrl();
        $signatureUrl = $this->configProvider->getSignatureUrl();
        $isProMode = strtolower(trim($this->configProvider->getFeedMode())) === 'pro';

        if ($isProMode && (!$this->isHttpsUrl($feedUrl) || !$this->isHttpsUrl($signatureUrl))) {
            return $this->fail(
                'Pro threat feed mode requires https:// URLs for both feed_url and signature_url; aborted without transmitting Bearer token.',
                $fetchedAt
            );
        }

        $feedHeaders = [];
        $signatureHeaders = [];
        $bearerToken = null;
        if ($isProMode) {
            $bearerToken = $this->configProvider->getBearerToken();
            if ($bearerToken !== null && $bearerToken !== '') {
                if ($this->isHttpsUrl($feedUrl)) {
                    $feedHeaders['Authorization'] = 'Bearer ' . $bearerToken;
                }
                if ($this->isHttpsUrl($signatureUrl)) {
                    $signatureHeaders['Authorization'] = 'Bearer ' . $bearerToken;
                }
            }
        }

        $feedResponse = $this->httpFetcher->get(
            $feedUrl,
            $feedHeaders,
            CurlHttpFetcher::MAX_TIMEOUT_SECONDS
        );
        if (!$feedResponse->isSuccessful()) {
            $reason = $this->secretRedactor->redact(
                $feedResponse->getError() ?? ('HTTP ' . $feedResponse->getStatusCode()),
                [$bearerToken]
            );
            return $this->fail('Failed to fetch threat feed payload: ' . $reason, $fetchedAt);
        }

        $signatureResponse = $this->httpFetcher->get(
            $signatureUrl,
            $signatureHeaders,
            CurlHttpFetcher::MAX_TIMEOUT_SECONDS
        );
        if (!$signatureResponse->isSuccessful()) {
            $reason = $this->secretRedactor->redact(
                $signatureResponse->getError() ?? ('HTTP ' . $signatureResponse->getStatusCode()),
                [$bearerToken]
            );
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

        $this->stateStorage->saveLastSequence($sequenceNumber, $allowFeedReset);

        return FeedFetchResult::success($decoded, $metadata);
    }

    private function isHttpsUrl(string $url): bool
    {
        return str_starts_with(strtolower(trim($url)), 'https://');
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
