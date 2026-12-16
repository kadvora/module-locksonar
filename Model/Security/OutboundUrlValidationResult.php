<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Security;

final class OutboundUrlValidationResult
{
    /**
     * @param list<string> $resolvedIps
     */
    private function __construct(
        private readonly bool $valid,
        private readonly ?string $error,
        private readonly string $scheme,
        private readonly string $host,
        private readonly int $port,
        private readonly string $resolvedIp,
        private readonly array $resolvedIps,
        private readonly bool $isIpv6,
        private readonly bool $isIpLiteral
    ) {
    }

    /**
     * @param list<string> $resolvedIps
     */
    public static function valid(
        string $scheme,
        string $host,
        int $port,
        string $resolvedIp,
        array $resolvedIps = [],
        bool $isIpLiteral = false
    ): self {
        $ips = $resolvedIps !== [] ? $resolvedIps : [$resolvedIp];
        $isIpv6 = str_contains($resolvedIp, ':');

        return new self(
            true,
            null,
            $scheme,
            $host,
            $port,
            $resolvedIp,
            $ips,
            $isIpv6,
            $isIpLiteral
        );
    }

    public static function invalid(string $error): self
    {
        return new self(false, $error, '', '', 0, '', [], false, false);
    }

    public function isValid(): bool
    {
        return $this->valid;
    }

    public function getError(): ?string
    {
        return $this->error;
    }

    public function getScheme(): string
    {
        return $this->scheme;
    }

    public function getHost(): string
    {
        return $this->host;
    }

    public function getPort(): int
    {
        return $this->port;
    }

    public function getResolvedIp(): string
    {
        return $this->resolvedIp;
    }

    /**
     * @return list<string>
     */
    public function getResolvedIps(): array
    {
        return $this->resolvedIps;
    }

    public function isIpv6(): bool
    {
        return $this->isIpv6;
    }

    public function isIpLiteral(): bool
    {
        return $this->isIpLiteral;
    }

    /**
     * Returns a libcurl CURLOPT_RESOLVE entry ("host:port:ip") to pin DNS against rebinding.
     */
    public function getCurlResolveEntry(): string
    {
        if (!$this->valid || $this->host === '' || $this->resolvedIp === '') {
            return '';
        }

        $formattedIp = $this->isIpv6 ? '[' . $this->resolvedIp . ']' : $this->resolvedIp;

        return sprintf('%s:%d:%s', $this->host, $this->port, $formattedIp);
    }

    /**
     * Formats the resolved IP for PHP stream_socket_client() (brackets IPv6 addresses).
     */
    public function formatSocketHost(): string
    {
        return $this->isIpv6 ? '[' . $this->resolvedIp . ']' : $this->resolvedIp;
    }
}
