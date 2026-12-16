<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Model\Security;

class OutboundUrlGuard
{
    /**
     * IPv4 ranges unconditionally blocked in ALL modes (including internal/private relay mode).
     * Covers unspecified, CGNAT, loopback, link-local / cloud metadata IMDS, multicast, and reserved ranges.
     *
     * @var list<array{0: string, 1: int}>
     */
    private const ALWAYS_BLOCKED_IPV4_CIDRS = [
        ['0.0.0.0', 8],         // Unspecified / "this network"
        ['100.64.0.0', 10],     // Shared Address Space / CGNAT (RFC 6598)
        ['127.0.0.0', 8],       // Loopback
        ['169.254.0.0', 16],    // Link-local / Cloud metadata (169.254.169.254)
        ['192.0.0.0', 24],      // IETF Protocol Assignments
        ['192.0.2.0', 24],      // TEST-NET-1
        ['198.18.0.0', 15],     // Benchmarking
        ['198.51.100.0', 24],   // TEST-NET-2
        ['203.0.113.0', 24],    // TEST-NET-3
        ['224.0.0.0', 4],       // Multicast
        ['240.0.0.0', 4],       // Reserved & broadcast (255.255.255.255)
    ];

    /**
     * RFC1918 private IPv4 ranges permitted ONLY when $allowPrivateNetwork = true.
     *
     * @var list<array{0: string, 1: int}>
     */
    private const RFC1918_IPV4_CIDRS = [
        ['10.0.0.0', 8],
        ['172.16.0.0', 12],
        ['192.168.0.0', 16],
    ];

    /**
     * IPv6 ranges unconditionally blocked in ALL modes.
     *
     * @var list<array{0: string, 1: int}>
     */
    private const ALWAYS_BLOCKED_IPV6_CIDRS = [
        ['::', 128],            // Unspecified
        ['::1', 128],           // Loopback
        ['::', 96],             // Deprecated IPv4-compatible
        ['64:ff9b::', 96],      // NAT64 well-known prefix
        ['64:ff9b:1::', 48],    // NAT64 local-use prefix
        ['100::', 64],          // Discard-only
        ['2001::', 32],         // Teredo
        ['2001:2::', 48],       // Benchmarking
        ['2001:db8::', 32],     // Documentation
        ['2002::', 16],         // 6to4
        ['fd00:ec2::254', 128], // AWS IMDSv2 IPv6 metadata endpoint
        ['fe80::', 10],         // Link-local
        ['fec0::', 10],         // Deprecated site-local
        ['ff00::', 8],          // Multicast
    ];

    /** @var (\Closure(string): list<string>)|null */
    private readonly ?\Closure $dnsResolver;

    /**
     * @param (callable(string): list<string>)|null $dnsResolver Optional resolver for deterministic unit testing
     */
    public function __construct(?callable $dnsResolver = null)
    {
        $this->dnsResolver = $dnsResolver !== null ? \Closure::fromCallable($dnsResolver) : null;
    }

    /**
     * Validates an outbound HTTP(S) URL including scheme, port, host syntax, DNS resolution, and SSRF IP policy.
     *
     * @param list<string> $allowedSchemes
     * @param list<int> $allowedPorts
     */
    public function validateUrl(
        string $url,
        array $allowedSchemes = ['https'],
        array $allowedPorts = [443],
        bool $allowPrivateNetwork = false
    ): OutboundUrlValidationResult {
        $trimmed = trim($url);
        if ($trimmed === '' || preg_match('/[\r\n\x00-\x1F\x7F]/', $trimmed) === 1) {
            return OutboundUrlValidationResult::invalid('Outbound URL is empty or contains control characters.');
        }

        $parts = parse_url($trimmed);
        if (!is_array($parts)) {
            return OutboundUrlValidationResult::invalid('Outbound URL is malformed.');
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            return OutboundUrlValidationResult::invalid('Credentials embedded in outbound HTTP URLs are prohibited.');
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $normalizedSchemes = array_map('strtolower', $allowedSchemes);
        if ($scheme === '' || !in_array($scheme, $normalizedSchemes, true)) {
            return OutboundUrlValidationResult::invalid(
                sprintf('Outbound URL scheme "%s" is not permitted.', $scheme !== '' ? $scheme : 'none')
            );
        }

        $host = trim((string) ($parts['host'] ?? ''));
        if ($host === '') {
            return OutboundUrlValidationResult::invalid('Outbound URL host is missing.');
        }

        $defaultPort = match ($scheme) {
            'https' => 443,
            'http' => 80,
            default => 0,
        };
        $port = isset($parts['port']) ? (int) $parts['port'] : $defaultPort;

        $hostResult = $this->validateHostAndPort($host, $port, $allowedPorts, $allowPrivateNetwork);
        if (!$hostResult->isValid()) {
            return $hostResult;
        }

        return OutboundUrlValidationResult::valid(
            $scheme,
            $hostResult->getHost(),
            $hostResult->getPort(),
            $hostResult->getResolvedIp(),
            $hostResult->getResolvedIps(),
            $hostResult->isIpLiteral()
        );
    }

    /**
     * Validates a host and port (used by both HTTP URL validation and SmtpClient).
     *
     * @param list<int> $allowedPorts
     */
    public function validateHostAndPort(
        string $host,
        int $port,
        array $allowedPorts,
        bool $allowPrivateNetwork = false
    ): OutboundUrlValidationResult {
        $normalizedHost = $this->normalizeHost($host);
        if ($normalizedHost === '') {
            return OutboundUrlValidationResult::invalid('Target host is empty or invalid.');
        }

        if ($port < 1 || $port > 65535 || !in_array($port, $allowedPorts, true)) {
            return OutboundUrlValidationResult::invalid(
                sprintf('Target port %d is not permitted by outbound security policy.', $port)
            );
        }

        if ($normalizedHost === 'localhost' || str_ends_with($normalizedHost, '.localhost')) {
            return OutboundUrlValidationResult::invalid('Loopback hostname targets are blocked by SSRF guardrails.');
        }

        $unbracketed = $this->stripIpv6Brackets($normalizedHost);
        $isIpLiteral = filter_var($unbracketed, FILTER_VALIDATE_IP) !== false;

        $resolvedIps = $isIpLiteral
            ? [$unbracketed]
            : $this->resolveHostIps($normalizedHost);

        if ($resolvedIps === []) {
            return OutboundUrlValidationResult::invalid(
                sprintf('Unable to resolve target host "%s".', $normalizedHost)
            );
        }

        foreach ($resolvedIps as $ip) {
            if (!$this->isAllowedIp($ip, $allowPrivateNetwork)) {
                return OutboundUrlValidationResult::invalid(
                    sprintf(
                        'Target host "%s" resolved to a blocked IP address under SSRF guardrails.',
                        $normalizedHost
                    )
                );
            }
        }

        // Prefer an IPv4 address for pinning when both A and AAAA are valid to avoid IPv6-less container issues.
        $selectedIp = $resolvedIps[0];
        foreach ($resolvedIps as $ip) {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                $selectedIp = $ip;
                break;
            }
        }

        return OutboundUrlValidationResult::valid(
            '',
            $isIpLiteral ? $unbracketed : $normalizedHost,
            $port,
            $selectedIp,
            $resolvedIps,
            $isIpLiteral
        );
    }

    /**
     * Fast syntactic check (no live DNS lookup) suitable for cheap isEnabled() checks.
     * Still rejects invalid schemes/ports, localhost, and blocked IP literals immediately.
     *
     * @param list<string> $allowedSchemes
     * @param list<int> $allowedPorts
     */
    public function isSyntacticallyAllowedUrl(
        string $url,
        array $allowedSchemes = ['https'],
        array $allowedPorts = [443],
        bool $allowPrivateNetwork = false
    ): bool {
        $trimmed = trim($url);
        if ($trimmed === '' || preg_match('/[\r\n\x00-\x1F\x7F]/', $trimmed) === 1) {
            return false;
        }

        $parts = parse_url($trimmed);
        if (!is_array($parts) || isset($parts['user']) || isset($parts['pass'])) {
            return false;
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if ($scheme === '' || !in_array($scheme, array_map('strtolower', $allowedSchemes), true)) {
            return false;
        }

        $host = $this->normalizeHost((string) ($parts['host'] ?? ''));
        if ($host === '' || $host === 'localhost' || str_ends_with($host, '.localhost')) {
            return false;
        }

        $defaultPort = match ($scheme) {
            'https' => 443,
            'http' => 80,
            default => 0,
        };
        $port = isset($parts['port']) ? (int) $parts['port'] : $defaultPort;
        if ($port < 1 || $port > 65535 || !in_array($port, $allowedPorts, true)) {
            return false;
        }

        $unbracketed = $this->stripIpv6Brackets($host);
        if (filter_var($unbracketed, FILTER_VALIDATE_IP) !== false) {
            return $this->isAllowedIp($unbracketed, $allowPrivateNetwork);
        }

        return true;
    }

    /**
     * Evaluates whether an IPv4 or IPv6 address is permitted under SSRF guardrails.
     */
    public function isAllowedIp(string $ip, bool $allowPrivateNetwork = false): bool
    {
        $cleanIp = trim($ip);
        if (filter_var($cleanIp, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        $packed = @inet_pton($cleanIp);
        if (!is_string($packed)) {
            return false;
        }

        // Unwrap IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) so IPv4 rules apply identically.
        if (strlen($packed) === 16 && str_starts_with($packed, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff")) {
            $mappedIpv4 = @inet_ntop(substr($packed, 12, 4));
            if (!is_string($mappedIpv4)) {
                return false;
            }
            return $this->isAllowedIp($mappedIpv4, $allowPrivateNetwork);
        }

        if (strlen($packed) === 4) {
            foreach (self::ALWAYS_BLOCKED_IPV4_CIDRS as [$network, $prefix]) {
                if ($this->ipMatchesCidr($packed, $network, $prefix)) {
                    return false;
                }
            }

            $isPublic = filter_var(
                $cleanIp,
                FILTER_VALIDATE_IP,
                FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
            ) !== false;

            if ($isPublic) {
                return true;
            }

            if ($allowPrivateNetwork) {
                foreach (self::RFC1918_IPV4_CIDRS as [$network, $prefix]) {
                    if ($this->ipMatchesCidr($packed, $network, $prefix)) {
                        return true;
                    }
                }
            }

            return false;
        }

        if (strlen($packed) === 16) {
            foreach (self::ALWAYS_BLOCKED_IPV6_CIDRS as [$network, $prefix]) {
                if ($this->ipMatchesCidr($packed, $network, $prefix)) {
                    return false;
                }
            }

            // Strictly block IPv6 ULA (fc00::/7, including AWS IMDSv2 fd00:ec2::254) and all reserved ranges.
            return filter_var(
                $cleanIp,
                FILTER_VALIDATE_IP,
                FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
            ) !== false;
        }

        return false;
    }

    /**
     * @return list<string>
     */
    private function resolveHostIps(string $host): array
    {
        if ($this->dnsResolver !== null) {
            $rawIps = ($this->dnsResolver)($host);
            $valid = [];
            foreach ($rawIps as $candidate) {
                $clean = trim($candidate);
                if (filter_var($clean, FILTER_VALIDATE_IP) !== false) {
                    $valid[] = $clean;
                }
            }

            return array_values(array_unique($valid));
        }

        $ips = [];
        $records = @dns_get_record($host, DNS_A | DNS_AAAA);
        if (is_array($records)) {
            foreach ($records as $record) {
                if (!is_array($record)) {
                    continue;
                }
                if (isset($record['ip']) && is_string($record['ip']) && filter_var($record['ip'], FILTER_VALIDATE_IP) !== false) {
                    $ips[] = $record['ip'];
                }
                if (isset($record['ipv6']) && is_string($record['ipv6']) && filter_var($record['ipv6'], FILTER_VALIDATE_IP) !== false) {
                    $ips[] = $record['ipv6'];
                }
            }
        }

        if ($ips === []) {
            $fallback = @gethostbynamel($host);
            if (is_array($fallback)) {
                foreach ($fallback as $ip) {
                    if (is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) !== false) {
                        $ips[] = $ip;
                    }
                }
            }
        }

        return array_values(array_unique($ips));
    }

    private function normalizeHost(string $host): string
    {
        $trimmed = strtolower(trim($host));
        if ($trimmed === '' || preg_match('/[\r\n\s\/\\\\@]/', $trimmed) === 1) {
            return '';
        }

        $unbracketed = $this->stripIpv6Brackets($trimmed);
        if (filter_var($unbracketed, FILTER_VALIDATE_IP) !== false) {
            return $trimmed;
        }

        if (
            str_starts_with($trimmed, '.')
            || str_ends_with($trimmed, '.')
            || str_contains($trimmed, '..')
        ) {
            return '';
        }

        if (preg_match('/^[a-z0-9._-]+$/', $trimmed) !== 1) {
            return '';
        }

        return $trimmed;
    }

    private function stripIpv6Brackets(string $host): string
    {
        if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
            return substr($host, 1, -1);
        }

        return $host;
    }

    private function ipMatchesCidr(string $packedIp, string $network, int $prefixLength): bool
    {
        $packedNetwork = @inet_pton($network);
        if (!is_string($packedNetwork) || strlen($packedNetwork) !== strlen($packedIp)) {
            return false;
        }

        $fullBytes = intdiv($prefixLength, 8);
        $remainingBits = $prefixLength % 8;

        if ($fullBytes > 0 && substr($packedIp, 0, $fullBytes) !== substr($packedNetwork, 0, $fullBytes)) {
            return false;
        }

        if ($remainingBits === 0) {
            return true;
        }

        $mask = (0xFF << (8 - $remainingBits)) & 0xFF;

        return (ord($packedIp[$fullBytes]) & $mask) === (ord($packedNetwork[$fullBytes]) & $mask);
    }
}
