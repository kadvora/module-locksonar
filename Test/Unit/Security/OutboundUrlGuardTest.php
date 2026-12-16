<?php
declare(strict_types=1);

namespace Kadvora\LockSonar\Test\Unit\Security;

use Kadvora\LockSonar\Model\Security\OutboundUrlGuard;
use PHPUnit\Framework\TestCase;

final class OutboundUrlGuardTest extends TestCase
{
    public function testStrictModeBlocksMetadataLoopbackPrivateReservedAndDisallowedPorts(): void
    {
        $dnsMap = [
            'metadata.internal' => ['169.254.169.254'],
            'aws-v6-meta.internal' => ['fd00:ec2::254'],
            'loopback4.internal' => ['127.0.0.1'],
            'loopback6.internal' => ['::1'],
            'zero.internal' => ['0.0.0.0'],
            'cgnat.internal' => ['100.64.0.10'],
            'rfc1918-a.internal' => ['10.0.0.1'],
            'rfc1918-b.internal' => ['172.16.10.5'],
            'rfc1918-c.internal' => ['192.168.1.1'],
            'ula6.internal' => ['fc00::1'],
            'linklocal6.internal' => ['fe80::1'],
            'mapped-meta.internal' => ['::ffff:169.254.169.254'],
            'mapped-loopback.internal' => ['::ffff:127.0.0.1'],
            'mapped-private.internal' => ['::ffff:10.0.0.1'],
            'mixed-rebind.example' => ['93.184.216.34', '169.254.169.254'],
            'public.example' => ['93.184.216.34'],
        ];

        $guard = new OutboundUrlGuard(
            static fn (string $host): array => $dnsMap[$host] ?? []
        );

        $blockedStrictUrls = [
            'https://169.254.169.254/latest/meta-data/',
            'https://127.0.0.1/webhook',
            'https://[::1]/webhook',
            'https://localhost/webhook',
            'https://10.0.0.1/webhook',
            'https://172.16.0.5/webhook',
            'https://192.168.1.1/webhook',
            'https://[fc00::1]/webhook',
            'https://[fe80::1]/webhook',
            'https://[fd00:ec2::254]/latest/meta-data/',
            'https://[::ffff:169.254.169.254]/latest/',
            'https://100.64.0.1/hook',
            'https://0.0.0.0/hook',
            'https://metadata.internal/latest',
            'https://aws-v6-meta.internal/latest',
            'https://loopback4.internal/hook',
            'https://loopback6.internal/hook',
            'https://zero.internal/hook',
            'https://cgnat.internal/hook',
            'https://rfc1918-a.internal/hook',
            'https://rfc1918-b.internal/hook',
            'https://rfc1918-c.internal/hook',
            'https://ula6.internal/hook',
            'https://linklocal6.internal/hook',
            'https://mapped-meta.internal/hook',
            'https://mapped-loopback.internal/hook',
            'https://mapped-private.internal/hook',
            'https://mixed-rebind.example/hook',
            'https://nxdomain.example/hook',
            'http://public.example/hook',
            'https://public.example:6379/hook',
            'https://public.example:3306/hook',
            'https://public.example:8443/hook',
            'https://user:pass@public.example/hook',
        ];

        foreach ($blockedStrictUrls as $url) {
            $result = $guard->validateUrl($url, ['https'], [443], false);
            self::assertFalse($result->isValid(), sprintf('Strict SSRF guard must block URL: %s', $url));
        }

        // Valid public HTTPS port 443 succeeds and returns CURLOPT_RESOLVE pinning entry
        $allowed = $guard->validateUrl('https://public.example/v1/alerts', ['https'], [443], false);
        self::assertTrue($allowed->isValid());
        self::assertSame('https', $allowed->getScheme());
        self::assertSame('public.example', $allowed->getHost());
        self::assertSame(443, $allowed->getPort());
        self::assertSame('93.184.216.34', $allowed->getResolvedIp());
        self::assertSame('public.example:443:93.184.216.34', $allowed->getCurlResolveEntry());
        self::assertFalse($allowed->isIpLiteral());
    }

    public function testPrivateNetworkModeAllowsRfc1918RelaysAndMirrorsWhileBlockingMetadataLoopbackAndBadPorts(): void
    {
        $dnsMap = [
            'mailpit' => ['172.18.0.6'],
            'feed' => ['172.18.0.5'],
            'corp-relay.lan' => ['10.20.30.40'],
            'office-smtp.lan' => ['192.168.50.10'],
            'meta.lan' => ['169.254.169.254'],
            'meta6.lan' => ['fd00:ec2::254'],
            'll6.lan' => ['fe80::1'],
            'loop4.lan' => ['127.0.0.1'],
            'loop6.lan' => ['::1'],
            'zero.lan' => ['0.0.0.0'],
            'cgnat.lan' => ['100.64.1.1'],
            'ula.lan' => ['fc00::1'],
        ];

        $guard = new OutboundUrlGuard(
            static fn (string $host): array => $dnsMap[$host] ?? []
        );

        // Allowed internal SMTP relays on approved SMTP ports
        $mailpit = $guard->validateHostAndPort('mailpit', 1025, [25, 465, 587, 1025, 2525], true);
        self::assertTrue($mailpit->isValid());
        self::assertSame('172.18.0.6', $mailpit->getResolvedIp());

        $corpRelay = $guard->validateHostAndPort('corp-relay.lan', 587, [25, 465, 587, 1025, 2525], true);
        self::assertTrue($corpRelay->isValid());
        self::assertSame('10.20.30.40', $corpRelay->getResolvedIp());

        $officeSmtp = $guard->validateHostAndPort('office-smtp.lan', 465, [25, 465, 587, 1025, 2525], true);
        self::assertTrue($officeSmtp->isValid());
        self::assertSame('192.168.50.10', $officeSmtp->getResolvedIp());

        // Allowed internal Docker feed mirror on HTTP/HTTPS ports 80/443
        $feedMirror = $guard->validateUrl('http://feed/feed-v1.json', ['https', 'http'], [80, 443], true);
        self::assertTrue($feedMirror->isValid());
        self::assertSame('feed:80:172.18.0.5', $feedMirror->getCurlResolveEntry());

        // Disallowed ports MUST STILL be blocked in private network mode (Redis/MySQL/arbitrary)
        self::assertFalse($guard->validateHostAndPort('mailpit', 6379, [25, 465, 587, 1025, 2525], true)->isValid());
        self::assertFalse($guard->validateHostAndPort('mailpit', 3306, [25, 465, 587, 1025, 2525], true)->isValid());
        self::assertFalse($guard->validateHostAndPort('mailpit', 80, [25, 465, 587, 1025, 2525], true)->isValid());
        self::assertFalse($guard->validateUrl('http://feed:6379/feed-v1.json', ['https', 'http'], [80, 443], true)->isValid());

        // Metadata, loopback, 0.0.0.0/8, CGNAT, link-local, AWS IPv6 IMDS MUST STILL be blocked!
        foreach (['meta.lan', 'meta6.lan', 'll6.lan', 'loop4.lan', 'loop6.lan', 'zero.lan', 'cgnat.lan', 'ula.lan', '169.254.169.254', '127.0.0.1', '::1', 'localhost'] as $blockedHost) {
            self::assertFalse(
                $guard->validateHostAndPort($blockedHost, 25, [25, 465, 587, 1025, 2525], true)->isValid(),
                sprintf('Private network mode must still block host: %s', $blockedHost)
            );
            self::assertFalse(
                $guard->validateUrl('http://' . (str_contains($blockedHost, ':') ? '[' . $blockedHost . ']' : $blockedHost) . '/feed.json', ['https', 'http'], [80, 443], true)->isValid(),
                sprintf('Feed mirror mode must still block host: %s', $blockedHost)
            );
        }
    }

    public function testRejectsTrailingDotAndMalformedFqdnHostsToPreventDnsPinningBypass(): void
    {
        $guard = new OutboundUrlGuard(static fn (string $host): array => ['93.184.216.34']);

        self::assertFalse($guard->validateUrl('https://example.com./webhook')->isValid());
        self::assertFalse($guard->validateUrl('https://.example.com/webhook')->isValid());
        self::assertFalse($guard->validateUrl('https://a..example.com/webhook')->isValid());
        self::assertTrue($guard->validateUrl('https://example.com/webhook')->isValid());
    }
}
