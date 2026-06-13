<?php
namespace WordPressSniff\Tests\Unit\Privacy;

use PHPUnit\Framework\TestCase;
use WordPressSniff\Privacy\Boundary;

final class BoundaryTest extends TestCase
{
    public function test_detects_email_shaped_strings(): void
    {
        self::assertTrue(Boundary::looksLikeEmail('jane.doe@example.com'));
        self::assertFalse(Boundary::looksLikeEmail('https://example.com/path'));
        self::assertFalse(Boundary::looksLikeEmail('not an email'));
    }

    public function test_detects_ipv4_shaped_strings(): void
    {
        self::assertTrue(Boundary::looksLikeIpv4('192.168.0.1'));
        self::assertTrue(Boundary::looksLikeIpv4('203.0.113.42'));
        self::assertFalse(Boundary::looksLikeIpv4('1.2'));
        self::assertFalse(Boundary::looksLikeIpv4('version 7.4.33 build 9'));
    }

    public function test_option_allowlist_is_closed(): void
    {
        self::assertTrue(Boundary::optionAllowed('blog_public'));
        self::assertFalse(Boundary::optionAllowed('auth_key'));
        self::assertFalse(Boundary::optionAllowed('mailserver_pass'));
    }

    public function test_statement_names_what_is_excluded(): void
    {
        $statement = Boundary::statement();
        self::assertStringContainsString('No personal data', $statement);
        self::assertStringContainsString('no secrets', $statement);
    }

    public function test_scan_finds_forbidden_shapes_recursively(): void
    {
        $hits = Boundary::scanForForbidden([
            'safe' => 'counts only',
            'nested' => ['ip' => '8.8.8.8'],
            'list' => ['ok', 'jane@example.com'],
        ]);
        sort($hits);
        self::assertSame(['email', 'ipv4'], $hits);
    }

    public function test_scan_passes_coupling_counts_and_locations(): void
    {
        $safe = array(
            'external_coupling' => array(
                'counts' => array('credential_assignment' => 1, 'outbound_http' => 2),
                'hits' => array(array('type' => 'credential_assignment', 'file' => 'x.php', 'line' => 4)),
            ),
        );
        self::assertSame(array(), Boundary::scanForForbidden($safe));
    }
}
