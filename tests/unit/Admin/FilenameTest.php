<?php
namespace WordPressSniff\Tests\Unit\Admin;

use PHPUnit\Framework\TestCase;
use WordPressSniff\Admin\AdminPage;

final class FilenameTest extends TestCase
{
    public function test_builds_slugged_host_dated_filename(): void
    {
        self::assertSame(
            'sniff-example-com-2026-06-13.md',
            AdminPage::downloadFilename('https://Example.com/path', '2026-06-13')
        );
    }

    public function test_strips_unsafe_characters(): void
    {
        self::assertSame(
            'sniff-staging-clients-site-co-uk-2026-01-02.md',
            AdminPage::downloadFilename('http://staging.clients-site.co.uk', '2026-01-02')
        );
    }
}
