<?php
namespace SiteSurvey\Tests\Unit\Admin;

use PHPUnit\Framework\TestCase;
use SiteSurvey\Admin\AdminPage;

final class FilenameTest extends TestCase
{
    public function test_builds_slugged_host_dated_filename(): void
    {
        self::assertSame(
            'site-survey-example-com-2026-06-13.md',
            AdminPage::downloadFilename('https://Example.com/path', '2026-06-13')
        );
    }

    public function test_strips_unsafe_characters(): void
    {
        self::assertSame(
            'site-survey-staging-clients-site-co-uk-2026-01-02.md',
            AdminPage::downloadFilename('http://staging.clients-site.co.uk', '2026-01-02')
        );
    }
}
