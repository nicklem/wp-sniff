<?php
namespace WordPressSniff\Tests\Unit\Report;

use PHPUnit\Framework\TestCase;
use WordPressSniff\Report\MarkdownRenderer;

final class MarkdownRendererTest extends TestCase
{
    /** @return array<string,mixed> */
    private function fixture(): array
    {
        return [
            'generated_at' => '2026-06-13T00:00:00+00:00',
            'plugin' => ['name' => 'WordPress Sniff', 'version' => '0.2.0'],
            'boundary' => 'No personal data ... only.',
            'wordpress' => ['version' => '6.5.2'],
            'server' => ['php_version' => '8.2.1'],
            'database' => ['estimated_size_human' => '120 MB'],
            'filesystem' => ['uploads' => ['summary' => ['size_human' => '2 GB']]],
            'plugins' => ['active_count' => 12, 'inactive_count' => 3],
            'themes' => ['active' => ['name' => 'Astra Child']],
            'migration_flags' => [
                'woocommerce_active' => true,
                'large_database' => false,
                'large_media_library' => false,
            ],
        ];
    }

    public function test_summary_block_is_first_and_machine_readable(): void
    {
        $md = (new MarkdownRenderer())->render($this->fixture());
        self::assertStringStartsWith('# WordPress Sniff report', $md);
        self::assertStringContainsString('## Summary', $md);
        self::assertStringContainsString('`wp_version`: 6.5.2', $md);
        self::assertStringContainsString('`php_version`: 8.2.1', $md);
        self::assertStringContainsString('`db_size`: 120 MB', $md);
    }

    public function test_boundary_statement_is_rendered(): void
    {
        $md = (new MarkdownRenderer())->render($this->fixture());
        self::assertStringContainsString('No personal data', $md);
    }

    public function test_output_is_byte_deterministic(): void
    {
        $renderer = new MarkdownRenderer();
        self::assertSame(
            $renderer->render($this->fixture()),
            $renderer->render($this->fixture())
        );
    }

    public function test_flags_render_as_sorted_signal_value_table(): void
    {
        $md = (new MarkdownRenderer())->render($this->fixture());
        self::assertStringContainsString('## Migration flags', $md);
        self::assertStringContainsString('| signal | value |', $md);
        self::assertStringContainsString('| `large_database` | false |', $md);
        self::assertStringContainsString('| `woocommerce_active` | true |', $md);
        $posLarge = strpos($md, '`large_database`');
        $posWoo = strpos($md, '`woocommerce_active`');
        self::assertLessThan($posWoo, $posLarge);
    }

    public function test_true_risk_flags_get_warning_marker(): void
    {
        $report = $this->fixture();
        $report['migration_flags']['large_database'] = true;
        $md = (new MarkdownRenderer())->render($report);
        self::assertStringContainsString('| ⚠ `large_database` | true |', $md);
        self::assertStringContainsString('| `woocommerce_active` | true |', $md);
    }

    public function test_active_plugins_listed_sorted_by_name(): void
    {
        $report = $this->fixture();
        $report['plugins']['active'] = [
            ['name' => 'Zebra', 'version' => '1.0'],
            ['name' => 'Akismet', 'version' => '5.0'],
        ];
        $md = (new MarkdownRenderer())->render($report);
        self::assertStringContainsString('## Plugins', $md);
        self::assertLessThan(
            strpos($md, 'Zebra'),
            strpos($md, 'Akismet')
        );
    }

    public function test_warnings_render_with_marker_when_present(): void
    {
        $report = $this->fixture();
        $report['warnings'] = ['Directory scan truncated for uploads.'];
        $md = (new MarkdownRenderer())->render($report);
        self::assertStringContainsString('## Warnings', $md);
        self::assertStringContainsString('⚠ Directory scan truncated for uploads.', $md);
    }
}
