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

    public function test_unknowns_section_renders_after_summary_with_markers(): void
    {
        $report = $this->fixture();
        $report['unknowns'] = array(
            array('area' => 'custom_code', 'fact' => 'scan truncated', 'why_unknown' => 'budget reached'),
            array('area' => 'plugins', 'fact' => 'premium plugin present', 'why_unknown' => 'license transferability'),
        );
        $md = (new MarkdownRenderer())->render($report);
        self::assertStringContainsString('## Unknowns / to confirm', $md);
        self::assertStringContainsString('⚠ **custom_code** — scan truncated', $md);
        self::assertStringContainsString('license transferability', $md);
        self::assertLessThan(strpos($md, '## Unknowns'), strpos($md, '## Summary'));
        self::assertLessThan(strpos($md, '## Migration flags'), strpos($md, '## Unknowns'));
    }

    public function test_unknowns_sorted_by_area_then_fact(): void
    {
        $report = $this->fixture();
        $report['unknowns'] = array(
            array('area' => 'plugins', 'fact' => 'zeta', 'why_unknown' => 'x'),
            array('area' => 'plugins', 'fact' => 'alpha', 'why_unknown' => 'y'),
            array('area' => 'code', 'fact' => 'mmm', 'why_unknown' => 'z'),
        );
        $md = (new MarkdownRenderer())->render($report);
        // 'code' area sorts before 'plugins'
        self::assertLessThan(strpos($md, '**plugins**'), strpos($md, '**code**'));
        // within 'plugins', 'alpha' before 'zeta'
        self::assertLessThan(strpos($md, 'zeta'), strpos($md, 'alpha'));
    }

    public function test_unknowns_section_omitted_when_empty(): void
    {
        $md = (new MarkdownRenderer())->render($this->fixture());
        self::assertStringNotContainsString('## Unknowns', $md);
    }

    public function test_custom_code_section_renders_metrics_and_smells(): void
    {
        $report = $this->fixture();
        $report['code_metrics'] = array(
            'surface_count' => 1,
            'targets' => array(
                'acme-custom' => array(
                    'php_sloc' => 1200,
                    'php_raw_lines' => 1800,
                    'largest_php_file' => array('path' => 'acme.php', 'loc' => 4000),
                    'files_by_extension' => array('php' => 12, 'js' => 1, 'css' => 0),
                    'smells' => array('eval' => 2, 'base64_decode' => 0, 'error_suppression' => 5,
                        'todo_fixme_hack' => 7, 'wpdb_interpolation' => 1),
                    'maturity' => array('has_composer_json' => false, 'has_tests' => false,
                        'has_git' => false, 'uses_namespaces' => true, 'strict_types' => false),
                    'mtime_newest' => 1700000000, 'mtime_oldest' => 1600000000, 'truncated' => false,
                    'external_coupling' => array('counts' => array('outbound_http' => 3,
                        'hardcoded_endpoint' => 1, 'credential_assignment' => 1), 'hits' => array()),
                    'commercial' => false, 'provenance' => 'not_wp_org',
                ),
            ),
        );
        $md = (new MarkdownRenderer())->render($report);
        self::assertStringContainsString('## Custom code', $md);
        self::assertStringContainsString('acme-custom', $md);
        self::assertStringContainsString('1200', $md);          // SLOC
        self::assertStringContainsString('acme.php', $md);       // largest file
        self::assertStringContainsString('⚠', $md);             // smells flagged
        self::assertStringContainsString('## External integrations', $md);
        self::assertStringContainsString('outbound_http', $md);
    }

    public function test_custom_code_sections_omitted_when_surface_empty(): void
    {
        $report = $this->fixture();
        $report['code_metrics'] = array('surface_count' => 0, 'targets' => array());
        $md = (new MarkdownRenderer())->render($report);
        self::assertStringNotContainsString('## Custom code', $md);
        self::assertStringNotContainsString('## External integrations', $md);
    }
}
