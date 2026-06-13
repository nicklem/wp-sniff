<?php
namespace WordPressSniff\Report;

final class MarkdownRenderer
{
    /** @param array<string,mixed> $report */
    public function render(array $report): string
    {
        $lines = [];
        $lines[] = '# WordPress Sniff report';
        $lines[] = '';
        $lines[] = '_Generated ' . ($report['generated_at'] ?? '') . ' by WordPress '
            . 'Sniff v' . ($report['plugin']['version'] ?? '') . '._';
        $lines[] = '';
        $lines[] = '> ' . ($report['boundary'] ?? '');
        $lines[] = '';
        $lines[] = '## Summary';
        $lines[] = '';
        foreach ($this->summarySignals($report) as $key => $value) {
            $lines[] = '- `' . $key . '`: ' . $value;
        }
        $lines[] = '';

        $lines[] = '## Migration flags';
        $lines[] = '';
        $lines[] = '| signal | value |';
        $lines[] = '| --- | --- |';
        $flags = $report['migration_flags'] ?? [];
        ksort($flags);
        foreach ($flags as $signal => $value) {
            $rendered = is_bool($value) ? ($value ? 'true' : 'false') : (string) $value;
            $marked = ($value === true && $this->isRiskFlag($signal))
                ? '⚠ `' . $signal . '`'
                : '`' . $signal . '`';
            $lines[] = '| ' . $marked . ' | ' . $rendered . ' |';
        }
        $lines[] = '';

        return implode("\n", $lines) . "\n";
    }

    private function isRiskFlag(string $signal): bool
    {
        return in_array($signal, [
            'large_database',
            'large_uploads',
            'large_media_library',
            'uploads_scan_truncated',
            'plugin_scan_truncated',
        ], true);
    }

    /** @param array<string,mixed> $report @return array<string,string> */
    private function summarySignals(array $report): array
    {
        return [
            'wp_version'     => (string) ($report['wordpress']['version'] ?? ''),
            'php_version'    => (string) ($report['server']['php_version'] ?? ''),
            'db_size'        => (string) ($report['database']['estimated_size_human'] ?? ''),
            'uploads_size'   => (string) ($report['filesystem']['uploads']['summary']['size_human'] ?? ''),
            'active_plugins' => (string) ($report['plugins']['active_count'] ?? ''),
            'active_theme'   => (string) ($report['themes']['active']['name'] ?? ''),
        ];
    }
}
