<?php
namespace WordPressSniff\Report;

final class MarkdownRenderer {

	/** @param array<string,mixed> $report */
	public function render( array $report ): string {
		$lines   = array();
		$lines[] = '# WordPress Sniff report';
		$lines[] = '';
		$lines[] = '_Generated ' . ( $report['generated_at'] ?? '' ) . ' by WordPress '
			. 'Sniff v' . ( $report['plugin']['version'] ?? '' ) . '._';
		$lines[] = '';
		$lines[] = '> ' . ( $report['boundary'] ?? '' );
		$lines[] = '';
		$lines[] = '## Summary';
		$lines[] = '';
		foreach ( $this->summarySignals( $report ) as $key => $value ) {
			$lines[] = '- `' . $key . '`: ' . $value;
		}
		$lines[] = '';

		foreach ( $this->unknownsSection( $report ) as $line ) {
			$lines[] = $line;
		}

		$lines[] = '## Migration flags';
		$lines[] = '';
		$lines[] = '| signal | value |';
		$lines[] = '| --- | --- |';
		$flags   = $report['migration_flags'] ?? array();
		ksort( $flags );
		foreach ( $flags as $signal => $value ) {
			$rendered = is_bool( $value ) ? ( $value ? 'true' : 'false' ) : (string) $value;
			$marked   = ( true === $value && $this->isRiskFlag( $signal ) )
				? '⚠ `' . $signal . '`'
				: '`' . $signal . '`';
			$lines[]  = '| ' . $marked . ' | ' . $rendered . ' |';
		}
		$lines[] = '';

		foreach ( $this->pluginsSection( $report ) as $line ) {
			$lines[] = $line;
		}

		foreach ( $this->warningsSection( $report ) as $line ) {
			$lines[] = $line;
		}

		foreach ( $this->customCodeSection( $report ) as $line ) {
			$lines[] = $line;
		}

		foreach ( $this->externalIntegrationsSection( $report ) as $line ) {
			$lines[] = $line;
		}

		return implode( "\n", $lines ) . "\n";
	}

	/** @param array<string,mixed> $report @return list<string> */
	private function pluginsSection( array $report ): array {
		$lines   = array();
		$lines[] = '## Plugins';
		$lines[] = '';
		$active  = $report['plugins']['active'] ?? array();
		$sorted  = $active;
		usort(
			$sorted,
			static function ( array $a, array $b ): int {
				return strcasecmp( (string) ( $a['name'] ?? '' ), (string) ( $b['name'] ?? '' ) );
			}
		);
		foreach ( $sorted as $plugin ) {
			$lines[] = '- **' . ( $plugin['name'] ?? '' ) . '** ' . ( $plugin['version'] ?? '' );
		}
		$lines[] = '';
		return $lines;
	}

	/** @param array<string,mixed> $report @return list<string> */
	private function warningsSection( array $report ): array {
		$warnings = $report['warnings'] ?? array();
		if ( empty( $warnings ) ) {
			return array();
		}
		$lines   = array();
		$lines[] = '## Warnings';
		$lines[] = '';
		foreach ( $warnings as $warning ) {
			$lines[] = '⚠ ' . $warning;
		}
		$lines[] = '';
		return $lines;
	}

	/** @param array<string,mixed> $report @return list<string> */
	private function unknownsSection( array $report ): array {
		$unknowns = $report['unknowns'] ?? array();
		if ( empty( $unknowns ) ) {
			return array();
		}
		$sorted = $unknowns;
		usort(
			$sorted,
			static function ( array $a, array $b ): int {
				$cmp = strcmp( (string) ( $a['area'] ?? '' ), (string) ( $b['area'] ?? '' ) );
				if ( 0 !== $cmp ) {
					return $cmp;
				}
				return strcmp( (string) ( $a['fact'] ?? '' ), (string) ( $b['fact'] ?? '' ) );
			}
		);
		$lines   = array();
		$lines[] = '## Unknowns / to confirm';
		$lines[] = '';
		foreach ( $sorted as $entry ) {
			$lines[] = '- ⚠ **' . ( $entry['area'] ?? '' ) . '** — '
				. ( $entry['fact'] ?? '' )
				. ' _(why: ' . ( $entry['why_unknown'] ?? '' ) . ')_';
		}
		$lines[] = '';
		return $lines;
	}

	/** @param array<string,mixed> $report @return list<string> */
	private function customCodeSection( array $report ): array {
		$targets = $report['code_metrics']['targets'] ?? array();
		if ( empty( $targets ) ) {
			return array();
		}
		ksort( $targets );
		$lines   = array();
		$lines[] = '## Custom code';
		$lines[] = '';
		foreach ( $targets as $label => $target ) {
			$truncated   = ! empty( $target['truncated'] );
			$smells      = $target['smells'] ?? array();
			$smell_total = 0;
			foreach ( $smells as $count ) {
				$smell_total += (int) $count;
			}
			$has_smells = $smell_total > 0;
			$marker     = ( $truncated || $has_smells ) ? '⚠ ' : '';
			$lines[]    = '### ' . $marker . $label;
			$lines[]    = '';
			$lines[]    = '- SLOC: ' . (int) ( $target['php_sloc'] ?? 0 );
			$largest    = $target['largest_php_file'] ?? array();
			$lines[]    = '- Largest PHP file: ' . ( $largest['path'] ?? '' )
				. ' (' . (int) ( $largest['loc'] ?? 0 ) . ' lines)';
			$maturity   = $target['maturity'] ?? array();
			$mat_flags  = array();
			foreach ( $maturity as $flag => $val ) {
				if ( true === $val ) {
					$mat_flags[] = $flag;
				}
			}
			$lines[]     = '- Maturity: ' . ( empty( $mat_flags ) ? 'none' : implode( ', ', $mat_flags ) );
			$smell_parts = array();
			foreach ( $smells as $smell_name => $count ) {
				$smell_parts[] = $smell_name . ': ' . (int) $count;
			}
			$smells_prefix = $has_smells ? '⚠ ' : '';
			$lines[]       = '- Smells: ' . $smells_prefix . implode( ', ', $smell_parts );
			$lines[]       = '';
		}
		return $lines;
	}

	/** @param array<string,mixed> $report @return list<string> */
	private function externalIntegrationsSection( array $report ): array {
		$targets = $report['code_metrics']['targets'] ?? array();
		if ( empty( $targets ) ) {
			return array();
		}
		ksort( $targets );
		$coupled = array();
		foreach ( $targets as $label => $target ) {
			$counts = $target['external_coupling']['counts'] ?? array();
			$total  = 0;
			foreach ( $counts as $count ) {
				$total += (int) $count;
			}
			if ( $total > 0 ) {
				$coupled[ $label ] = $counts;
			}
		}
		if ( empty( $coupled ) ) {
			return array();
		}
		$lines   = array();
		$lines[] = '## External integrations';
		$lines[] = '';
		foreach ( $coupled as $label => $counts ) {
			$any_nonzero = false;
			foreach ( $counts as $count ) {
				if ( (int) $count > 0 ) {
					$any_nonzero = true;
					break;
				}
			}
			$marker  = $any_nonzero ? '⚠ ' : '';
			$lines[] = '### ' . $marker . $label;
			$lines[] = '';
			foreach ( $counts as $key => $count ) {
				$lines[] = '- ' . $key . ': ' . (int) $count;
			}
			$lines[] = '';
		}
		return $lines;
	}

	private function isRiskFlag( string $signal ): bool {
		return in_array(
			$signal,
			array(
				'large_database',
				'large_uploads',
				'large_media_library',
				'uploads_scan_truncated',
				'plugin_scan_truncated',
			),
			true
		);
	}

	/** @param array<string,mixed> $report @return array<string,string> */
	private function summarySignals( array $report ): array {
		return array(
			'wp_version'     => (string) ( $report['wordpress']['version'] ?? '' ),
			'php_version'    => (string) ( $report['server']['php_version'] ?? '' ),
			'db_size'        => (string) ( $report['database']['estimated_size_human'] ?? '' ),
			'uploads_size'   => (string) ( $report['filesystem']['uploads']['summary']['size_human'] ?? '' ),
			'active_plugins' => (string) ( $report['plugins']['active_count'] ?? '' ),
			'active_theme'   => (string) ( $report['themes']['active']['name'] ?? '' ),
		);
	}
}
