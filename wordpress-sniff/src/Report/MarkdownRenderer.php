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

		foreach ( $this->migrationFlagsSection( $report ) as $line ) {
			$lines[] = $line;
		}

		foreach ( $this->scopingSection( $report ) as $line ) {
			$lines[] = $line;
		}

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
	private function migrationFlagsSection( array $report ): array {
		$lines   = array();
		$lines[] = '## Migration flags';
		$lines[] = '';

		$flags = $report['migration_flags'] ?? array();
		ksort( $flags );

		// Group flags by category in fixed render order.
		$categories = array(
			'included'                => array(),
			'out_of_scope_candidates' => array(),
			'risks'                   => array(),
			'assumptions'             => array(),
		);

		foreach ( $flags as $signal => $value ) {
			$cat                           = $this->flagCategory( $signal );
			$categories[ $cat ][ $signal ] = $value;
		}

		$headings = array(
			'included'                => 'Included',
			'out_of_scope_candidates' => 'Out of scope candidates',
			'risks'                   => 'Risks',
			'assumptions'             => 'Assumptions',
		);

		foreach ( $headings as $cat => $heading ) {
			$bucket = $categories[ $cat ];
			if ( empty( $bucket ) ) {
				continue;
			}
			$lines[] = '### ' . $heading;
			$lines[] = '';
			$lines[] = '| signal | value |';
			$lines[] = '| --- | --- |';
			foreach ( $bucket as $signal => $value ) {
				$rendered = is_bool( $value ) ? ( $value ? 'true' : 'false' ) : (string) $value;
				$marked   = ( true === $value && $this->isRiskFlag( $signal ) )
					? '⚠ `' . $signal . '`'
					: '`' . $signal . '`';
				$lines[]  = '| ' . $marked . ' | ' . $rendered . ' |';
			}
			$lines[] = '';
		}

		return $lines;
	}

	/** @param array<string,mixed> $report @return list<string> */
	private function scopingSection( array $report ): array {
		if ( ! isset( $report['scoping'] ) ) {
			return array();
		}
		$scoping = $report['scoping'];
		$lines   = array();
		$lines[] = '## Scoping';
		$lines[] = '';

		// ### Frameworks
		$frameworks = $scoping['frameworks'] ?? null;
		if ( ! empty( $frameworks ) ) {
			$lines[]      = '### Frameworks';
			$lines[]      = '';
			$builders     = $frameworks['builders'] ?? array();
			$forms        = $frameworks['forms'] ?? array();
			$multilingual = $frameworks['multilingual'] ?? null;
			if ( ! empty( $builders ) ) {
				$lines[] = '- Builders: ' . implode( ', ', (array) $builders );
			}
			if ( ! empty( $forms ) ) {
				$lines[] = '- Forms: ' . implode( ', ', (array) $forms );
			}
			if ( ! empty( $multilingual ) ) {
				$lines[] = '- Multilingual: ' . $multilingual;
			}
			$lines[] = '';
		}

		// ### PHP compatibility
		$php_compat = $scoping['php_compat'] ?? null;
		if ( ! empty( $php_compat ) ) {
			$lines[]                 = '### PHP compatibility';
			$lines[]                 = '';
			$php_version             = $php_compat['php_version'] ?? '';
			$php_is_eol              = ! empty( $php_compat['php_is_eol'] );
			$plugins_requiring_newer = $php_compat['plugins_requiring_newer_php'] ?? array();
			$eol_marker              = ( $php_is_eol || ! empty( $plugins_requiring_newer ) ) ? '⚠ ' : '';
			$lines[]                 = '- PHP version: ' . $eol_marker . $php_version;
			if ( $php_is_eol ) {
				$lines[] = '- EOL: yes';
			}
			if ( ! empty( $plugins_requiring_newer ) ) {
				$lines[] = '- Plugins requiring newer PHP: ' . implode( ', ', $plugins_requiring_newer );
			}
			$lines[] = '';
		}

		// ### WooCommerce
		$woocommerce = $scoping['woocommerce'] ?? null;
		if ( null !== $woocommerce ) {
			$lines[]  = '### WooCommerce';
			$lines[]  = '';
			$lines[]  = '- Products: ' . (int) ( $woocommerce['product_count'] ?? 0 );
			$lines[]  = '- Orders: ' . (int) ( $woocommerce['order_count'] ?? 0 );
			$gateways = $woocommerce['gateways'] ?? array();
			if ( ! empty( $gateways ) ) {
				$lines[] = '- Gateways: ' . implode( ', ', $gateways );
			}
			$shipping_zones = $woocommerce['shipping_zones'] ?? array();
			if ( ! empty( $shipping_zones ) ) {
				$lines[] = '- Shipping zones: ' . implode( ', ', $shipping_zones );
			}
			$lines[] = '';
		}

		// ### ACF
		$acf = $scoping['acf'] ?? null;
		if ( null !== $acf ) {
			$lines[]     = '### ACF';
			$lines[]     = '';
			$group_count = $acf['group_count'] ?? 0;
			$lines[]     = '- Groups: ' . (int) $group_count;
			$groups      = $acf['groups'] ?? array();
			foreach ( $groups as $group ) {
				$lines[] = '  - ' . ( $group['title'] ?? '' )
					. ' (' . (int) ( $group['field_count'] ?? 0 ) . ' fields)';
			}
			$lines[] = '';
		}

		// ### Updates
		$updates = $scoping['updates'] ?? null;
		if ( ! empty( $updates ) ) {
			$lines[]         = '### Updates';
			$lines[]         = '';
			$checked         = ! empty( $updates['checked'] );
			$available_count = (int) ( $updates['available_count'] ?? 0 );
			$checked_str     = $checked ? 'yes' : 'no';
			$lines[]         = '- Checked: ' . $checked_str;
			$lines[]         = '- Available: ' . $available_count;
			$lines[]         = '';
		}

		return $lines;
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

	private function flagCategory( string $signal ): string {
		if ( $this->isRiskFlag( $signal ) ) {
			return 'risks';
		}
		return 'included';
	}

	/** @param array<string,mixed> $report @return array<string,string> */
	private function summarySignals( array $report ): array {
		$targets       = $report['code_metrics']['targets'] ?? array();
		$premium_count = 0;
		foreach ( $targets as $target ) {
			if ( ! empty( $target['commercial'] ) ) {
				++$premium_count;
			}
		}

		return array(
			'wp_version'      => (string) ( $report['wordpress']['version'] ?? '' ),
			'php_version'     => (string) ( $report['server']['php_version'] ?? '' ),
			'db_size'         => (string) ( $report['database']['estimated_size_human'] ?? '' ),
			'uploads_size'    => (string) ( $report['filesystem']['uploads']['summary']['size_human'] ?? '' ),
			'active_plugins'  => (string) ( $report['plugins']['active_count'] ?? '' ),
			'active_theme'    => (string) ( $report['themes']['active']['name'] ?? '' ),
			'premium_plugins' => (string) $premium_count,
		);
	}
}
