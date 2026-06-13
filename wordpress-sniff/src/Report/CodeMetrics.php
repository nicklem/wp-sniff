<?php
namespace WordPressSniff\Report;

final class CodeMetrics {

	/** @var int 0 = use constant/default */
	private $max_file_bytes;

	public function __construct( int $max_file_bytes = 0 ) {
		$this->max_file_bytes = $max_file_bytes;
	}

	private function resolved_max_file_bytes(): int {
		if ( 0 < $this->max_file_bytes ) {
			return $this->max_file_bytes;
		}
		return defined( 'WP_SNIFF_MAX_FILE_BYTES' ) ? (int) WP_SNIFF_MAX_FILE_BYTES : 2097152;
	}

	/**
	 * Walk a directory and compute all code metrics.
	 *
	 * @param  string $path Absolute path to the directory to analyse.
	 * @return array<string,mixed>
	 */
	public function analyzeTarget( string $path ): array {
		$max_bytes = $this->resolved_max_file_bytes();

		// size / file counts
		$file_count   = 0;
		$size_bytes   = 0;
		$by_extension = array(
			'php' => 0,
			'js'  => 0,
			'css' => 0,
		);
		$truncated    = false;

		// SLOC
		$php_sloc         = 0;
		$php_raw_lines    = 0;
		$largest_php_file = array(
			'path' => '',
			'loc'  => 0,
		);

		// smells
		$smells = array(
			'eval'               => 0,
			'base64_decode'      => 0,
			'error_suppression'  => 0,
			'todo_fixme_hack'    => 0,
			'wpdb_interpolation' => 0,
		);

		// maturity
		$has_composer_json = file_exists( $path . '/composer.json' );
		$has_tests         = is_dir( $path . '/tests' );
		$has_git           = is_dir( $path . '/.git' );
		$uses_namespaces   = false;
		$strict_types      = false;

		// mtime
		$mtime_newest = 0;
		$mtime_oldest = PHP_INT_MAX;

		$dir  = new \RecursiveDirectoryIterator( $path, \RecursiveDirectoryIterator::SKIP_DOTS );
		$iter = new \RecursiveIteratorIterator( $dir, \RecursiveIteratorIterator::SELF_FIRST );

		foreach ( $iter as $file ) {
			/** @var \SplFileInfo $file */
			if ( ! $file->isFile() ) {
				continue;
			}

			$file_path = $file->getPathname();
			$file_size = (int) $file->getSize();
			$ext       = strtolower( $file->getExtension() );
			$mtime     = (int) $file->getMTime();

			++$file_count;
			$size_bytes += $file_size;

			if ( array_key_exists( $ext, $by_extension ) ) {
				++$by_extension[ $ext ];
			} else {
				$by_extension[ $ext ] = 1;
			}

			// mtime range
			if ( $mtime > $mtime_newest ) {
				$mtime_newest = $mtime;
			}
			if ( $mtime < $mtime_oldest ) {
				$mtime_oldest = $mtime;
			}

			// PHP-specific analysis
			if ( 'php' !== $ext ) {
				continue;
			}

			if ( $file_size > $max_bytes ) {
				$truncated = true;
				continue;
			}

			$contents = file_get_contents( $file_path );
			if ( false === $contents ) {
				continue;
			}

			// raw lines
			$raw_lines      = substr_count( $contents, "\n" ) + 1;
			$php_raw_lines += $raw_lines;

			if ( $raw_lines > $largest_php_file['loc'] ) {
				$largest_php_file = array(
					'path' => $file_path,
					'loc'  => $raw_lines,
				);
			}

			// SLOC + maturity (single tokenizer pass)
			$php_sloc += $this->analyze_php_tokens( $contents, $uses_namespaces );

			// strict_types check
			if ( false !== strpos( $contents, 'declare(strict_types=1)' ) ) {
				$strict_types = true;
			}

			// smells
			$smells['eval']               += substr_count( $contents, 'eval(' );
			$smells['base64_decode']      += substr_count( $contents, 'base64_decode(' );
			$smells['error_suppression']  += $this->count_error_suppression( $contents );
			$smells['todo_fixme_hack']    += $this->count_todo_fixme_hack( $contents );
			$smells['wpdb_interpolation'] += $this->count_wpdb_interpolation( $contents );
		}

		if ( PHP_INT_MAX === $mtime_oldest ) {
			$mtime_oldest = 0;
		}

		return array(
			'file_count'         => $file_count,
			'size_bytes'         => $size_bytes,
			'files_by_extension' => $by_extension,
			'truncated'          => $truncated,
			'php_sloc'           => $php_sloc,
			'php_raw_lines'      => $php_raw_lines,
			'largest_php_file'   => $largest_php_file,
			'smells'             => $smells,
			'maturity'           => array(
				'has_composer_json' => $has_composer_json,
				'has_tests'         => $has_tests,
				'has_git'           => $has_git,
				'uses_namespaces'   => $uses_namespaces,
				'strict_types'      => $strict_types,
			),
			'mtime_newest'       => $mtime_newest,
			'mtime_oldest'       => $mtime_oldest,
		);
	}

	/**
	 * Count SLOC and detect namespace usage in one tokenizer pass.
	 *
	 * Sets $uses_namespaces to true (by reference) if a T_NAMESPACE token is found.
	 * Returns SLOC count for the file.
	 *
	 * @param  string $contents       PHP source.
	 * @param  bool   $uses_namespaces Passed by reference; set to true if namespace found.
	 */
	private function analyze_php_tokens( string $contents, bool &$uses_namespaces ): int {
		$skip = array(
			T_COMMENT,
			T_DOC_COMMENT,
			T_WHITESPACE,
			T_OPEN_TAG,
			T_OPEN_TAG_WITH_ECHO,
			T_CLOSE_TAG,
			T_INLINE_HTML,
		);

		$tokens       = token_get_all( $contents );
		$current_line = 1;
		$lines        = array();

		foreach ( $tokens as $tok ) {
			if ( is_array( $tok ) ) {
				if ( T_NAMESPACE === $tok[0] ) {
					$uses_namespaces = true;
				}
				// Advance current_line past any newlines within this token.
				$current_line = $tok[2] + substr_count( $tok[1], "\n" );
				if ( ! in_array( $tok[0], $skip, true ) ) {
					$lines[ $tok[2] ] = true;
				}
			} else {
				// Single-char token: sits on current_line.
				$lines[ $current_line ] = true;
			}
		}

		return count( $lines );
	}

	private function count_error_suppression( string $contents ): int {
		$count = preg_match_all( '/@[a-zA-Z_\$]/', $contents, $m );
		return ( false === $count ) ? 0 : $count;
	}

	private function count_todo_fixme_hack( string $contents ): int {
		$count = preg_match_all( '/\b(TODO|FIXME|HACK)\b/i', $contents, $m );
		return ( false === $count ) ? 0 : $count;
	}

	private function count_wpdb_interpolation( string $contents ): int {
		// Count $wpdb->method( "...$ or {$..." ) query calls with interpolation.
		$count = preg_match_all(
			'/\$wpdb\s*->\s*(?:query|get_results|get_row|get_col|get_var|prepare)\s*\(\s*"[^"]*\$[^"]*"/',
			$contents,
			$m
		);
		return ( false === $count ) ? 0 : $count;
	}
}
