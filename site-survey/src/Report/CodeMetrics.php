<?php
namespace SiteSurvey\Report;

final class CodeMetrics {

	/** @var int 0 = use constant/default */
	private $max_file_bytes;

	/** @var int 0 = use constant/default */
	private $max_items;

	/** @var int 0 = use constant/default */
	private $max_seconds;

	public function __construct( int $max_file_bytes = 0, int $max_items = 0, int $max_seconds = 0 ) {
		$this->max_file_bytes = $max_file_bytes;
		$this->max_items      = $max_items;
		$this->max_seconds    = $max_seconds;
	}

	private function resolved_max_file_bytes(): int {
		if ( 0 < $this->max_file_bytes ) {
			return $this->max_file_bytes;
		}
		return defined( 'SITE_SURVEY_MAX_FILE_BYTES' ) ? (int) SITE_SURVEY_MAX_FILE_BYTES : 2097152;
	}

	private function resolved_max_items(): int {
		if ( 0 < $this->max_items ) {
			return $this->max_items;
		}
		return defined( 'SITE_SURVEY_MAX_SCAN_ITEMS' ) ? (int) SITE_SURVEY_MAX_SCAN_ITEMS : 200000;
	}

	private function resolved_max_seconds(): int {
		if ( 0 < $this->max_seconds ) {
			return $this->max_seconds;
		}
		return defined( 'SITE_SURVEY_MAX_SCAN_SECONDS' ) ? (int) SITE_SURVEY_MAX_SCAN_SECONDS : 8;
	}

	/**
	 * Walk a directory and compute all code metrics.
	 *
	 * Returns a zeroed struct if $path is not a readable directory.
	 *
	 * @param  string $path Absolute path to the directory to analyse.
	 * @return array<string,mixed>
	 */
	public function analyzeTarget( string $path ): array {
		if ( ! is_dir( $path ) ) {
			return $this->zeroed_result();
		}

		$max_bytes   = $this->resolved_max_file_bytes();
		$max_items   = $this->resolved_max_items();
		$max_seconds = $this->resolved_max_seconds();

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
		$php_sloc      = 0;
		$php_raw_lines = 0;
		/**
		 * 'loc' stores the raw line count (newlines + 1), not SLOC.
		 * The ambiguous name is intentional: it mirrors the filesystem concept of
		 * "lines of code" (all lines), not logical source lines.
		 */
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

		// external coupling
		$coupling_counts = array(
			'outbound_http'         => 0,
			'hardcoded_endpoint'    => 0,
			'credential_assignment' => 0,
		);
		$coupling_hits   = array();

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

		$items_processed = 0;
		$started         = microtime( true );

		foreach ( $iter as $file ) {
			/** @var \SplFileInfo $file */
			if ( ! $file->isFile() ) {
				continue;
			}

			// Budget: item count and elapsed time
			if ( $items_processed >= $max_items || ( microtime( true ) - $started ) > $max_seconds ) {
				$truncated = true;
				break;
			}

			++$items_processed;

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

			// SLOC + maturity + token-aware smells (single tokenizer pass)
			$tokens = token_get_all( $contents );

			$php_sloc += $this->count_sloc_from_tokens( $tokens, $uses_namespaces );

			// strict_types check
			if ( false !== strpos( $contents, 'declare(strict_types=1)' ) ) {
				$strict_types = true;
			}

			// Token-aware smell detection
			$smells['eval']               += $this->count_eval_tokens( $tokens );
			$smells['base64_decode']      += $this->count_base64_decode_tokens( $tokens );
			$smells['error_suppression']  += $this->count_error_suppression_tokens( $tokens );
			$smells['todo_fixme_hack']    += $this->count_todo_fixme_hack_tokens( $tokens );
			$smells['wpdb_interpolation'] += $this->count_wpdb_interpolation( $contents );

			// External-coupling detection
			$rel_path = ltrim( substr( $file_path, strlen( $path ) ), '/' . DIRECTORY_SEPARATOR );
			$new_hits = $this->detect_external_coupling( $tokens, $rel_path );
			foreach ( $new_hits as $hit ) {
				$coupling_counts[ $hit['type'] ] += 1;
				$coupling_hits[]                  = $hit;
			}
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
			'external_coupling'  => array(
				'counts' => $coupling_counts,
				'hits'   => $coupling_hits,
			),
		);
	}

	/**
	 * Return a well-formed zeroed result struct.
	 *
	 * @return array<string,mixed>
	 */
	private function zeroed_result(): array {
		return array(
			'file_count'         => 0,
			'size_bytes'         => 0,
			'files_by_extension' => array(
				'php' => 0,
				'js'  => 0,
				'css' => 0,
			),
			'truncated'          => false,
			'php_sloc'           => 0,
			'php_raw_lines'      => 0,
			'largest_php_file'   => array(
				'path' => '',
				'loc'  => 0,
			),
			'smells'             => array(
				'eval'               => 0,
				'base64_decode'      => 0,
				'error_suppression'  => 0,
				'todo_fixme_hack'    => 0,
				'wpdb_interpolation' => 0,
			),
			'maturity'           => array(
				'has_composer_json' => false,
				'has_tests'         => false,
				'has_git'           => false,
				'uses_namespaces'   => false,
				'strict_types'      => false,
			),
			'mtime_newest'       => 0,
			'mtime_oldest'       => 0,
			'external_coupling'  => array(
				'counts' => array(
					'outbound_http'         => 0,
					'hardcoded_endpoint'    => 0,
					'credential_assignment' => 0,
				),
				'hits'   => array(),
			),
		);
	}

	/**
	 * Count SLOC and detect namespace usage from a pre-built token array.
	 *
	 * Sets $uses_namespaces to true (by reference) if a T_NAMESPACE token is found.
	 * Returns SLOC count for the file.
	 *
	 * @param  array<int,mixed> $tokens         Output of token_get_all().
	 * @param  bool             $uses_namespaces Passed by reference; set to true if namespace found.
	 */
	private function count_sloc_from_tokens( array $tokens, bool &$uses_namespaces ): int {
		$skip = array(
			T_COMMENT,
			T_DOC_COMMENT,
			T_WHITESPACE,
			T_OPEN_TAG,
			T_OPEN_TAG_WITH_ECHO,
			T_CLOSE_TAG,
			T_INLINE_HTML,
		);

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

	/**
	 * Count T_EVAL tokens (eval language construct) — never inside comments/strings.
	 *
	 * @param  array<int,mixed> $tokens Output of token_get_all().
	 */
	private function count_eval_tokens( array $tokens ): int {
		$count = 0;
		foreach ( $tokens as $tok ) {
			if ( is_array( $tok ) && T_EVAL === $tok[0] ) {
				++$count;
			}
		}
		return $count;
	}

	/**
	 * Count base64_decode calls — token-aware, never inside comments/strings.
	 *
	 * Detects a T_STRING token with value 'base64_decode' (case-insensitive)
	 * immediately followed by '(' (skipping whitespace tokens).
	 *
	 * @param  array<int,mixed> $tokens Output of token_get_all().
	 */
	private function count_base64_decode_tokens( array $tokens ): int {
		$count = 0;
		$n     = count( $tokens );
		for ( $i = 0; $i < $n; $i++ ) {
			$tok = $tokens[ $i ];
			if ( ! is_array( $tok ) ) {
				continue;
			}
			if ( T_STRING !== $tok[0] ) {
				continue;
			}
			if ( 0 !== strcasecmp( 'base64_decode', $tok[1] ) ) {
				continue;
			}
			// Look ahead for '(' skipping whitespace
			for ( $j = $i + 1; $j < $n; $j++ ) {
				$next = $tokens[ $j ];
				if ( is_array( $next ) && T_WHITESPACE === $next[0] ) {
					continue;
				}
				if ( '(' === $next ) {
					++$count;
				}
				break;
			}
		}
		return $count;
	}

	/**
	 * Count error-suppression '@' operators — token-aware.
	 *
	 * In the token stream, the @ operator appears as the single-char string '@'.
	 * It does NOT appear as '@' inside T_COMMENT, T_DOC_COMMENT, or string tokens.
	 *
	 * @param  array<int,mixed> $tokens Output of token_get_all().
	 */
	private function count_error_suppression_tokens( array $tokens ): int {
		$count = 0;
		foreach ( $tokens as $tok ) {
			if ( '@' === $tok ) {
				++$count;
			}
		}
		return $count;
	}

	/**
	 * Count TODO/FIXME/HACK occurrences — only inside comment tokens.
	 *
	 * @param  array<int,mixed> $tokens Output of token_get_all().
	 */
	private function count_todo_fixme_hack_tokens( array $tokens ): int {
		$count       = 0;
		$comment_ids = array( T_COMMENT, T_DOC_COMMENT );
		foreach ( $tokens as $tok ) {
			if ( ! is_array( $tok ) ) {
				continue;
			}
			if ( ! in_array( $tok[0], $comment_ids, true ) ) {
				continue;
			}
			$found = preg_match_all( '/\b(TODO|FIXME|HACK)\b/i', $tok[1], $m );
			if ( false !== $found ) {
				$count += $found;
			}
		}
		return $count;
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

	/**
	 * Detect external-coupling / migration-landmine signals in a token stream.
	 *
	 * SECURITY INVARIANT: matched values (URLs, credentials, IPs) are NEVER stored.
	 * Each returned hit contains ONLY 'type', 'file', and 'line'.
	 *
	 * Detection categories:
	 *   outbound_http        — calls to wp_remote_get/post/request, curl_init, curl_exec,
	 *                          or file_get_contents/fopen with an http(s):// string argument.
	 *   hardcoded_endpoint   — http(s):// URL literals (excluding infra/schema hosts),
	 *                          or bare IPv4 literals.
	 *   credential_assignment — define('NAME','...') or $var = '...' where NAME matches
	 *                           /(key|secret|token|password|api)/i and value is a string.
	 *
	 * @param  array<int,mixed> $tokens   Output of token_get_all().
	 * @param  string           $rel_path Path relative to the scan root (for 'file' key).
	 * @return array<int,array{type:string,file:string,line:int}>
	 */
	private function detect_external_coupling( array $tokens, string $rel_path ): array {
		$hits = array();
		$n    = count( $tokens );

		/**
		 * Infra/schema hosts whose http(s):// URLs we intentionally exclude from
		 * hardcoded_endpoint detection.
		 */
		$excluded_hosts = array(
			'wordpress.org',
			'w.org',
			'schema.org',
			'gmpg.org',
			'purl.org',
			'www.w3.org',
		);

		// Helpers that skip whitespace tokens forward/backward.
		$next_non_ws = static function ( array $tokens, int $from, int $n ): int {
			for ( $j = $from; $j < $n; $j++ ) {
				$t = $tokens[ $j ];
				if ( is_array( $t ) && T_WHITESPACE === $t[0] ) {
					continue;
				}
				return $j;
			}
			return $n;
		};

		for ( $i = 0; $i < $n; $i++ ) {
			$tok = $tokens[ $i ];

			// ── Only examine array tokens for most detections ──────────────────
			if ( ! is_array( $tok ) ) {
				continue;
			}

			$tok_id   = $tok[0];
			$tok_val  = $tok[1];
			$tok_line = $tok[2];

			// ── outbound_http: direct function calls ────────────────────────────
			if ( T_STRING === $tok_id ) {
				$fname = strtolower( $tok_val );

				// wp_remote_get / wp_remote_post / wp_remote_request / curl_init / curl_exec
				// → report the call site regardless of arguments.
				if ( in_array( $fname, array( 'wp_remote_get', 'wp_remote_post', 'wp_remote_request', 'curl_init', 'curl_exec' ), true ) ) {
					// Verify a '(' follows (i.e. it really is a call, not a string value).
					$j = $next_non_ws( $tokens, $i + 1, $n );
					if ( $j < $n && '(' === $tokens[ $j ] ) {
						$hits[] = array(
							'type' => 'outbound_http',
							'file' => $rel_path,
							'line' => $tok_line,
						);
					}
					continue;
				}

				// file_get_contents / fopen → only if first string arg starts with http:// or https://
				if ( in_array( $fname, array( 'file_get_contents', 'fopen' ), true ) ) {
					$j = $next_non_ws( $tokens, $i + 1, $n );
					if ( $j < $n && '(' === $tokens[ $j ] ) {
						// Scan ahead for the first string literal argument.
						$k = $next_non_ws( $tokens, $j + 1, $n );
						if ( $k < $n && is_array( $tokens[ $k ] ) && T_CONSTANT_ENCAPSED_STRING === $tokens[ $k ][0] ) {
							// Strip surrounding quotes; check prefix only — never store the value.
							$str_val = $tokens[ $k ][1];
							// T_CONSTANT_ENCAPSED_STRING includes the quote chars.
							// We check strictly the 8–9 chars after the opening quote.
							$inner_prefix = substr( $str_val, 1, 8 );
							if ( 0 === strncasecmp( $inner_prefix, 'https://', 8 ) || 0 === strncasecmp( $inner_prefix, 'http://', 7 ) ) {
								$hits[] = array(
									'type' => 'outbound_http',
									'file' => $rel_path,
									'line' => $tok_line,
								);
							}
							// Discard str_val — never stored in $hits.
							unset( $str_val, $inner_prefix );
						}
					}
					continue;
				}

				// ── hardcoded_endpoint: URL inside define() / string literals ─────
				// (handled via T_CONSTANT_ENCAPSED_STRING below)

				// ── credential_assignment: define('NAME', '...') ─────────────────
				if ( 'define' === $fname ) {
					$j = $next_non_ws( $tokens, $i + 1, $n );
					if ( $j < $n && '(' === $tokens[ $j ] ) {
						// First arg: the name string.
						$k = $next_non_ws( $tokens, $j + 1, $n );
						if ( $k < $n && is_array( $tokens[ $k ] ) && T_CONSTANT_ENCAPSED_STRING === $tokens[ $k ][0] ) {
							$name_tok = $tokens[ $k ][1];
							// Strip quotes to get bare name; check pattern; discard value.
							$bare_name = substr( $name_tok, 1, -1 );
							if ( 1 === preg_match( '/(key|secret|token|password|api)/i', $bare_name ) ) {
								// Second arg must be a string literal.
								$comma_pos = $next_non_ws( $tokens, $k + 1, $n );
								if ( $comma_pos < $n && ',' === $tokens[ $comma_pos ] ) {
									$val_pos = $next_non_ws( $tokens, $comma_pos + 1, $n );
									if ( $val_pos < $n && is_array( $tokens[ $val_pos ] ) && T_CONSTANT_ENCAPSED_STRING === $tokens[ $val_pos ][0] ) {
										$hits[] = array(
											'type' => 'credential_assignment',
											'file' => $rel_path,
											'line' => $tok_line,
										);
									}
								}
							}
							// Discard bare_name and name_tok — not stored in hits.
							unset( $bare_name, $name_tok );
						}
					}
					continue;
				}
			} // end T_STRING block

			// ── credential_assignment: $var = 'string' ──────────────────────────
			if ( T_VARIABLE === $tok_id ) {
				$var_name = strtolower( ltrim( $tok_val, '$' ) );
				if ( 1 === preg_match( '/(key|secret|token|password|api)/i', $var_name ) ) {
					// Expect '=' then a string literal.
					$j = $next_non_ws( $tokens, $i + 1, $n );
					if ( $j < $n && '=' === $tokens[ $j ] ) {
						$k = $next_non_ws( $tokens, $j + 1, $n );
						if ( $k < $n && is_array( $tokens[ $k ] ) && T_CONSTANT_ENCAPSED_STRING === $tokens[ $k ][0] ) {
							$hits[] = array(
								'type' => 'credential_assignment',
								'file' => $rel_path,
								'line' => $tok_line,
							);
						}
					}
				}
				// Discard var_name — not stored in hits.
				unset( $var_name );
				continue;
			}

			// ── hardcoded_endpoint: URL and IPv4 literals ───────────────────────
			if ( T_CONSTANT_ENCAPSED_STRING === $tok_id ) {
				$str_val = $tok_val;
				// Strip surrounding quote chars (single or double).
				$inner = substr( $str_val, 1, -1 );
				unset( $str_val ); // discard full token value early.

				// URL detection: does the inner value contain http:// or https://?
				$has_http = ( false !== stripos( $inner, 'http://' ) || false !== stripos( $inner, 'https://' ) );
				if ( $has_http ) {
					// Extract host portion only to check exclusion list.
					// Pattern: https?://([^/:?#\s'"]+)
					// We only use the match to check the exclusion list, then discard it.
					if ( 1 === preg_match( '~https?://([^/:?#\s\'"]+)~i', $inner, $host_match ) ) {
						$host = strtolower( $host_match[1] );
						unset( $host_match ); // discard capture — only host string kept briefly.
						if ( ! in_array( $host, $excluded_hosts, true ) ) {
							$hits[] = array(
								'type' => 'hardcoded_endpoint',
								'file' => $rel_path,
								'line' => $tok_line,
							);
						}
						unset( $host );
					}
				}

				// IPv4 detection: bare IPv4 literal in the string.
				// Pattern matches dotted-quad; we check for match existence only.
				if ( 1 === preg_match( '/\b(?:\d{1,3}\.){3}\d{1,3}\b/', $inner, $ip_match ) ) {
					unset( $ip_match ); // discard matched value immediately.
					$hits[] = array(
						'type' => 'hardcoded_endpoint',
						'file' => $rel_path,
						'line' => $tok_line,
					);
				}

				unset( $inner );
				continue;
			}
		} // end token loop

		return $hits;
	}
}
