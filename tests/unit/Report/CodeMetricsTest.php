<?php
namespace WordPressSniff\Tests\Unit\Report;

use PHPUnit\Framework\TestCase;
use WordPressSniff\Report\CodeMetrics;

final class CodeMetricsTest extends TestCase
{
	private function fixture( string $name ): string
	{
		return __DIR__ . '/../../fixtures/codemetrics/' . $name;
	}

	public function test_size_and_file_counts_by_extension(): void
	{
		$m = ( new CodeMetrics() )->analyzeTarget( $this->fixture( 'sample' ) );
		self::assertSame( 4, $m['file_count'] );
		self::assertSame( 1, $m['files_by_extension']['php'] );
		self::assertSame( 1, $m['files_by_extension']['js'] );
		self::assertSame( 1, $m['files_by_extension']['css'] );
		self::assertGreaterThan( 0, $m['size_bytes'] );
		self::assertFalse( $m['truncated'] );
	}

	public function test_php_sloc_counts_logical_lines(): void
	{
		$m = ( new CodeMetrics() )->analyzeTarget( $this->fixture( 'sample' ) );
		self::assertSame( 7, $m['php_sloc'] );
		self::assertGreaterThanOrEqual( $m['php_sloc'], $m['php_raw_lines'] );
		self::assertSame( 'plugin.php', basename( $m['largest_php_file']['path'] ) );
	}

	public function test_per_file_byte_cap_skips_oversized_files(): void
	{
		$m = ( new CodeMetrics( 10 ) )->analyzeTarget( $this->fixture( 'sample' ) );
		self::assertSame( 0, $m['php_sloc'] );
		self::assertTrue( $m['truncated'] );
	}

	public function test_smell_counts(): void
	{
		$m = ( new CodeMetrics() )->analyzeTarget( $this->fixture( 'smells' ) );
		self::assertSame( 1, $m['smells']['eval'] );
		self::assertSame( 1, $m['smells']['base64_decode'] );
		self::assertSame( 1, $m['smells']['error_suppression'] );
		self::assertSame( 3, $m['smells']['todo_fixme_hack'] );
		self::assertGreaterThanOrEqual( 1, $m['smells']['wpdb_interpolation'] );
	}

	// ── Issue 1: item budget exhaustion ─────────────────────────────────────
	public function test_item_budget_exhaustion_sets_truncated(): void
	{
		// max_items = 1 against the multi-file sample tree forces truncation
		$m = ( new CodeMetrics( 0, 1 ) )->analyzeTarget( $this->fixture( 'sample' ) );
		self::assertTrue( $m['truncated'] );
	}

	// ── Issue 2: token-aware smell counters ──────────────────────────────────
	public function test_smell_counters_are_token_aware_no_false_positives(): void
	{
		$m = ( new CodeMetrics() )->analyzeTarget( $this->fixture( 'clean' ) );
		self::assertSame( 0, $m['smells']['eval'] );
		self::assertSame( 0, $m['smells']['base64_decode'] );
		self::assertSame( 0, $m['smells']['error_suppression'] );
		self::assertSame( 0, $m['smells']['todo_fixme_hack'] );
	}

	// ── Issue 3: non-existent path ───────────────────────────────────────────
	public function test_missing_path_returns_zeroed_struct(): void
	{
		$m = ( new CodeMetrics() )->analyzeTarget( '/no/such/dir/xyz' );
		self::assertSame( 0, $m['file_count'] );
		self::assertSame( 0, $m['php_sloc'] );
		self::assertFalse( $m['truncated'] );
	}

	public function test_external_coupling_counts_and_locations(): void
	{
		$m = (new CodeMetrics())->analyzeTarget($this->fixture('coupling'));
		$c = $m['external_coupling'];
		self::assertGreaterThanOrEqual(1, $c['counts']['outbound_http']);
		self::assertGreaterThanOrEqual(1, $c['counts']['hardcoded_endpoint']);
		self::assertGreaterThanOrEqual(1, $c['counts']['credential_assignment']);
		foreach ($c['hits'] as $hit) {
			self::assertSame(array('type', 'file', 'line'), array_keys($hit));
			self::assertIsInt($hit['line']);
			self::assertIsString($hit['file']);
		}
	}

	public function test_external_coupling_never_emits_matched_values(): void
	{
		$m = (new CodeMetrics())->analyzeTarget($this->fixture('coupling'));
		$blob = json_encode($m);
		self::assertStringNotContainsString('sk_live_SECRETVALUE123', $blob);
		self::assertStringNotContainsString('hunter2', $blob);
		self::assertStringNotContainsString('api.example.com', $blob);
		self::assertStringNotContainsString('legacy.example.net', $blob);
		self::assertStringNotContainsString('198.51.100.23', $blob);
	}

	public function test_external_coupling_key_present_in_zeroed_result(): void
	{
		$m = (new CodeMetrics())->analyzeTarget('/no/such/dir/xyz');
		self::assertArrayHasKey('external_coupling', $m);
		self::assertSame(0, $m['external_coupling']['counts']['outbound_http']);
		self::assertSame(0, $m['external_coupling']['counts']['hardcoded_endpoint']);
		self::assertSame(0, $m['external_coupling']['counts']['credential_assignment']);
		self::assertSame(array(), $m['external_coupling']['hits']);
	}

	public function test_maturity_flags_and_mtime_range(): void
	{
		$dir = sys_get_temp_dir() . '/cm_' . uniqid();
		mkdir( $dir . '/tests', 0777, true );
		mkdir( $dir . '/.git', 0777, true );
		file_put_contents( $dir . '/composer.json', '{}' );
		file_put_contents( $dir . '/x.php', "<?php\ndeclare(strict_types=1);\nnamespace Foo;\n" );
		$m = ( new CodeMetrics() )->analyzeTarget( $dir );
		self::assertTrue( $m['maturity']['has_composer_json'] );
		self::assertTrue( $m['maturity']['has_tests'] );
		self::assertTrue( $m['maturity']['has_git'] );
		self::assertTrue( $m['maturity']['uses_namespaces'] );
		self::assertTrue( $m['maturity']['strict_types'] );
		self::assertGreaterThan( 0, $m['mtime_newest'] );
		self::assertLessThanOrEqual( $m['mtime_newest'], $m['mtime_oldest'] );
		// cleanup
		@unlink( $dir . '/composer.json' );
		@unlink( $dir . '/x.php' );
		@rmdir( $dir . '/tests' );
		@rmdir( $dir . '/.git' );
		@rmdir( $dir );
	}
}
