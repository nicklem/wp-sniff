<?php
namespace WordPressSniff\Report;

final class Compat {

	/**
	 * Determine whether a PHP version is below the supported EOL floor.
	 *
	 * @param  string $php_version The PHP version string to test, e.g. '7.4.33'.
	 * @param  string $eol_floor   The minimum supported PHP version, e.g. '8.1'.
	 * @return bool   True if $php_version is strictly older than $eol_floor.
	 */
	public static function phpIsEol( string $php_version, string $eol_floor ): bool {
		return version_compare( $php_version, $eol_floor, '<' );
	}

	/**
	 * Return plugin names whose minimum PHP requirement exceeds the site's PHP version.
	 *
	 * Plugins with an empty 'requires_php' value are skipped (no declared requirement).
	 * Input order is preserved.
	 *
	 * @param  array<int,array<string,string>> $plugins     Plugin records, each with
	 *                                                       'name' and 'requires_php'.
	 * @param  string                          $php_version The site's current PHP version.
	 * @return array<int,string>               Plugin names that require a newer PHP.
	 */
	public static function pluginsRequiringNewerPhp( array $plugins, string $php_version ): array {
		$blocking = array();

		foreach ( $plugins as $plugin ) {
			if ( '' === $plugin['requires_php'] ) {
				continue;
			}

			if ( version_compare( $plugin['requires_php'], $php_version, '>' ) ) {
				$blocking[] = $plugin['name'];
			}
		}

		return $blocking;
	}
}
