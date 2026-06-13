<?php
namespace WordPressSniff\Report;

final class Provenance {

	/**
	 * Classify a plugin file against the wp.org update-checked list.
	 *
	 * @param  string               $plugin_file Plugin file key (e.g. 'akismet/akismet.php').
	 * @param  array<string,string> $checked     Map of plugin-file => version from the
	 *                                           wp.org update_plugins transient ->checked.
	 * @return string 'wp_org' if the plugin is tracked by wp.org, 'not_wp_org' otherwise.
	 */
	public static function classify( string $plugin_file, array $checked ): string {
		if ( array_key_exists( $plugin_file, $checked ) ) {
			return 'wp_org';
		}
		return 'not_wp_org';
	}

	/**
	 * Heuristically detect whether a snippet of PHP code belongs to a commercial product.
	 *
	 * Looks for Freemius, EDD Software Licensing, and generic commercial markers.
	 * Pure string inspection — no file I/O or WordPress calls.
	 *
	 * @param  string $code Raw PHP source to inspect.
	 * @return bool True if at least one commercial marker is found.
	 */
	public static function looksCommercial( string $code ): bool {
		$patterns = array(
			'freemius',
			'fs_dynamic_init',
			'edd_sl',
		);

		foreach ( $patterns as $pattern ) {
			if ( false !== stripos( $code, $pattern ) ) {
				return true;
			}
		}

		return false;
	}
}
