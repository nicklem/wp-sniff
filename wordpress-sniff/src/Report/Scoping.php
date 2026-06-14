<?php
namespace WordPressSniff\Report;

final class Scoping {

	/**
	 * Detect page-builder slugs present in the given plugin blob and theme name.
	 *
	 * Detection is case-insensitive substring matching. Results are returned in a
	 * fixed canonical order with no duplicates.
	 *
	 * @param  string $blob       Space-separated string of plugin file keys and names.
	 * @param  string $theme_name Active theme name.
	 * @return array<int,string>  Builder slugs found, e.g. array('elementor', 'divi').
	 */
	public static function detectBuilders( string $blob, string $theme_name ): array {
		$found = array();

		if ( false !== stripos( $blob, 'elementor' ) || false !== stripos( $theme_name, 'elementor' ) ) {
			$found[] = 'elementor';
		}

		if ( false !== stripos( $blob, 'divi' ) || false !== stripos( $theme_name, 'divi' ) ) {
			$found[] = 'divi';
		}

		if ( false !== stripos( $blob, 'wpbakery' ) || false !== stripos( $blob, 'js_composer' ) ) {
			$found[] = 'wpbakery';
		}

		if ( false !== stripos( $blob, 'beaver builder' ) || false !== stripos( $blob, 'fl-builder' ) ) {
			$found[] = 'beaver';
		}

		if ( false !== stripos( $blob, 'bricks' ) ) {
			$found[] = 'bricks';
		}

		if ( false !== stripos( $blob, 'oxygen' ) ) {
			$found[] = 'oxygen';
		}

		return $found;
	}

	/**
	 * Detect form-plugin slugs present in the given plugin blob.
	 *
	 * Detection is case-insensitive substring matching. Results are returned in a
	 * fixed canonical order with no duplicates.
	 *
	 * @param  string $blob      Space-separated string of plugin file keys and names.
	 * @return array<int,string> Form plugin slugs found, e.g. array('contact_form_7').
	 */
	public static function detectForms( string $blob ): array {
		$found = array();

		if (
			false !== stripos( $blob, 'contact form 7' ) ||
			false !== stripos( $blob, 'wpcf7' ) ||
			false !== stripos( $blob, 'contact-form-7' )
		) {
			$found[] = 'contact_form_7';
		}

		if ( false !== stripos( $blob, 'gravity forms' ) || false !== stripos( $blob, 'gravityforms' ) ) {
			$found[] = 'gravity_forms';
		}

		if ( false !== stripos( $blob, 'wpforms' ) ) {
			$found[] = 'wpforms';
		}

		if ( false !== stripos( $blob, 'ninja forms' ) || false !== stripos( $blob, 'ninja-forms' ) ) {
			$found[] = 'ninja_forms';
		}

		return $found;
	}

	/**
	 * Detect the active multilingual plugin, if any.
	 *
	 * @param  string $blob Space-separated string of plugin file keys and names.
	 * @return string|null  'wpml', 'polylang', or null if none detected.
	 */
	public static function detectMultilingual( string $blob ): ?string {
		if ( false !== stripos( $blob, 'wpml' ) || false !== stripos( $blob, 'sitepress' ) ) {
			return 'wpml';
		}

		if ( false !== stripos( $blob, 'polylang' ) ) {
			return 'polylang';
		}

		return null;
	}
}
