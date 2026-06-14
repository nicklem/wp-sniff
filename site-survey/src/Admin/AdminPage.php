<?php
namespace SiteSurvey\Admin;

use SiteSurvey\Report\Collector;
use SiteSurvey\Report\MarkdownRenderer;

final class AdminPage {

	private const ACTION = 'site_survey_download';
	private const NONCE  = 'site_survey_download_nonce';

	public function register(): void {
		add_action( 'admin_menu', array( $this, 'addMenu' ) );
		add_action( 'admin_post_' . self::ACTION, array( $this, 'handleDownload' ) );
	}

	public function addMenu(): void {
		add_management_page(
			'Site Survey',
			'Site Survey',
			'manage_options',
			'site-survey',
			array( $this, 'renderPage' )
		);
	}

	public function renderPage(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( 'Insufficient permissions.' );
		}
		$url = admin_url( 'admin-post.php' );
		echo '<div class="wrap"><h1>Site Survey</h1>';
		echo '<p>Download a read-only technical report (Markdown) of this install.</p>';
		echo '<form method="post" action="' . esc_url( $url ) . '">';
		echo '<input type="hidden" name="action" value="' . esc_attr( self::ACTION ) . '" />';
		wp_nonce_field( self::ACTION, self::NONCE );
		echo '<p><label><input type="checkbox" name="check_updates" value="1" checked="checked" /> ';
		echo 'Check wp.org for available plugin updates (makes an outbound request)</label></p>';
		submit_button( 'Download report (.md)' );
		echo '</form></div>';
	}

	public function handleDownload(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( 'Insufficient permissions.', '', array( 'response' => 403 ) );
		}
		check_admin_referer( self::ACTION, self::NONCE );

		$check_updates = ! empty( $_POST['check_updates'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce already verified by check_admin_referer above
		$report        = ( new Collector() )->collect( array( 'check_updates' => $check_updates ) );
		$markdown      = ( new MarkdownRenderer() )->render( $report );
		$filename      = self::downloadFilename( home_url( '/' ), gmdate( 'Y-m-d' ) );

		nocache_headers();
		header( 'Content-Type: text/markdown; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="' . $filename . '"' );
		header( 'Content-Length: ' . strlen( $markdown ) );
		echo $markdown; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		exit;
	}

	public static function downloadFilename( string $home_url, string $date ): string {
		$host = (string) parse_url( $home_url, PHP_URL_HOST );
		if ( '' === $host ) {
			$host = 'site';
		}
		$slug = strtolower( $host );
		$slug = preg_replace( '/[^a-z0-9]+/', '-', $slug );
		$slug = trim( (string) $slug, '-' );
		return 'site-survey-' . $slug . '-' . $date . '.md';
	}
}
