<?php
/**
 * Plugin Name: WordPress Sniff
 * Description: Temporary read-only technical report (admin download + token REST) for migration and planning analysis.
 * Version: 0.2.0
 * Author: WordPress Sniff
 * License: GPL-2.0-or-later
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'WP_SNIFF_TOKEN' ) ) {
	define( 'WP_SNIFF_TOKEN', 'CHANGE_ME_BEFORE_UPLOAD' );
}

define( 'WP_SNIFF_VERSION', '0.2.0' );
define( 'WP_SNIFF_ROUTE_NAMESPACE', 'wordpress-sniff/v1' );
define( 'WP_SNIFF_ROUTE', '/report' );
if ( ! defined( 'WP_SNIFF_MAX_SCAN_SECONDS' ) ) {
	define( 'WP_SNIFF_MAX_SCAN_SECONDS', 8 );
}
if ( ! defined( 'WP_SNIFF_MAX_SCAN_ITEMS' ) ) {
	define( 'WP_SNIFF_MAX_SCAN_ITEMS', 200000 );
}
if ( ! defined( 'WP_SNIFF_MAX_FILE_BYTES' ) ) {
	define( 'WP_SNIFF_MAX_FILE_BYTES', 2 * 1024 * 1024 );
}

require __DIR__ . '/src/Autoloader.php';
( new WordPressSniff\Autoloader( 'WordPressSniff\\', __DIR__ . '/src' ) )->register();

( new WordPressSniff\Admin\AdminPage() )->register();
( new WordPressSniff\Rest\RestController() )->register();
