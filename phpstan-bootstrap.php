<?php
/**
 * PHPStan bootstrap: declare plugin constants that are defined by the plugin
 * entry-point at runtime so static analysis can resolve them.
 */

if ( ! defined( 'WP_SNIFF_TOKEN' ) ) {
	define( 'WP_SNIFF_TOKEN', 'CHANGE_ME_BEFORE_UPLOAD' );
}

if ( ! defined( 'WP_SNIFF_ROUTE_NAMESPACE' ) ) {
	define( 'WP_SNIFF_ROUTE_NAMESPACE', 'wordpress-sniff/v1' );
}

if ( ! defined( 'WP_SNIFF_ROUTE' ) ) {
	define( 'WP_SNIFF_ROUTE', '/report' );
}
