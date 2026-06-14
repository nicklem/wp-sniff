<?php
/**
 * PHPStan bootstrap: declare plugin constants that are defined by the plugin
 * entry-point at runtime so static analysis can resolve them.
 */

if ( ! defined( 'SITE_SURVEY_TOKEN' ) ) {
	define( 'SITE_SURVEY_TOKEN', 'CHANGE_ME_BEFORE_UPLOAD' );
}

if ( ! defined( 'SITE_SURVEY_ROUTE_NAMESPACE' ) ) {
	define( 'SITE_SURVEY_ROUTE_NAMESPACE', 'site-survey/v1' );
}

if ( ! defined( 'SITE_SURVEY_ROUTE' ) ) {
	define( 'SITE_SURVEY_ROUTE', '/report' );
}
