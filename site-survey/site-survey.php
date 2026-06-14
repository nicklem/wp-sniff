<?php
/**
 * Plugin Name: Site Survey
 * Description: Temporary read-only technical report (admin download + token REST) for migration and planning analysis.
 * Version: 0.2.0
 * Author: Site Survey
 * License: GPL-2.0-or-later
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'SITE_SURVEY_TOKEN' ) ) {
	define( 'SITE_SURVEY_TOKEN', 'CHANGE_ME_BEFORE_UPLOAD' );
}

define( 'SITE_SURVEY_VERSION', '0.2.0' );
define( 'SITE_SURVEY_ROUTE_NAMESPACE', 'site-survey/v1' );
define( 'SITE_SURVEY_ROUTE', '/report' );
if ( ! defined( 'SITE_SURVEY_MAX_SCAN_SECONDS' ) ) {
	define( 'SITE_SURVEY_MAX_SCAN_SECONDS', 8 );
}
if ( ! defined( 'SITE_SURVEY_MAX_SCAN_ITEMS' ) ) {
	define( 'SITE_SURVEY_MAX_SCAN_ITEMS', 200000 );
}
if ( ! defined( 'SITE_SURVEY_MAX_FILE_BYTES' ) ) {
	define( 'SITE_SURVEY_MAX_FILE_BYTES', 2 * 1024 * 1024 );
}

require __DIR__ . '/src/Autoloader.php';
( new SiteSurvey\Autoloader( 'SiteSurvey\\', __DIR__ . '/src' ) )->register();

( new SiteSurvey\Admin\AdminPage() )->register();
( new SiteSurvey\Rest\RestController() )->register();
