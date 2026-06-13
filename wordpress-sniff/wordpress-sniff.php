<?php
/**
 * Plugin Name: WordPress Sniff
 * Description: Temporary read-only technical report endpoint for migration and planning analysis.
 * Version: 0.1.0
 * Author: WordPress Sniff
 * License: GPL-2.0-or-later
 */

if (!defined('ABSPATH')) {
	exit;
}

if (!defined('WP_SNIFF_TOKEN')) {
	define('WP_SNIFF_TOKEN', 'CHANGE_ME_BEFORE_UPLOAD');
}

define('WP_SNIFF_VERSION', '0.1.0');
define('WP_SNIFF_ROUTE_NAMESPACE', 'wordpress-sniff/v1');
define('WP_SNIFF_ROUTE', '/report');
define('WP_SNIFF_MAX_SCAN_SECONDS', 8);
define('WP_SNIFF_MAX_SCAN_ITEMS', 200000);

add_action('rest_api_init', 'wp_sniff_register_routes');

function wp_sniff_register_routes() {
	register_rest_route(
		WP_SNIFF_ROUTE_NAMESPACE,
		WP_SNIFF_ROUTE,
		array(
			'methods'             => WP_REST_Server::READABLE,
			'callback'            => 'wp_sniff_rest_report',
			'permission_callback' => 'wp_sniff_rest_permission',
			'args'                => array(
				'token' => array(
					'type'              => 'string',
					'required'          => true,
					'sanitize_callback' => 'sanitize_text_field',
				),
			),
		)
	);
}

function wp_sniff_rest_permission(WP_REST_Request $request) {
	$configured_token = (string) WP_SNIFF_TOKEN;

	if ($configured_token === '' || $configured_token === 'CHANGE_ME_BEFORE_UPLOAD') {
		return new WP_Error(
			'wp_sniff_token_not_configured',
			'WordPress Sniff token is not configured.',
			array('status' => 403)
		);
	}

	$provided_token = (string) $request->get_param('token');

	if ($provided_token === '' || !hash_equals($configured_token, $provided_token)) {
		return new WP_Error(
			'wp_sniff_forbidden',
			'Invalid WordPress Sniff token.',
			array('status' => 403)
		);
	}

	return true;
}

function wp_sniff_rest_report() {
	$warnings = array();
	$started_at = microtime(true);

	$report = array(
		'generated_at'    => gmdate('c'),
		'plugin'          => array(
			'name'    => 'WordPress Sniff',
			'version' => WP_SNIFF_VERSION,
		),
		'site'            => wp_sniff_site_report(),
		'wordpress'       => wp_sniff_wordpress_report(),
		'server'          => wp_sniff_server_report(),
		'database'        => wp_sniff_database_report($warnings),
		'filesystem'      => wp_sniff_filesystem_report($warnings),
		'themes'          => wp_sniff_themes_report($warnings),
		'plugins'         => wp_sniff_plugins_report(),
		'content'         => wp_sniff_content_report($warnings),
		'migration_flags' => array(),
		'warnings'        => array(),
	);

	$report['migration_flags'] = wp_sniff_migration_flags($report);
	$report['warnings'] = array_values(array_unique($warnings));
	$report['runtime'] = array(
		'seconds' => round(microtime(true) - $started_at, 4),
	);

	$response = rest_ensure_response($report);
	$response->header('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
	$response->header('Pragma', 'no-cache');
	$response->header('X-Robots-Tag', 'noindex, nofollow, noarchive');

	return $response;
}

function wp_sniff_site_report() {
	return array(
		'name'                  => get_bloginfo('name'),
		'description'           => get_bloginfo('description'),
		'home_url'              => home_url('/'),
		'site_url'              => site_url('/'),
		'admin_url'             => admin_url(),
		'content_url'           => content_url(),
		'uploads_url'           => wp_sniff_uploads_url(),
		'language'              => get_bloginfo('language'),
		'charset'               => get_bloginfo('charset'),
		'timezone_string'       => get_option('timezone_string'),
		'gmt_offset'            => get_option('gmt_offset'),
		'public'                => (bool) get_option('blog_public'),
		'multisite'             => is_multisite(),
		'main_site'             => is_multisite() ? is_main_site() : true,
		'site_id'               => is_multisite() ? get_current_blog_id() : null,
		'active_user_count'     => wp_sniff_count_users_total(),
		'user_counts_by_role'   => wp_sniff_user_counts_by_role(),
	);
}

function wp_sniff_wordpress_report() {
	global $wp_rewrite;

	return array(
		'version'                 => get_bloginfo('version'),
		'db_version'              => get_option('db_version'),
		'initial_db_version'      => get_option('initial_db_version'),
		'permalink_structure'     => get_option('permalink_structure'),
		'category_base'           => get_option('category_base'),
		'tag_base'                => get_option('tag_base'),
		'rest_url'                => rest_url(),
		'rest_api_registered'     => did_action('rest_api_init') > 0,
		'pretty_permalinks'       => is_object($wp_rewrite) ? (bool) $wp_rewrite->using_permalinks() : null,
		'wp_debug'                => defined('WP_DEBUG') ? (bool) WP_DEBUG : false,
		'wp_debug_log'            => defined('WP_DEBUG_LOG') ? (bool) WP_DEBUG_LOG : false,
		'wp_debug_display'        => defined('WP_DEBUG_DISPLAY') ? (bool) WP_DEBUG_DISPLAY : null,
		'script_debug'            => defined('SCRIPT_DEBUG') ? (bool) SCRIPT_DEBUG : false,
		'disable_wp_cron'         => defined('DISABLE_WP_CRON') ? (bool) DISABLE_WP_CRON : false,
		'alternate_wp_cron'       => defined('ALTERNATE_WP_CRON') ? (bool) ALTERNATE_WP_CRON : false,
		'automatic_updater_off'   => defined('AUTOMATIC_UPDATER_DISABLED') ? (bool) AUTOMATIC_UPDATER_DISABLED : false,
		'file_mods_disabled'      => defined('DISALLOW_FILE_MODS') ? (bool) DISALLOW_FILE_MODS : false,
		'file_edit_disabled'      => defined('DISALLOW_FILE_EDIT') ? (bool) DISALLOW_FILE_EDIT : false,
	);
}

function wp_sniff_server_report() {
	return array(
		'php_version'             => PHP_VERSION,
		'php_sapi'                => PHP_SAPI,
		'os'                      => PHP_OS_FAMILY,
		'server_software'         => isset($_SERVER['SERVER_SOFTWARE']) ? sanitize_text_field(wp_unslash($_SERVER['SERVER_SOFTWARE'])) : null,
		'memory_limit'            => ini_get('memory_limit'),
		'max_execution_time'      => ini_get('max_execution_time'),
		'max_input_vars'          => ini_get('max_input_vars'),
		'post_max_size'           => ini_get('post_max_size'),
		'upload_max_filesize'     => ini_get('upload_max_filesize'),
		'max_file_uploads'        => ini_get('max_file_uploads'),
		'curl_version'            => wp_sniff_curl_version(),
		'imagick_version'         => class_exists('Imagick') ? phpversion('imagick') : null,
		'extensions'              => wp_sniff_extension_report(),
	);
}

function wp_sniff_database_report(array &$warnings) {
	global $wpdb;

	$tables = wp_sniff_database_tables($warnings);
	$size_bytes = 0;
	foreach ($tables as $table) {
		$size_bytes += (int) $table['size_bytes'];
	}

	return array(
		'db_server_version'       => method_exists($wpdb, 'db_version') ? $wpdb->db_version() : null,
		'db_charset'              => $wpdb->charset,
		'db_collate'              => $wpdb->collate,
		'table_prefix'            => $wpdb->prefix,
		'base_prefix'             => $wpdb->base_prefix,
		'table_count'             => count($tables),
		'estimated_size_bytes'    => $size_bytes,
		'estimated_size_human'    => size_format($size_bytes, 2),
		'largest_tables'          => array_slice($tables, 0, 20),
	);
}

function wp_sniff_filesystem_report(array &$warnings) {
	$uploads = wp_upload_dir(null, false);
	$uploads_basedir = isset($uploads['basedir']) ? $uploads['basedir'] : null;
	$theme = wp_get_theme();

	$uploads_scan = $uploads_basedir ? wp_sniff_directory_summary($uploads_basedir, $warnings, 'uploads') : null;
	$plugins_scan = wp_sniff_directory_summary(WP_PLUGIN_DIR, $warnings, 'plugins');
	$theme_scan = wp_sniff_directory_summary(get_stylesheet_directory(), $warnings, 'active_theme');

	return array(
		'abspath'                    => ABSPATH,
		'wp_content_dir'             => WP_CONTENT_DIR,
		'wp_plugin_dir'              => WP_PLUGIN_DIR,
		'template_directory'         => get_template_directory(),
		'stylesheet_directory'       => get_stylesheet_directory(),
		'active_theme_name'          => $theme->get('Name'),
		'uploads'                   => array(
			'basedir'             => $uploads_basedir,
			'baseurl'             => isset($uploads['baseurl']) ? $uploads['baseurl'] : null,
			'error'               => isset($uploads['error']) ? $uploads['error'] : null,
			'summary'             => $uploads_scan,
			'top_level_breakdown' => $uploads_basedir ? wp_sniff_child_directory_breakdown($uploads_basedir, $warnings, 'uploads_top_level') : array(),
		),
		'plugin_directory_summary'   => $plugins_scan,
		'active_theme_summary'       => $theme_scan,
		'current_theme_is_child'     => get_template_directory() !== get_stylesheet_directory(),
	);
}

function wp_sniff_themes_report(array &$warnings) {
	$current = wp_get_theme();
	$parent = $current->parent();
	$themes = array();

	foreach (wp_get_themes() as $stylesheet => $theme) {
		$themes[] = array(
			'stylesheet' => $stylesheet,
			'name'       => $theme->get('Name'),
			'version'    => $theme->get('Version'),
			'template'   => $theme->get_template(),
			'parent'     => $theme->parent() ? $theme->parent()->get('Name') : null,
			'directory'  => $theme->get_stylesheet_directory(),
		);
	}

	return array(
		'active'    => array(
			'name'                 => $current->get('Name'),
			'version'              => $current->get('Version'),
			'stylesheet'           => $current->get_stylesheet(),
			'template'             => $current->get_template(),
			'stylesheet_directory' => $current->get_stylesheet_directory(),
			'template_directory'   => $current->get_template_directory(),
			'is_child_theme'       => (bool) $parent,
			'parent'               => $parent ? array(
				'name'    => $parent->get('Name'),
				'version' => $parent->get('Version'),
				'template'=> $parent->get_template(),
			) : null,
		),
		'installed' => $themes,
		'count'     => count($themes),
	);
}

function wp_sniff_plugins_report() {
	if (!function_exists('get_plugins')) {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
	}

	$plugins = get_plugins();
	$active_plugins = (array) get_option('active_plugins', array());
	$network_active_plugins = is_multisite() ? array_keys((array) get_site_option('active_sitewide_plugins', array())) : array();
	$active = array();
	$inactive = array();

	foreach ($plugins as $plugin_file => $plugin_data) {
		$item = array(
			'file'        => $plugin_file,
			'name'        => isset($plugin_data['Name']) ? $plugin_data['Name'] : '',
			'version'     => isset($plugin_data['Version']) ? $plugin_data['Version'] : '',
			'plugin_uri'  => isset($plugin_data['PluginURI']) ? $plugin_data['PluginURI'] : '',
			'author'      => isset($plugin_data['AuthorName']) ? wp_strip_all_tags($plugin_data['AuthorName']) : '',
		);

		if (in_array($plugin_file, $active_plugins, true) || in_array($plugin_file, $network_active_plugins, true)) {
			$item['network_active'] = in_array($plugin_file, $network_active_plugins, true);
			$active[] = $item;
		} else {
			$inactive[] = $item;
		}
	}

	return array(
		'active'         => $active,
		'inactive'       => $inactive,
		'active_count'   => count($active),
		'inactive_count' => count($inactive),
		'must_use'       => wp_sniff_mu_plugins(),
		'dropins'        => wp_sniff_dropins(),
	);
}

function wp_sniff_content_report(array &$warnings) {
	return array(
		'post_counts'            => wp_sniff_post_counts(),
		'public_post_types'      => wp_sniff_post_types(),
		'taxonomies'             => wp_sniff_taxonomies($warnings),
		'media'                  => wp_sniff_media_summary(),
		'menus'                  => wp_sniff_menu_summary(),
		'sidebars'               => wp_sniff_sidebar_summary(),
	);
}

function wp_sniff_database_tables(array &$warnings) {
	global $wpdb;

	$db_name = DB_NAME;
	$sql = $wpdb->prepare(
		"SELECT table_name, table_rows, data_length, index_length, engine, table_collation
		FROM information_schema.tables
		WHERE table_schema = %s
		ORDER BY (data_length + index_length) DESC",
		$db_name
	);
	$rows = $wpdb->get_results($sql, ARRAY_A);

	if (!is_array($rows)) {
		$warnings[] = 'Could not read information_schema table size data.';
		return array();
	}

	$tables = array();
	foreach ($rows as $row) {
		$data_bytes = (int) $row['data_length'];
		$index_bytes = (int) $row['index_length'];
		$tables[] = array(
			'name'        => $row['table_name'],
			'rows'        => isset($row['table_rows']) ? (int) $row['table_rows'] : null,
			'data_bytes'  => $data_bytes,
			'index_bytes' => $index_bytes,
			'size_bytes'  => $data_bytes + $index_bytes,
			'size_human'  => size_format($data_bytes + $index_bytes, 2),
			'engine'      => $row['engine'],
			'collation'   => $row['table_collation'],
		);
	}

	return $tables;
}

function wp_sniff_directory_summary($path, array &$warnings, $label) {
	$started_at = microtime(true);
	$summary = array(
		'path'             => $path,
		'exists'           => is_dir($path),
		'readable'         => is_readable($path),
		'size_bytes'       => 0,
		'size_human'       => '0 B',
		'file_count'       => 0,
		'directory_count'  => 0,
		'truncated'        => false,
		'seconds'          => 0,
	);

	if (!$summary['exists'] || !$summary['readable']) {
		return $summary;
	}

	try {
		$iterator = new RecursiveIteratorIterator(
			new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS),
			RecursiveIteratorIterator::SELF_FIRST
		);

		foreach ($iterator as $item) {
			if ((microtime(true) - $started_at) > WP_SNIFF_MAX_SCAN_SECONDS || ($summary['file_count'] + $summary['directory_count']) >= WP_SNIFF_MAX_SCAN_ITEMS) {
				$summary['truncated'] = true;
				$warnings[] = sprintf('Directory scan truncated for %s.', $label);
				break;
			}

			if ($item->isDir()) {
				$summary['directory_count']++;
				continue;
			}

			if ($item->isFile()) {
				$summary['file_count']++;
				$summary['size_bytes'] += (int) $item->getSize();
			}
		}
	} catch (Exception $exception) {
		$summary['truncated'] = true;
		$warnings[] = sprintf('Directory scan failed for %s: %s', $label, $exception->getMessage());
	}

	$summary['size_human'] = size_format($summary['size_bytes'], 2);
	$summary['seconds'] = round(microtime(true) - $started_at, 4);

	return $summary;
}

function wp_sniff_child_directory_breakdown($path, array &$warnings, $label) {
	if (!is_dir($path) || !is_readable($path)) {
		return array();
	}

	$items = array();
	$children = scandir($path);

	if (!is_array($children)) {
		return array();
	}

	foreach ($children as $child) {
		if ($child === '.' || $child === '..') {
			continue;
		}

		$child_path = trailingslashit($path) . $child;
		if (!is_dir($child_path)) {
			continue;
		}

		$summary = wp_sniff_directory_summary($child_path, $warnings, $label . ':' . $child);
		$items[] = array(
			'name'            => $child,
			'path'            => $child_path,
			'size_bytes'      => $summary['size_bytes'],
			'size_human'      => $summary['size_human'],
			'file_count'      => $summary['file_count'],
			'directory_count' => $summary['directory_count'],
			'truncated'       => $summary['truncated'],
		);
	}

	usort(
		$items,
		function ($a, $b) {
			return $b['size_bytes'] <=> $a['size_bytes'];
		}
	);

	return array_slice($items, 0, 25);
}

function wp_sniff_extension_report() {
	$extensions = array(
		'mysqli',
		'curl',
		'gd',
		'imagick',
		'zip',
		'intl',
		'mbstring',
		'openssl',
		'exif',
		'xml',
		'dom',
		'simplexml',
		'json',
		'fileinfo',
		'filter',
		'iconv',
	);
	$report = array();

	foreach ($extensions as $extension) {
		$report[$extension] = array(
			'loaded'  => extension_loaded($extension),
			'version' => extension_loaded($extension) ? phpversion($extension) : null,
		);
	}

	return $report;
}

function wp_sniff_curl_version() {
	if (!function_exists('curl_version')) {
		return null;
	}

	$version = curl_version();
	return is_array($version) && isset($version['version']) ? $version['version'] : null;
}

function wp_sniff_count_users_total() {
	$count = count_users('time', get_current_blog_id());
	return isset($count['total_users']) ? (int) $count['total_users'] : null;
}

function wp_sniff_user_counts_by_role() {
	$count = count_users('time', get_current_blog_id());
	$roles = isset($count['avail_roles']) && is_array($count['avail_roles']) ? $count['avail_roles'] : array();
	ksort($roles);
	return $roles;
}

function wp_sniff_uploads_url() {
	$uploads = wp_upload_dir(null, false);
	return isset($uploads['baseurl']) ? $uploads['baseurl'] : null;
}

function wp_sniff_mu_plugins() {
	if (!function_exists('get_mu_plugins')) {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
	}

	$plugins = get_mu_plugins();
	$items = array();
	foreach ($plugins as $plugin_file => $plugin_data) {
		$items[] = array(
			'file'    => $plugin_file,
			'name'    => isset($plugin_data['Name']) ? $plugin_data['Name'] : '',
			'version' => isset($plugin_data['Version']) ? $plugin_data['Version'] : '',
		);
	}

	return $items;
}

function wp_sniff_dropins() {
	if (!function_exists('get_dropins')) {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
	}

	$dropins = get_dropins();
	$items = array();
	foreach ($dropins as $dropin_file => $dropin_data) {
		$items[] = array(
			'file'        => $dropin_file,
			'name'        => isset($dropin_data['Name']) ? $dropin_data['Name'] : '',
			'description' => isset($dropin_data['Description']) ? wp_strip_all_tags($dropin_data['Description']) : '',
		);
	}

	return $items;
}

function wp_sniff_post_counts() {
	$post_types = get_post_types(array(), 'names');
	$counts = array();

	foreach ($post_types as $post_type) {
		$type_counts = wp_count_posts($post_type);
		if (!$type_counts) {
			continue;
		}

		$counts[$post_type] = array();
		foreach ((array) $type_counts as $status => $count) {
			$counts[$post_type][$status] = (int) $count;
		}
	}

	ksort($counts);
	return $counts;
}

function wp_sniff_post_types() {
	$post_types = get_post_types(array('public' => true), 'objects');
	$items = array();

	foreach ($post_types as $name => $post_type) {
		$items[] = array(
			'name'          => $name,
			'label'         => $post_type->label,
			'hierarchical'  => (bool) $post_type->hierarchical,
			'has_archive'   => (bool) $post_type->has_archive,
			'rest_enabled'  => (bool) $post_type->show_in_rest,
			'supports'      => wp_sniff_post_type_supports($name),
			'taxonomies'    => get_object_taxonomies($name),
		);
	}

	return $items;
}

function wp_sniff_post_type_supports($post_type) {
	$supports = array('title', 'editor', 'author', 'thumbnail', 'excerpt', 'trackbacks', 'custom-fields', 'comments', 'revisions', 'page-attributes', 'post-formats');
	$enabled = array();

	foreach ($supports as $support) {
		if (post_type_supports($post_type, $support)) {
			$enabled[] = $support;
		}
	}

	return $enabled;
}

function wp_sniff_taxonomies(array &$warnings) {
	$taxonomies = get_taxonomies(array(), 'objects');
	$items = array();

	foreach ($taxonomies as $name => $taxonomy) {
		$count = wp_count_terms(array('taxonomy' => $name, 'hide_empty' => false));
		if (is_wp_error($count)) {
			$warnings[] = sprintf('Could not count terms for taxonomy %s.', $name);
			$count = null;
		}

		$items[] = array(
			'name'         => $name,
			'label'        => $taxonomy->label,
			'public'       => (bool) $taxonomy->public,
			'hierarchical' => (bool) $taxonomy->hierarchical,
			'rest_enabled' => (bool) $taxonomy->show_in_rest,
			'object_types' => $taxonomy->object_type,
			'term_count'   => is_null($count) ? null : (int) $count,
		);
	}

	return $items;
}

function wp_sniff_media_summary() {
	$counts = wp_count_attachments();
	$total = 0;
	$by_mime = array();

	foreach ((array) $counts as $mime => $count) {
		$by_mime[$mime] = (int) $count;
		$total += (int) $count;
	}

	ksort($by_mime);
	return array(
		'total_attachments' => $total,
		'by_mime_type'      => $by_mime,
	);
}

function wp_sniff_menu_summary() {
	$menus = wp_get_nav_menus();
	$items = array();

	foreach ($menus as $menu) {
		$items[] = array(
			'name'       => $menu->name,
			'slug'       => $menu->slug,
			'term_id'    => (int) $menu->term_id,
			'item_count' => (int) $menu->count,
		);
	}

	return $items;
}

function wp_sniff_sidebar_summary() {
	global $wp_registered_sidebars;

	$sidebars = array();
	foreach ((array) $wp_registered_sidebars as $id => $sidebar) {
		$sidebars[] = array(
			'id'   => $id,
			'name' => isset($sidebar['name']) ? $sidebar['name'] : $id,
		);
	}

	return $sidebars;
}

function wp_sniff_migration_flags(array $report) {
	$active_plugin_names = array_map(
		function ($plugin) {
			return strtolower($plugin['name'] . ' ' . $plugin['file']);
		},
		isset($report['plugins']['active']) ? $report['plugins']['active'] : array()
	);
	$active_plugins_blob = implode(' ', $active_plugin_names);

	$db_size = isset($report['database']['estimated_size_bytes']) ? (int) $report['database']['estimated_size_bytes'] : 0;
	$uploads_size = isset($report['filesystem']['uploads']['summary']['size_bytes']) ? (int) $report['filesystem']['uploads']['summary']['size_bytes'] : 0;
	$media_count = isset($report['content']['media']['total_attachments']) ? (int) $report['content']['media']['total_attachments'] : 0;

	return array(
		'object_cache_dropin'       => defined('WP_CACHE') && WP_CACHE || wp_sniff_dropin_present($report, 'object-cache.php'),
		'advanced_cache_dropin'     => wp_sniff_dropin_present($report, 'advanced-cache.php'),
		'woocommerce_active'        => strpos($active_plugins_blob, 'woocommerce') !== false,
		'elementor_active'          => strpos($active_plugins_blob, 'elementor') !== false,
		'divi_detected'             => strpos(strtolower($report['themes']['active']['name']), 'divi') !== false || strpos($active_plugins_blob, 'divi') !== false,
		'wpbakery_active'           => strpos($active_plugins_blob, 'wpbakery') !== false || strpos($active_plugins_blob, 'js_composer') !== false,
		'acf_active'                => strpos($active_plugins_blob, 'advanced custom fields') !== false || strpos($active_plugins_blob, 'acf') !== false,
		'wpml_active'               => strpos($active_plugins_blob, 'wpml') !== false || strpos($active_plugins_blob, 'sitepress') !== false,
		'large_database'            => $db_size >= 1024 * 1024 * 1024,
		'large_uploads'             => $uploads_size >= 5 * 1024 * 1024 * 1024,
		'large_media_library'       => $media_count >= 10000,
		'uploads_scan_truncated'    => !empty($report['filesystem']['uploads']['summary']['truncated']),
		'plugin_scan_truncated'     => !empty($report['filesystem']['plugin_directory_summary']['truncated']),
	);
}

function wp_sniff_dropin_present(array $report, $file) {
	foreach ((array) $report['plugins']['dropins'] as $dropin) {
		if (isset($dropin['file']) && $dropin['file'] === $file) {
			return true;
		}
	}

	return false;
}
