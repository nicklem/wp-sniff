<?php
namespace WordPressSniff\Report;

final class Collector {

	public const VERSION = '0.2.0';

	/** @var string[] */
	private $warnings = array();

	/** @var array<int,array<string,string>> */
	private $unknowns = array();

	/**
	 * @param  array<string,mixed> $options
	 * @return array<string,mixed>
	 */
	public function collect( array $options = array() ): array {
		$this->warnings = array();
		$this->unknowns = array();
		$started_at     = microtime( true );
		$check_updates  = ! empty( $options['check_updates'] );

		$report = array(
			'generated_at'    => gmdate( 'c' ),
			'plugin'          => array(
				'name'    => 'WordPress Sniff',
				'version' => self::VERSION,
			),
			'boundary'        => \WordPressSniff\Privacy\Boundary::statement(),
			'site'            => $this->site(),
			'wordpress'       => $this->wordpress(),
			'server'          => $this->server(),
			'database'        => $this->database(),
			'filesystem'      => $this->filesystem(),
			'themes'          => $this->themes(),
			'plugins'         => $this->plugins(),
			'content'         => $this->content(),
			'migration_flags' => array(),
		);

		$report['migration_flags'] = $this->migrationFlags( $report );
		$report['scoping']         = $this->scoping( $report, $check_updates );

		// Seed unknowns from scoping results.
		$builders = isset( $report['scoping']['frameworks']['builders'] )
			? (array) $report['scoping']['frameworks']['builders']
			: array();
		if ( ! empty( $builders ) ) {
			$this->addUnknown(
				'content',
				'page builder in use (' . implode( ',', $builders ) . ')',
				'content portability depends on the builder, not verifiable from here'
			);
		}
		$php_is_eol = isset( $report['scoping']['php_compat']['php_is_eol'] )
			? (bool) $report['scoping']['php_compat']['php_is_eol']
			: false;
		if ( true === $php_is_eol ) {
			$this->addUnknown(
				'php',
				'PHP ' . PHP_VERSION . ' is end-of-life',
				'host PHP upgrade likely required'
			);
		}

		$code_metrics           = $this->codeMetrics();
		$report['code_metrics'] = $code_metrics;
		$this->deriveUnknowns( $code_metrics );
		$unknowns = $this->unknowns;
		usort(
			$unknowns,
			function ( $a, $b ) {
				$area_cmp = strcmp( $a['area'], $b['area'] );
				if ( 0 !== $area_cmp ) {
					return $area_cmp;
				}
				return strcmp( $a['fact'], $b['fact'] );
			}
		);
		$report['unknowns'] = $unknowns;

		$report['warnings'] = array_values( array_unique( $this->warnings ) );
		$report['runtime']  = array( 'seconds' => round( microtime( true ) - $started_at, 4 ) );

		return $report;
	}

	private function addWarning( string $message ): void {
		$this->warnings[] = $message;
	}

	private function addUnknown( string $area, string $fact, string $why ): void {
		$this->unknowns[] = array(
			'area'        => $area,
			'fact'        => $fact,
			'why_unknown' => $why,
		);
	}

	private function maxScanSeconds(): int {
		return defined( 'WP_SNIFF_MAX_SCAN_SECONDS' ) ? (int) WP_SNIFF_MAX_SCAN_SECONDS : 8;
	}

	private function maxScanItems(): int {
		return defined( 'WP_SNIFF_MAX_SCAN_ITEMS' ) ? (int) WP_SNIFF_MAX_SCAN_ITEMS : 200000;
	}

	/** @return array<string,mixed> */
	private function site(): array {
		return array(
			'name'                => get_bloginfo( 'name' ),
			'description'         => get_bloginfo( 'description' ),
			'home_url'            => home_url( '/' ),
			'site_url'            => site_url( '/' ),
			'admin_url'           => admin_url(),
			'content_url'         => content_url(),
			'uploads_url'         => $this->uploadsUrl(),
			'language'            => get_bloginfo( 'language' ),
			'charset'             => get_bloginfo( 'charset' ),
			'timezone_string'     => get_option( 'timezone_string' ),
			'gmt_offset'          => get_option( 'gmt_offset' ),
			'public'              => (bool) get_option( 'blog_public' ),
			'multisite'           => is_multisite(),
			'main_site'           => is_multisite() ? is_main_site() : true,
			'site_id'             => is_multisite() ? get_current_blog_id() : null,
			'active_user_count'   => $this->countUsersTotal(),
			'user_counts_by_role' => $this->userCountsByRole(),
		);
	}

	/** @return array<string,mixed> */
	private function wordpress(): array {
		global $wp_rewrite;

		return array(
			'version'               => get_bloginfo( 'version' ),
			'db_version'            => get_option( 'db_version' ),
			'initial_db_version'    => get_option( 'initial_db_version' ),
			'permalink_structure'   => get_option( 'permalink_structure' ),
			'category_base'         => get_option( 'category_base' ),
			'tag_base'              => get_option( 'tag_base' ),
			'rest_url'              => rest_url(),
			'rest_api_registered'   => did_action( 'rest_api_init' ) > 0,
			'pretty_permalinks'     => is_object( $wp_rewrite ) ? (bool) $wp_rewrite->using_permalinks() : null,
			'wp_debug'              => defined( 'WP_DEBUG' ) ? (bool) WP_DEBUG : false,
			'wp_debug_log'          => defined( 'WP_DEBUG_LOG' ) ? (bool) WP_DEBUG_LOG : false,
			'wp_debug_display'      => defined( 'WP_DEBUG_DISPLAY' ) ? (bool) WP_DEBUG_DISPLAY : null,
			'script_debug'          => defined( 'SCRIPT_DEBUG' ) ? (bool) SCRIPT_DEBUG : false,
			'disable_wp_cron'       => defined( 'DISABLE_WP_CRON' ) ? (bool) DISABLE_WP_CRON : false,
			'alternate_wp_cron'     => defined( 'ALTERNATE_WP_CRON' ) ? (bool) ALTERNATE_WP_CRON : false,
			'automatic_updater_off' => defined( 'AUTOMATIC_UPDATER_DISABLED' ) ? (bool) AUTOMATIC_UPDATER_DISABLED : false,
			'file_mods_disabled'    => defined( 'DISALLOW_FILE_MODS' ) ? (bool) DISALLOW_FILE_MODS : false,
			'file_edit_disabled'    => defined( 'DISALLOW_FILE_EDIT' ) ? (bool) DISALLOW_FILE_EDIT : false,
		);
	}

	/** @return array<string,mixed> */
	private function server(): array {
		return array(
			'php_version'         => PHP_VERSION,
			'php_sapi'            => PHP_SAPI,
			'os'                  => PHP_OS_FAMILY,
			'server_software'     => isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( (string) $_SERVER['SERVER_SOFTWARE'] ) ) : null,
			'memory_limit'        => ini_get( 'memory_limit' ),
			'max_execution_time'  => ini_get( 'max_execution_time' ),
			'max_input_vars'      => ini_get( 'max_input_vars' ),
			'post_max_size'       => ini_get( 'post_max_size' ),
			'upload_max_filesize' => ini_get( 'upload_max_filesize' ),
			'max_file_uploads'    => ini_get( 'max_file_uploads' ),
			'curl_version'        => $this->curlVersion(),
			'imagick_version'     => class_exists( 'Imagick' ) ? phpversion( 'imagick' ) : null,
			'extensions'          => $this->extensionReport(),
		);
	}

	/** @return array<string,mixed> */
	private function database(): array {
		global $wpdb;

		$tables     = $this->databaseTables();
		$size_bytes = 0;
		foreach ( $tables as $table ) {
			$size_bytes += (int) $table['size_bytes'];
		}

		return array(
			'db_server_version'    => method_exists( $wpdb, 'db_version' ) ? $wpdb->db_version() : null,
			'db_charset'           => $wpdb->charset,
			'db_collate'           => $wpdb->collate,
			'table_prefix'         => $wpdb->prefix,
			'base_prefix'          => $wpdb->base_prefix,
			'table_count'          => count( $tables ),
			'estimated_size_bytes' => $size_bytes,
			'estimated_size_human' => size_format( $size_bytes, 2 ),
			'largest_tables'       => array_slice( $tables, 0, 20 ),
		);
	}

	/** @return array<string,mixed> */
	private function filesystem(): array {
		$uploads         = wp_upload_dir( null, false );
		$uploads_basedir = $uploads['basedir'];
		$theme           = wp_get_theme();

		$uploads_scan = $this->directorySummary( $uploads_basedir, 'uploads' );
		$plugins_scan = $this->directorySummary( WP_PLUGIN_DIR, 'plugins' );
		$theme_scan   = $this->directorySummary( get_stylesheet_directory(), 'active_theme' );

		return array(
			'abspath'                  => ABSPATH,
			'wp_content_dir'           => WP_CONTENT_DIR,
			'wp_plugin_dir'            => WP_PLUGIN_DIR,
			'template_directory'       => get_template_directory(),
			'stylesheet_directory'     => get_stylesheet_directory(),
			'active_theme_name'        => $theme->get( 'Name' ),
			'uploads'                  => array(
				'basedir'             => $uploads_basedir,
				'baseurl'             => $uploads['baseurl'],
				'error'               => $uploads['error'],
				'summary'             => $uploads_scan,
				'top_level_breakdown' => $this->childDirectoryBreakdown( $uploads_basedir, 'uploads_top_level' ),
			),
			'plugin_directory_summary' => $plugins_scan,
			'active_theme_summary'     => $theme_scan,
			'current_theme_is_child'   => get_template_directory() !== get_stylesheet_directory(),
		);
	}

	/** @return array<string,mixed> */
	private function themes(): array {
		$current = wp_get_theme();
		$parent  = $current->parent();
		$themes  = array();

		foreach ( wp_get_themes() as $stylesheet => $theme ) {
			$themes[] = array(
				'stylesheet' => $stylesheet,
				'name'       => $theme->get( 'Name' ),
				'version'    => $theme->get( 'Version' ),
				'template'   => $theme->get_template(),
				'parent'     => $theme->parent() ? $theme->parent()->get( 'Name' ) : null,
				'directory'  => $theme->get_stylesheet_directory(),
			);
		}

		return array(
			'active'    => array(
				'name'                 => $current->get( 'Name' ),
				'version'              => $current->get( 'Version' ),
				'stylesheet'           => $current->get_stylesheet(),
				'template'             => $current->get_template(),
				'stylesheet_directory' => $current->get_stylesheet_directory(),
				'template_directory'   => $current->get_template_directory(),
				'is_child_theme'       => (bool) $parent,
				'parent'               => $parent ? array(
					'name'     => $parent->get( 'Name' ),
					'version'  => $parent->get( 'Version' ),
					'template' => $parent->get_template(),
				) : null,
			),
			'installed' => $themes,
			'count'     => count( $themes ),
		);
	}

	/** @return array<string,mixed> */
	private function plugins(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$plugins                = get_plugins();
		$active_plugins         = (array) get_option( 'active_plugins', array() );
		$network_active_plugins = is_multisite() ? array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) : array();
		$active                 = array();
		$inactive               = array();

		foreach ( $plugins as $plugin_file => $plugin_data ) {
			$item = array(
				'file'       => $plugin_file,
				'name'       => isset( $plugin_data['Name'] ) ? $plugin_data['Name'] : '',
				'version'    => isset( $plugin_data['Version'] ) ? $plugin_data['Version'] : '',
				'plugin_uri' => isset( $plugin_data['PluginURI'] ) ? $plugin_data['PluginURI'] : '',
				'author'     => isset( $plugin_data['AuthorName'] ) ? wp_strip_all_tags( $plugin_data['AuthorName'] ) : '',
			);

			if ( in_array( $plugin_file, $active_plugins, true ) || in_array( $plugin_file, $network_active_plugins, true ) ) {
				$item['network_active'] = in_array( $plugin_file, $network_active_plugins, true );
				$active[]               = $item;
			} else {
				$inactive[] = $item;
			}
		}

		return array(
			'active'         => $active,
			'inactive'       => $inactive,
			'active_count'   => count( $active ),
			'inactive_count' => count( $inactive ),
			'must_use'       => $this->muPlugins(),
			'dropins'        => $this->dropins(),
		);
	}

	/** @return array<string,mixed> */
	private function content(): array {
		return array(
			'post_counts'       => $this->postCounts(),
			'public_post_types' => $this->postTypes(),
			'taxonomies'        => $this->taxonomies(),
			'media'             => $this->mediaSummary(),
			'menus'             => $this->menuSummary(),
			'sidebars'          => $this->sidebarSummary(),
		);
	}

	/**
	 * @return array<int,array<string,mixed>>
	 */
	private function databaseTables(): array {
		global $wpdb;

		$db_name = defined( 'DB_NAME' ) ? (string) DB_NAME : '';
		$sql     = $wpdb->prepare(
			'SELECT table_name, table_rows, data_length, index_length, engine, table_collation
			FROM information_schema.tables
			WHERE table_schema = %s
			ORDER BY (data_length + index_length) DESC',
			$db_name
		);
		$rows    = $wpdb->get_results( $sql, ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- $sql is prepared via $wpdb->prepare() above.

		if ( ! is_array( $rows ) ) {
			$this->addWarning( 'Could not read information_schema table size data.' );
			return array();
		}

		$tables = array();
		foreach ( $rows as $row ) {
			$data_bytes  = (int) $row['data_length'];
			$index_bytes = (int) $row['index_length'];
			$tables[]    = array(
				'name'        => $row['table_name'],
				'rows'        => isset( $row['table_rows'] ) ? (int) $row['table_rows'] : null,
				'data_bytes'  => $data_bytes,
				'index_bytes' => $index_bytes,
				'size_bytes'  => $data_bytes + $index_bytes,
				'size_human'  => size_format( $data_bytes + $index_bytes, 2 ),
				'engine'      => $row['engine'],
				'collation'   => $row['table_collation'],
			);
		}

		return $tables;
	}

	/**
	 * @return array<string,mixed>
	 */
	private function directorySummary( string $path, string $label ): array {
		$started_at = microtime( true );
		$summary    = array(
			'path'            => $path,
			'exists'          => is_dir( $path ),
			'readable'        => is_readable( $path ),
			'size_bytes'      => 0,
			'size_human'      => '0 B',
			'file_count'      => 0,
			'directory_count' => 0,
			'truncated'       => false,
			'seconds'         => 0,
		);

		if ( ! $summary['exists'] || ! $summary['readable'] ) {
			return $summary;
		}

		try {
			$iterator = new \RecursiveIteratorIterator(
				new \RecursiveDirectoryIterator( $path, \FilesystemIterator::SKIP_DOTS ),
				\RecursiveIteratorIterator::SELF_FIRST
			);

			foreach ( $iterator as $item ) {
				if ( ( microtime( true ) - $started_at ) > $this->maxScanSeconds() || ( $summary['file_count'] + $summary['directory_count'] ) >= $this->maxScanItems() ) {
					$summary['truncated'] = true;
					$this->addWarning( sprintf( 'Directory scan truncated for %s.', $label ) );
					break;
				}

				if ( $item->isDir() ) {
					++$summary['directory_count'];
					continue;
				}

				if ( $item->isFile() ) {
					++$summary['file_count'];
					$summary['size_bytes'] += (int) $item->getSize();
				}
			}
		} catch ( \Exception $exception ) {
			$summary['truncated'] = true;
			$this->addWarning( sprintf( 'Directory scan failed for %s: %s', $label, $exception->getMessage() ) );
		}

		$summary['size_human'] = size_format( $summary['size_bytes'], 2 );
		$summary['seconds']    = round( microtime( true ) - $started_at, 4 );

		return $summary;
	}

	/**
	 * @return array<int,array<string,mixed>>
	 */
	private function childDirectoryBreakdown( string $path, string $label ): array {
		if ( ! is_dir( $path ) || ! is_readable( $path ) ) {
			return array();
		}

		$items    = array();
		$children = scandir( $path );

		if ( ! is_array( $children ) ) {
			return array();
		}

		foreach ( $children as $child ) {
			if ( '.' === $child || '..' === $child ) {
				continue;
			}

			$child_path = trailingslashit( $path ) . $child;
			if ( ! is_dir( $child_path ) ) {
				continue;
			}

			$summary = $this->directorySummary( $child_path, $label . ':' . $child );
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
			function ( $a, $b ) {
				return $b['size_bytes'] <=> $a['size_bytes'];
			}
		);

		return array_slice( $items, 0, 25 );
	}

	/**
	 * @return array<string,array<string,mixed>>
	 */
	private function extensionReport(): array {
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
		$report     = array();

		foreach ( $extensions as $extension ) {
			$report[ $extension ] = array(
				'loaded'  => extension_loaded( $extension ),
				'version' => extension_loaded( $extension ) ? phpversion( $extension ) : null,
			);
		}

		return $report;
	}

	/** @return string|null */
	private function curlVersion(): ?string {
		if ( ! function_exists( 'curl_version' ) ) {
			return null;
		}

		$version = curl_version();
		return is_array( $version ) && isset( $version['version'] ) ? $version['version'] : null;
	}

	private function countUsersTotal(): int {
		$count = count_users( 'time', get_current_blog_id() );
		return (int) $count['total_users'];
	}

	/**
	 * @return array<string,int>
	 */
	private function userCountsByRole(): array {
		$count = count_users( 'time', get_current_blog_id() );
		$roles = $count['avail_roles'];
		ksort( $roles );
		return $roles;
	}

	private function uploadsUrl(): string {
		$uploads = wp_upload_dir( null, false );
		return $uploads['baseurl'];
	}

	/**
	 * @return array<int,array<string,string>>
	 */
	private function muPlugins(): array {
		if ( ! function_exists( 'get_mu_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$plugins = get_mu_plugins();
		$items   = array();
		foreach ( $plugins as $plugin_file => $plugin_data ) {
			$items[] = array(
				'file'    => $plugin_file,
				'name'    => isset( $plugin_data['Name'] ) ? $plugin_data['Name'] : '',
				'version' => isset( $plugin_data['Version'] ) ? $plugin_data['Version'] : '',
			);
		}

		return $items;
	}

	/**
	 * @return array<int,array<string,string>>
	 */
	private function dropins(): array {
		if ( ! function_exists( 'get_dropins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$dropins = get_dropins();
		$items   = array();
		foreach ( $dropins as $dropin_file => $dropin_data ) {
			$items[] = array(
				'file'        => $dropin_file,
				'name'        => isset( $dropin_data['Name'] ) ? $dropin_data['Name'] : '',
				'description' => isset( $dropin_data['Description'] ) ? wp_strip_all_tags( $dropin_data['Description'] ) : '',
			);
		}

		return $items;
	}

	/**
	 * @return array<string,array<string,int>>
	 */
	private function postCounts(): array {
		$post_types = get_post_types( array(), 'names' );
		$counts     = array();

		foreach ( $post_types as $post_type ) {
			$type_counts          = wp_count_posts( $post_type );
			$counts[ $post_type ] = array();
			foreach ( (array) $type_counts as $status => $count ) {
				$counts[ $post_type ][ $status ] = (int) $count;
			}
		}

		ksort( $counts );
		return $counts;
	}

	/**
	 * @return array<int,array<string,mixed>>
	 */
	private function postTypes(): array {
		$post_types = get_post_types( array( 'public' => true ), 'objects' );
		$items      = array();

		foreach ( $post_types as $name => $post_type ) {
			$items[] = array(
				'name'         => $name,
				'label'        => $post_type->label,
				'hierarchical' => (bool) $post_type->hierarchical,
				'has_archive'  => (bool) $post_type->has_archive,
				'rest_enabled' => (bool) $post_type->show_in_rest,
				'supports'     => $this->postTypeSupports( $name ),
				'taxonomies'   => get_object_taxonomies( $name ),
			);
		}

		return $items;
	}

	/**
	 * @return string[]
	 */
	private function postTypeSupports( string $post_type ): array {
		$supports = array( 'title', 'editor', 'author', 'thumbnail', 'excerpt', 'trackbacks', 'custom-fields', 'comments', 'revisions', 'page-attributes', 'post-formats' );
		$enabled  = array();

		foreach ( $supports as $support ) {
			if ( post_type_supports( $post_type, $support ) ) {
				$enabled[] = $support;
			}
		}

		return $enabled;
	}

	/**
	 * @return array<int,array<string,mixed>>
	 */
	private function taxonomies(): array {
		$taxonomies = get_taxonomies( array(), 'objects' );
		$items      = array();

		foreach ( $taxonomies as $name => $taxonomy ) {
			$count = wp_count_terms(
				array(
					'taxonomy'   => $name,
					'hide_empty' => false,
				)
			);
			if ( is_wp_error( $count ) ) {
				$this->addWarning( sprintf( 'Could not count terms for taxonomy %s.', $name ) );
				$count = null;
			}

			$items[] = array(
				'name'         => $name,
				'label'        => $taxonomy->label,
				'public'       => (bool) $taxonomy->public,
				'hierarchical' => (bool) $taxonomy->hierarchical,
				'rest_enabled' => (bool) $taxonomy->show_in_rest,
				'object_types' => $taxonomy->object_type,
				'term_count'   => is_null( $count ) ? null : (int) $count,
			);
		}

		return $items;
	}

	/**
	 * @return array<string,mixed>
	 */
	private function mediaSummary(): array {
		$counts  = wp_count_attachments();
		$total   = 0;
		$by_mime = array();

		foreach ( (array) $counts as $mime => $count ) {
			$by_mime[ $mime ] = (int) $count;
			$total           += (int) $count;
		}

		ksort( $by_mime );
		return array(
			'total_attachments' => $total,
			'by_mime_type'      => $by_mime,
		);
	}

	/**
	 * @return array<int,array<string,mixed>>
	 */
	private function menuSummary(): array {
		$menus = wp_get_nav_menus();
		$items = array();

		foreach ( $menus as $menu ) {
			$items[] = array(
				'name'       => $menu->name,
				'slug'       => $menu->slug,
				'term_id'    => (int) $menu->term_id,
				'item_count' => (int) $menu->count,
			);
		}

		return $items;
	}

	/**
	 * @return array<int,array<string,string>>
	 */
	private function sidebarSummary(): array {
		global $wp_registered_sidebars;

		$sidebars = array();
		foreach ( (array) $wp_registered_sidebars as $id => $sidebar ) {
			$sidebars[] = array(
				'id'   => $id,
				'name' => isset( $sidebar['name'] ) ? $sidebar['name'] : $id,
			);
		}

		return $sidebars;
	}

	/**
	 * Return a label => absolutePath map of custom-code directories to deep-scan.
	 *
	 * @return array<string,string>
	 */
	private function customCodeTargets(): array {
		$targets = array();

		// Active/child theme.
		$stylesheet_dir                    = get_stylesheet_directory();
		$template_dir                      = get_template_directory();
		$stylesheet                        = get_option( 'stylesheet', '' );
		$targets[ 'theme:' . $stylesheet ] = $stylesheet_dir;

		// Parent theme (when a child theme is active).
		if ( $stylesheet_dir !== $template_dir ) {
			$template                        = get_option( 'template', '' );
			$targets[ 'theme:' . $template ] = $template_dir;
		}

		// mu-plugins directory.
		if ( defined( 'WPMU_PLUGIN_DIR' ) && is_dir( WPMU_PLUGIN_DIR ) ) {
			$targets['mu-plugins'] = WPMU_PLUGIN_DIR;
		}

		// Active plugins whose provenance is not wp.org.
		$transient = get_site_transient( 'update_plugins' );
		$checked   = ( is_object( $transient ) && isset( $transient->checked ) ) ? (array) $transient->checked : array();

		$active_plugins = (array) get_option( 'active_plugins', array() );
		foreach ( $active_plugins as $plugin_file ) {
			$plugin_file = (string) $plugin_file;
			$dir         = dirname( $plugin_file );
			// Skip single-file plugins at the root of the plugins directory.
			if ( '.' === $dir ) {
				continue;
			}
			if ( \WordPressSniff\Report\Provenance::classify( $plugin_file, $checked ) === 'not_wp_org' ) {
				$plugin_dir      = WP_PLUGIN_DIR . '/' . $dir;
				$targets[ $dir ] = $plugin_dir;
			}
		}

		return $targets;
	}

	/**
	 * Run CodeMetrics over each custom-code target.
	 *
	 * @return array<string,mixed>
	 */
	private function codeMetrics(): array {
		$targets        = $this->customCodeTargets();
		$results        = array();
		$max_file_bytes = defined( 'WP_SNIFF_MAX_FILE_BYTES' ) ? (int) WP_SNIFF_MAX_FILE_BYTES : 65536;

		foreach ( $targets as $label => $path ) {
			$metrics = ( new \WordPressSniff\Report\CodeMetrics() )->analyzeTarget( $path );

			// Determine commercial flag from a bounded read of the target's main PHP file.
			$commercial = false;
			if ( is_dir( $path ) ) {
				// Try plugin main file (same basename as directory) or first .php found.
				$dir_name  = basename( $path );
				$main_file = $path . '/' . $dir_name . '.php';
				if ( ! is_file( $main_file ) ) {
					// Scan for the first PHP file in the directory (non-recursive).
					$php_files = glob( $path . '/*.php' );
					if ( is_array( $php_files ) && count( $php_files ) > 0 ) {
						$main_file = $php_files[0];
					} else {
						$main_file = '';
					}
				}
				if ( '' !== $main_file && is_readable( $main_file ) ) {
					$fh = fopen( $main_file, 'rb' );
					if ( false !== $fh ) {
						$snippet = (string) fread( $fh, $max_file_bytes );
						fclose( $fh );
						$commercial = \WordPressSniff\Report\Provenance::looksCommercial( $snippet );
					}
				}
			}

			$results[ $label ] = array_merge(
				$metrics,
				array(
					'commercial' => $commercial,
					'provenance' => 'not_wp_org',
				)
			);
		}

		return array(
			'surface_count' => count( $targets ),
			'targets'       => $results,
		);
	}

	/**
	 * Inspect code_metrics results and add unknowns entries as appropriate.
	 *
	 * @param array<string,mixed> $code_metrics Return value of codeMetrics().
	 */
	private function deriveUnknowns( array $code_metrics ): void {
		$targets = isset( $code_metrics['targets'] ) ? (array) $code_metrics['targets'] : array();

		foreach ( $targets as $label => $metrics ) {
			$label   = (string) $label;
			$metrics = (array) $metrics;

			if ( ! empty( $metrics['truncated'] ) ) {
				$this->addUnknown(
					'custom_code',
					'scan truncated for ' . $label,
					'custom-code coverage incomplete'
				);
			}

			$cred_count = isset( $metrics['external_coupling']['counts']['credential_assignment'] )
				? (int) $metrics['external_coupling']['counts']['credential_assignment']
				: 0;
			if ( $cred_count > 0 ) {
				$this->addUnknown(
					'integrations',
					'credential-shaped value in ' . $label,
					'external dependency configuration unknown'
				);
			}

			if ( ! empty( $metrics['commercial'] ) ) {
				$this->addUnknown(
					'plugins',
					'premium/commercial code in ' . $label,
					'license transferability unknown'
				);
			}
		}
	}

	/**
	 * Build the scoping section: frameworks, php_compat, acf, woocommerce, updates.
	 *
	 * ACF and WooCommerce symbols are invoked dynamically so PHPStan cannot resolve
	 * them (they are absent from the WP stubs), keeping `composer analyze` clean.
	 *
	 * @param array<string,mixed> $report
	 * @param bool                $check_updates Whether to force a wp.org update check.
	 * @return array<string,mixed>
	 */
	private function scoping( array $report, bool $check_updates ): array {
		$blob       = $this->activePluginsBlob( $report );
		$theme_name = isset( $report['themes']['active']['name'] ) ? (string) $report['themes']['active']['name'] : '';

		// ── Frameworks ────────────────────────────────────────────────────────────
		$frameworks = array(
			'builders'     => Scoping::detectBuilders( $blob, $theme_name ),
			'forms'        => Scoping::detectForms( $blob ),
			'multilingual' => Scoping::detectMultilingual( $blob ),
		);

		// ── PHP compat ────────────────────────────────────────────────────────────
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$all_plugins    = get_plugins();
		$active_plugins = (array) get_option( 'active_plugins', array() );
		$plugins_php    = array();
		foreach ( $all_plugins as $plugin_file => $plugin_data ) {
			if ( ! in_array( $plugin_file, $active_plugins, true ) ) {
				continue;
			}
			$plugins_php[] = array(
				'name'         => isset( $plugin_data['Name'] ) ? (string) $plugin_data['Name'] : '',
				'requires_php' => (string) ( isset( $plugin_data['RequiresPHP'] ) ? $plugin_data['RequiresPHP'] : '' ),
			);
		}
		$php_compat = array(
			'php_version'                 => PHP_VERSION,
			'php_is_eol'                  => Compat::phpIsEol( PHP_VERSION, '8.1' ),
			'plugins_requiring_newer_php' => Compat::pluginsRequiringNewerPhp( $plugins_php, PHP_VERSION ),
		);

		// ── ACF ───────────────────────────────────────────────────────────────────
		// acf_get_field_groups / acf_get_fields are not in WordPress stubs. PHPStan cannot
		// verify they exist, so we guard with function_exists and suppress only the
		// call_user_func callable-type check on those two specific lines.
		$acf        = null;
		$acf_groups = 'acf_get_field_groups';
		$acf_fields = 'acf_get_fields';
		if ( function_exists( $acf_groups ) ) {
			// @phpstan-ignore-next-line -- acf_get_field_groups absent from WP stubs; guarded by function_exists above
			$raw_groups = call_user_func( $acf_groups );
			$raw_groups = is_array( $raw_groups ) ? $raw_groups : array();
			$normalized = array();
			foreach ( $raw_groups as $g ) {
				// Extract post_types from location rules (best-effort: param === 'post_type').
				$post_types = array();
				if ( isset( $g['location'] ) && is_array( $g['location'] ) ) {
					foreach ( $g['location'] as $rule_group ) {
						if ( ! is_array( $rule_group ) ) {
							continue;
						}
						foreach ( $rule_group as $rule ) {
							if (
								isset( $rule['param'], $rule['value'] ) &&
								'post_type' === $rule['param'] &&
								is_string( $rule['value'] ) &&
								'' !== $rule['value']
							) {
								$post_types[] = $rule['value'];
							}
						}
					}
				}
				$post_types = array_values( array_unique( $post_types ) );

				// Fetch fields; suppress only the call_user_func type-check — acf_get_fields absent from stubs.
				$fields = array();
				if ( function_exists( $acf_fields ) ) {
					// @phpstan-ignore-next-line -- acf_get_fields absent from WP stubs; guarded by function_exists above
					$raw_fields = call_user_func( $acf_fields, $g );
					$fields     = is_array( $raw_fields ) ? $raw_fields : array();
				}

				$normalized[] = array(
					'title'      => isset( $g['title'] ) ? (string) $g['title'] : '',
					'fields'     => $fields,
					'post_types' => $post_types,
				);
			}
			$acf = AcfStructure::fromGroups( $normalized );
		}

		// ── WooCommerce ───────────────────────────────────────────────────────────
		// Dynamic calls prevent PHPStan from flagging WC-specific classes/functions.
		$woocommerce = null;
		if ( class_exists( 'WooCommerce' ) ) {
			// Product count: wp_count_posts is a core WP function (stubs know it).
			$product_counts = wp_count_posts( 'product' );
			$product_count  = isset( $product_counts->publish ) ? (int) $product_counts->publish : 0;

			// Order count: wp_count_posts for shop_order; HPOS may return 0 — acceptable heuristic.
			$order_counts = wp_count_posts( 'shop_order' );
			$order_count  = 0;
			foreach ( (array) $order_counts as $status_count ) {
				$order_count += (int) $status_count;
			}

			// Payment gateway names — WC() is not in WP stubs; suppress only the
			// call_user_func callable-type check on the one line that invokes it.
			$gateway_names = array();
			$wc_global     = 'WC';
			if ( function_exists( $wc_global ) ) {
				// @phpstan-ignore-next-line -- WC() absent from WP stubs; guarded by function_exists above
				$wc_instance = call_user_func( $wc_global );
				if ( is_object( $wc_instance ) && is_callable( array( $wc_instance, 'payment_gateways' ) ) ) {
					$pg_obj = $wc_instance->payment_gateways();
					if ( is_object( $pg_obj ) && is_callable( array( $pg_obj, 'get_available_payment_gateways' ) ) ) {
						$gateways = $pg_obj->get_available_payment_gateways();
						if ( is_array( $gateways ) ) {
							foreach ( $gateways as $gateway ) {
								if ( is_object( $gateway ) && isset( $gateway->title ) ) {
									$gateway_names[] = (string) $gateway->title;
								}
							}
						}
					}
				}
			}

			// Shipping zone names via dynamic call on WC_Shipping_Zones::get_zones().
			$zone_names     = array();
			$zones_callable = array( 'WC_Shipping_Zones', 'get_zones' );
			if ( is_callable( $zones_callable ) ) {
				$zones = call_user_func( $zones_callable ); // dynamic; PHPStan won't flag WC_Shipping_Zones
				if ( is_array( $zones ) ) {
					foreach ( $zones as $zone ) {
						if ( is_array( $zone ) && isset( $zone['zone_name'] ) ) {
							$zone_names[] = (string) $zone['zone_name'];
						}
					}
				}
			}

			$woocommerce = WooSummary::fromData( $product_count, $order_count, $gateway_names, $zone_names );
		}

		// ── Updates ───────────────────────────────────────────────────────────────
		if ( $check_updates ) {
			// Force a live wp.org update check when the caller opts in.
			$wp_update_fn = 'wp_update_plugins';
			if ( function_exists( $wp_update_fn ) ) {
				$wp_update_fn(); // dynamic call
			}
		}
		$t         = get_site_transient( 'update_plugins' );
		$available = is_object( $t ) && isset( $t->response ) ? count( (array) $t->response ) : 0;
		$updates   = array(
			'checked'         => (bool) $check_updates,
			'available_count' => (int) $available,
		);

		return array(
			'frameworks'  => $frameworks,
			'php_compat'  => $php_compat,
			'acf'         => $acf,
			'woocommerce' => $woocommerce,
			'updates'     => $updates,
		);
	}

	/**
	 * Build a lowercased space-separated blob of active plugin names and file keys.
	 * Used by migrationFlags() and scoping() to do substring detection.
	 *
	 * @param array<string,mixed> $report
	 */
	private function activePluginsBlob( array $report ): string {
		$active_plugin_names = array_map(
			function ( $plugin ) {
				return strtolower( $plugin['name'] . ' ' . $plugin['file'] );
			},
			isset( $report['plugins']['active'] ) ? $report['plugins']['active'] : array()
		);
		return implode( ' ', $active_plugin_names );
	}

	/**
	 * @param array<string,mixed> $report
	 * @return array<string,bool>
	 */
	private function migrationFlags( array $report ): array {
		$active_plugins_blob = $this->activePluginsBlob( $report );

		$db_size      = isset( $report['database']['estimated_size_bytes'] ) ? (int) $report['database']['estimated_size_bytes'] : 0;
		$uploads_size = isset( $report['filesystem']['uploads']['summary']['size_bytes'] ) ? (int) $report['filesystem']['uploads']['summary']['size_bytes'] : 0;
		$media_count  = isset( $report['content']['media']['total_attachments'] ) ? (int) $report['content']['media']['total_attachments'] : 0;

		return array(
			'object_cache_dropin'    => ( defined( 'WP_CACHE' ) && WP_CACHE ) || $this->dropinPresent( $report, 'object-cache.php' ),
			'advanced_cache_dropin'  => $this->dropinPresent( $report, 'advanced-cache.php' ),
			'woocommerce_active'     => false !== strpos( $active_plugins_blob, 'woocommerce' ),
			'elementor_active'       => false !== strpos( $active_plugins_blob, 'elementor' ),
			'divi_detected'          => false !== strpos( strtolower( $report['themes']['active']['name'] ), 'divi' ) || false !== strpos( $active_plugins_blob, 'divi' ),
			'wpbakery_active'        => false !== strpos( $active_plugins_blob, 'wpbakery' ) || false !== strpos( $active_plugins_blob, 'js_composer' ),
			'acf_active'             => false !== strpos( $active_plugins_blob, 'advanced custom fields' ) || false !== strpos( $active_plugins_blob, 'acf' ),
			'wpml_active'            => false !== strpos( $active_plugins_blob, 'wpml' ) || false !== strpos( $active_plugins_blob, 'sitepress' ),
			'large_database'         => $db_size >= 1024 * 1024 * 1024,
			'large_uploads'          => $uploads_size >= 5 * 1024 * 1024 * 1024,
			'large_media_library'    => $media_count >= 10000,
			'uploads_scan_truncated' => ! empty( $report['filesystem']['uploads']['summary']['truncated'] ),
			'plugin_scan_truncated'  => ! empty( $report['filesystem']['plugin_directory_summary']['truncated'] ),
		);
	}

	/**
	 * @param array<string,mixed> $report
	 */
	private function dropinPresent( array $report, string $file ): bool {
		foreach ( (array) $report['plugins']['dropins'] as $dropin ) {
			if ( isset( $dropin['file'] ) && $dropin['file'] === $file ) {
				return true;
			}
		}

		return false;
	}
}
