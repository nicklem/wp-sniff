<?php
namespace WordPressSniff;

final class Autoloader {

	/** @var string */
	private $prefix;
	/** @var string */
	private $base_dir;

	public function __construct( string $prefix, string $base_dir ) {
		$this->prefix   = $prefix;
		$this->base_dir = rtrim( $base_dir, '/' ) . '/';
	}

	public function pathFor( string $class_name ): ?string {
		if ( 0 !== strpos( $class_name, $this->prefix ) ) {
			return null;
		}
		$relative = substr( $class_name, strlen( $this->prefix ) );
		return $this->base_dir . str_replace( '\\', '/', $relative ) . '.php';
	}

	public function register(): void {
		spl_autoload_register(
			function ( string $class_name ): void {
				$path = $this->pathFor( $class_name );
				if ( null !== $path && is_file( $path ) ) {
					require $path;
				}
			}
		);
	}
}
