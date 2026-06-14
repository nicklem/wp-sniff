<?php
namespace SiteSurvey\Rest;

use SiteSurvey\Report\Collector;
use WP_REST_Request;
use WP_REST_Server;
use WP_Error;

final class RestController {

	public function register(): void {
		add_action( 'rest_api_init', array( $this, 'registerRoutes' ) );
	}

	public function registerRoutes(): void {
		register_rest_route(
			SITE_SURVEY_ROUTE_NAMESPACE,
			SITE_SURVEY_ROUTE,
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'report' ),
				'permission_callback' => array( $this, 'permission' ),
				'args'                => array(
					'token'         => array(
						'type'              => 'string',
						'required'          => true,
						'sanitize_callback' => 'sanitize_text_field',
					),
					'check_updates' => array(
						'type'              => 'boolean',
						'required'          => false,
						'default'           => false,
						'sanitize_callback' => 'rest_sanitize_boolean',
					),
				),
			)
		);
	}

	/**
	 * @param WP_REST_Request $request
	 * @return true|WP_Error
	 */
	public function permission( WP_REST_Request $request ) {
		$configured = (string) SITE_SURVEY_TOKEN;

		if ( '' === $configured || 'CHANGE_ME_BEFORE_UPLOAD' === $configured ) {
			return new WP_Error(
				'site_survey_token_not_configured',
				'Site Survey token is not configured.',
				array( 'status' => 403 )
			);
		}

		$provided = (string) $request->get_param( 'token' );

		if ( '' === $provided || ! hash_equals( $configured, $provided ) ) {
			return new WP_Error(
				'site_survey_forbidden',
				'Invalid Site Survey token.',
				array( 'status' => 403 )
			);
		}

		return true;
	}

	/**
	 * @param WP_REST_Request $request
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function report( WP_REST_Request $request ) {
		$check_updates = (bool) $request->get_param( 'check_updates' );
		$response      = rest_ensure_response( ( new Collector() )->collect( array( 'check_updates' => $check_updates ) ) );
		$response->header( 'Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0' );
		$response->header( 'Pragma', 'no-cache' );
		$response->header( 'X-Robots-Tag', 'noindex, nofollow, noarchive' );
		return $response;
	}
}
