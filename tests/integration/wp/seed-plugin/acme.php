<?php
/**
 * Plugin Name: Acme Custom (survey seed)
 * Description: Not-on-wp.org custom plugin used only by the integration check —
 * exercises CodeMetrics provenance, external-coupling, and the no-value-leak guard.
 * Version: 1.0.0
 */

// Outbound HTTP + hardcoded endpoint (migration landmine).
wp_remote_get( 'https://api.acme.test/v1/orders' );

// Credential-shaped assignment — the value must NEVER appear in the report.
define( 'ACME_API_KEY', 'sk_live_DONOTLEAK_0001' );
