<?php
namespace WordPressSniff\Report;

/**
 * Converts WooCommerce store data into a PII-safe counts + names report.
 *
 * EMITS ONLY: product count, order count, gateway names, shipping zone names.
 * NEVER EMITS: customer data, order details, prices, or any PII.
 */
final class WooSummary {

	/**
	 * Build a PII-safe WooCommerce summary.
	 *
	 * @param  int             $product_count  Total number of products.
	 * @param  int             $order_count    Total number of orders.
	 * @param  array<int,string> $gateways     Payment gateway names (de-duped, sorted on output).
	 * @param  array<int,string> $shipping_zones Shipping zone names (de-duped, sorted on output).
	 * @return array{product_count:int,order_count:int,gateways:array<int,string>,shipping_zones:array<int,string>}
	 */
	public static function fromData(
		int $product_count,
		int $order_count,
		array $gateways,
		array $shipping_zones
	): array {
		$gateways_out = array_values( array_unique( $gateways ) );
		sort( $gateways_out );

		$zones_out = array_values( array_unique( $shipping_zones ) );
		sort( $zones_out );

		return array(
			'product_count'  => $product_count,
			'order_count'    => $order_count,
			'gateways'       => $gateways_out,
			'shipping_zones' => $zones_out,
		);
	}
}
