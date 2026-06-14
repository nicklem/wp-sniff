<?php
namespace WordPressSniff\Tests\Unit\Report;

use PHPUnit\Framework\TestCase;
use WordPressSniff\Report\WooSummary;

final class WooSummaryTest extends TestCase
{
	public function test_summary_counts_and_names_only(): void
	{
		$out = WooSummary::fromData(120, 3400, array('Stripe', 'PayPal'), array('Domestic', 'EU', 'Rest of World'));
		self::assertSame(120, $out['product_count']);
		self::assertSame(3400, $out['order_count']);
		self::assertSame(array('PayPal', 'Stripe'), $out['gateways']);       // sorted, de-duped
		self::assertContains('EU', $out['shipping_zones']);
		self::assertSame(3, count($out['shipping_zones']));
	}

	public function test_dedupes_and_sorts_names(): void
	{
		$out = WooSummary::fromData(0, 0, array('Stripe', 'Stripe', 'PayPal'), array());
		self::assertSame(array('PayPal', 'Stripe'), $out['gateways']);
		self::assertSame(array(), $out['shipping_zones']);
	}
}
