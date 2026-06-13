<?php
namespace WordPressSniff\Tests\Unit\Report;

use PHPUnit\Framework\TestCase;
use WordPressSniff\Report\Provenance;

final class ProvenanceTest extends TestCase
{
	public function test_known_when_in_update_checked_list(): void
	{
		$checked = array('akismet/akismet.php' => '5.0');
		self::assertSame('wp_org', Provenance::classify('akismet/akismet.php', $checked));
		self::assertSame('not_wp_org', Provenance::classify('acme-custom/acme.php', $checked));
	}

	public function test_commercial_product_detected_from_markers(): void
	{
		self::assertTrue(Provenance::looksCommercial("// Powered by Freemius\n"));
		self::assertTrue(Provenance::looksCommercial('fs_dynamic_init( array() );'));
		self::assertTrue(Provenance::looksCommercial('edd_sl_license_check();'));
		self::assertFalse(Provenance::looksCommercial("<?php // plain bespoke code\n"));
	}
}
