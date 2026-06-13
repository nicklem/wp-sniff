<?php
namespace WordPressSniff\Tests\Unit\Report;

use PHPUnit\Framework\TestCase;
use WordPressSniff\Report\Compat;

final class CompatTest extends TestCase
{
	public function test_php_eol_flagged(): void
	{
		self::assertTrue(Compat::phpIsEol('7.4.33', '8.1'));
		self::assertFalse(Compat::phpIsEol('8.2.10', '8.1'));
	}

	public function test_plugins_requiring_newer_php(): void
	{
		$plugins = array(
			array('name' => 'A', 'requires_php' => '8.0'),
			array('name' => 'B', 'requires_php' => '7.2'),
			array('name' => 'C', 'requires_php' => ''),
		);
		$blocking = Compat::pluginsRequiringNewerPhp($plugins, '7.4.33');
		self::assertSame(array('A'), $blocking);
	}
}
