<?php
namespace WordPressSniff\Tests\Unit\Report;

use PHPUnit\Framework\TestCase;
use WordPressSniff\Report\Scoping;

final class ScopingTest extends TestCase
{
	public function test_detects_page_builders_from_blob_and_theme(): void
	{
		$builders = Scoping::detectBuilders('elementor/elementor.php elementor pro', 'Hello Elementor');
		self::assertContains('elementor', $builders);

		$builders = Scoping::detectBuilders('js_composer/js_composer.php wpbakery page builder', 'Twenty Twenty');
		self::assertContains('wpbakery', $builders);

		$builders = Scoping::detectBuilders('', 'Divi');
		self::assertContains('divi', $builders);

		self::assertSame(array(), Scoping::detectBuilders('akismet/akismet.php akismet', 'Twenty Twenty'));
	}

	public function test_detects_forms(): void
	{
		self::assertContains('contact_form_7', Scoping::detectForms('contact-form-7/wp-contact-form-7.php contact form 7'));
		self::assertContains('gravity_forms', Scoping::detectForms('gravityforms/gravityforms.php gravity forms'));
		self::assertContains('wpforms', Scoping::detectForms('wpforms-lite/wpforms.php wpforms'));
		self::assertSame(array(), Scoping::detectForms('akismet/akismet.php'));
	}

	public function test_detects_multilingual(): void
	{
		self::assertSame('wpml', Scoping::detectMultilingual('sitepress-multilingual-cms/sitepress.php wpml'));
		self::assertSame('polylang', Scoping::detectMultilingual('polylang/polylang.php polylang'));
		self::assertNull(Scoping::detectMultilingual('akismet/akismet.php'));
	}
}
