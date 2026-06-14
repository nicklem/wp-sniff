<?php
namespace SiteSurvey\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiteSurvey\Autoloader;

final class AutoloaderTest extends TestCase
{
    public function test_maps_namespace_to_src_path(): void
    {
        $loader = new Autoloader('SiteSurvey\\', '/var/plugin/src/');
        self::assertSame(
            '/var/plugin/src/Report/Collector.php',
            $loader->pathFor('SiteSurvey\\Report\\Collector')
        );
    }

    public function test_returns_null_for_foreign_namespace(): void
    {
        $loader = new Autoloader('SiteSurvey\\', '/var/plugin/src/');
        self::assertNull($loader->pathFor('Acme\\Thing'));
    }
}
