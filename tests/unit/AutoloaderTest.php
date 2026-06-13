<?php
namespace WordPressSniff\Tests\Unit;

use PHPUnit\Framework\TestCase;
use WordPressSniff\Autoloader;

final class AutoloaderTest extends TestCase
{
    public function test_maps_namespace_to_src_path(): void
    {
        $loader = new Autoloader('WordPressSniff\\', '/var/plugin/src/');
        self::assertSame(
            '/var/plugin/src/Report/Collector.php',
            $loader->pathFor('WordPressSniff\\Report\\Collector')
        );
    }

    public function test_returns_null_for_foreign_namespace(): void
    {
        $loader = new Autoloader('WordPressSniff\\', '/var/plugin/src/');
        self::assertNull($loader->pathFor('Acme\\Thing'));
    }
}
