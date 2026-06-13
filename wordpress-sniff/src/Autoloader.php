<?php
namespace WordPressSniff;

final class Autoloader
{
    /** @var string */
    private $prefix;
    /** @var string */
    private $baseDir;

    public function __construct(string $prefix, string $baseDir)
    {
        $this->prefix = $prefix;
        $this->baseDir = rtrim($baseDir, '/') . '/';
    }

    public function pathFor(string $class): ?string
    {
        if (strpos($class, $this->prefix) !== 0) {
            return null;
        }
        $relative = substr($class, strlen($this->prefix));
        return $this->baseDir . str_replace('\\', '/', $relative) . '.php';
    }

    public function register(): void
    {
        spl_autoload_register(function (string $class): void {
            $path = $this->pathFor($class);
            if ($path !== null && is_file($path)) {
                require $path;
            }
        });
    }
}
