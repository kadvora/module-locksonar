<?php
declare(strict_types=1);

$moduleDir = dirname(__DIR__);

$autoloadCandidates = [
    $moduleDir . '/vendor/autoload.php',
    '/var/www/html/vendor/autoload.php',
    dirname($moduleDir) . '/magento-env/src/vendor/autoload.php',
];

foreach ($autoloadCandidates as $autoloadFile) {
    if (is_file($autoloadFile)) {
        require_once $autoloadFile;
        break;
    }
}

spl_autoload_register(static function (string $class) use ($moduleDir): void {
    $prefix = 'Kadvora\\LockSonar\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $relative = substr($class, strlen($prefix));
    $file = $moduleDir . DIRECTORY_SEPARATOR . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});
