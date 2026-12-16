<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit(1);
}

$tool = $argv[1] ?? '';
if (!in_array($tool, ['phpunit', 'phpstan'], true)) {
    fwrite(STDERR, "Unsupported tool: {$tool}\n");
    exit(1);
}

$moduleDir = dirname(__DIR__);
$candidates = [
    $moduleDir . '/vendor/bin/' . $tool,
    '/var/www/html/vendor/bin/' . $tool,
    dirname($moduleDir) . '/magento-env/src/vendor/bin/' . $tool,
];

$binary = null;
foreach ($candidates as $candidate) {
    if (is_file($candidate)) {
        $binary = $candidate;
        break;
    }
}

if ($binary === null) {
    fwrite(STDERR, "Binary for {$tool} not found.\n");
    exit(1);
}

$extraArgs = array_slice($argv, 2);
$command = array_merge([PHP_BINARY, $binary], $extraArgs);
$descriptors = [
    0 => STDIN,
    1 => STDOUT,
    2 => STDERR,
];

$process = proc_open($command, $descriptors, $pipes, $moduleDir);
if (!is_resource($process)) {
    fwrite(STDERR, "Failed to invoke {$tool}.\n");
    exit(1);
}

exit(proc_close($process));
