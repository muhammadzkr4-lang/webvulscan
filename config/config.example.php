<?php
declare(strict_types=1);
/* Copy to config.php and replace the placeholders. Never commit config.php. */
return [
    'db' => [
        'host' => '127.0.0.1',
        'name' => 'webvulscan',
        'user' => 'root',
        'pass' => '',
        'charset' => 'utf8mb4',
    ],
    'app' => [
        'name' => 'WebVulScan Pro',
        'base_url' => 'http://localhost/webvulscan',
        'session_name' => 'wvsp_session',
        'scan_max_urls' => 40,
        'scan_timeout' => 8,
        'user_agent' => 'WebVulScanPro/1.0 (+authorized security assessment)',
    ],
];
