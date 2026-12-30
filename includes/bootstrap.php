<?php
declare(strict_types=1);
$configFile = dirname(__DIR__) . '/config/config.php';
if (!is_file($configFile)) {
    http_response_code(503);
    exit('Configuration missing. Copy config/config.example.php to config/config.php and configure MySQL.');
}
$config = require $configFile;
date_default_timezone_set('Africa/Lagos');
session_name($config['app']['session_name'] ?? 'wvsp_session');
session_set_cookie_params(['httponly'=>true,'secure'=>!empty($_SERVER['HTTPS']),'samesite'=>'Lax','path'=>'/']);
if (session_status() !== PHP_SESSION_ACTIVE) session_start();
try {
    $db = $config['db'];
    $dsn = 'mysql:host='.$db['host'].';dbname='.$db['name'].';charset='.$db['charset'];
    $pdo = new PDO($dsn, $db['user'], $db['pass'], [
        PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES=>false
    ]);
} catch (Throwable $e) {
    http_response_code(503);
    error_log($e->getMessage());
    exit('Database connection failed. Check config/config.php.');
}
require_once __DIR__.'/functions.php';
