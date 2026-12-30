# WebVulScan Pro

A PHP and MySQL website security assessment platform. This repository is being developed as a fresh application.

## Safety model

The initial scanner performs low-impact checks only: HTTPS/TLS certificate validation, HTTP security headers, cookie flags, server banner disclosure, robots.txt and sitemap discovery, and same-origin crawling. It does not send exploit payloads or attempt authentication bypass, stored/reflected XSS exploitation, SQL injection exploitation, or destructive tests.

Only assess systems you own or have explicit written permission to test. The scanner uses an explicit target-approval record, same-origin restrictions, private/reserved IP blocking, request limits and timeouts. Do not expose this application publicly until HTTPS, database credentials, mail settings, and server hardening are configured.

## Requirements

- PHP 8.1+ with PDO MySQL, cURL and OpenSSL extensions
- MySQL 8.0+ or MariaDB 10.5+
- Apache with mod_rewrite (or equivalent routing)
- Composer for optional PDF/email packages

## Local setup

1. Copy the project into your web root.
2. Create a MySQL database and import `database/schema.sql`.
3. Copy `config/config.example.php` to `config/config.php` and set database values. Never commit config/config.php.
4. Open `/setup.php` locally to create the first administrator. Delete or disable setup.php after setup.
5. Sign in at `/login.php`.

The first implementation is a foundation. Scan findings are limited to checks implemented in the scanner service and must not be treated as a penetration-test certification.
