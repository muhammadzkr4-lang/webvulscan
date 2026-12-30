# WebVulScan Pro

A PHP/MySQL web security assessment platform built for authorized testing.

## Current modules
- First-run administrator creation with a 12-character minimum password.
- Login, registration, logout, password hashing, CSRF-protected forms and session ID rotation.
- Admin/user roles, account suspension and per-request account-status revalidation.
- Admin user-management dashboard and scan history.
- Scan authorization confirmation, target records and scan ownership checks.
- Same-origin crawler with a configurable URL cap.
- Passive baseline checks for HTTP security headers, cookie flags, server banner disclosure and basic availability.
- HTML report with print-to-PDF fallback; Dompdf is used when Composer dependencies are installed.
- Audit log and PHP syntax-check workflow.

## Safety and limitations
Only scan websites you own or have explicit written permission to assess. The current scanner is intentionally non-destructive. It does not perform exploit-based SQL injection, reflected/stored XSS, authentication bypass, IDOR exploitation, directory brute forcing, or redirect exploitation. Findings are observations, not proof of exploitability; no findings does not mean a site is secure.

The scanner blocks private/reserved IPv4 targets, pins resolved IPv4 addresses for requests, does not follow redirects, and only crawls same-host links. Do not deploy this publicly until a security review, HTTPS, rate limiting at the hosting layer, and production configuration are completed.

## Requirements
- PHP 8.1+ (recommended PHP 8.2+) with PDO MySQL, cURL, OpenSSL, DOM and mbstring
- MySQL 8+ or MariaDB 10.5+
- Apache with .htaccess support
- Composer (for Dompdf PDF generation)

## XAMPP installation
1. Copy the repository folder to `C:\xampp\htdocs\webvulscan`.
2. Start Apache and MySQL.
3. Open phpMyAdmin and import `database/schema.sql`. The script creates and selects the `webvulscan` database.
4. Copy `config/config.example.php` to `config/config.php`.
5. Edit `config/config.php`: set MySQL username/password and confirm the base_url.
6. Open `http://localhost/webvulscan/setup.php` and create the first administrator using a strong unique password.
7. Delete `setup.php` after the administrator is created.
8. Sign in at `http://localhost/webvulscan/login.php`.
9. Optional: run `composer install` in the project directory to enable PDF downloads.

## Important production work still required
- Background job queue and non-blocking scan execution.
- Rate limiting and scan quotas.
- Stronger DNS rebinding protections including IPv6 address handling.
- Verified TLS diagnostic handling.
- Email delivery configuration and notifications.
- Full security review and automated integration tests.
- Explicit target verification workflow beyond the user's authorization declaration.
