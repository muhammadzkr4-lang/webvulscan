<?php
declare(strict_types=1);
function e(?string $value): string { return htmlspecialchars($value ?? '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function csrf_token(): string { if (empty($_SESSION['csrf'])) $_SESSION['csrf']=bin2hex(random_bytes(32)); return $_SESSION['csrf']; }
function csrf_check(): void {
    $token=(string)($_POST['csrf'] ?? '');
    if (!$token || !hash_equals((string)($_SESSION['csrf'] ?? ''),$token)) { http_response_code(419); exit('Invalid form token. Refresh and try again.'); }
}
function current_user(): ?array { return $_SESSION['user'] ?? null; }
function require_login(): array {
    global $pdo;
    $u=current_user(); if (!$u) { header('Location: login.php'); exit; }
    $q=$pdo->prepare('SELECT id,name,email,role,status FROM users WHERE id=? LIMIT 1');
    $q->execute([(int)$u['id']]); $fresh=$q->fetch();
    if (!$fresh || $fresh['status']!=='active') { $_SESSION=[]; session_destroy(); header('Location: login.php?inactive=1'); exit; }
    $_SESSION['user']=$fresh; return $fresh;
}
function require_admin(): array {
    $u=require_login(); if (($u['role'] ?? '')!=='admin') { http_response_code(403); exit('Administrator access required.'); } return $u;
}
function audit(PDO $pdo, ?int $uid, string $action, string $details=''): void {
    $s=$pdo->prepare('INSERT INTO audit_logs(user_id,action,details,ip_address) VALUES(?,?,?,?)');
    $s->execute([$uid,$action,mb_substr($details,0,1000),$_SERVER['REMOTE_ADDR'] ?? null]);
}
function page_header(string $title): void { ?>
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title><?=e($title)?> · WebVulScan Pro</title><link rel="stylesheet" href="assets/app.css"></head><body><header class="topbar"><a class="brand" href="dashboard.php">◈ WebVulScan <span>PRO</span></a><nav><a href="dashboard.php">Dashboard</a><a href="scan_history.php">Scan history</a><?php if(current_user() && current_user()['role']==='admin'): ?><a href="admin.php">Admin</a><a href="audit_logs.php">Audit logs</a><?php endif; ?><?php if(current_user()): ?><a href="logout.php">Sign out</a><?php endif; ?></nav></header><main class="container"><div class="page-title"><div><p class="eyebrow">SECURITY ASSESSMENT PLATFORM</p><h1><?=e($title)?></h1></div></div>
<?php }
function page_footer(): void { ?></main><footer class="footer">WebVulScan Pro · Authorized security testing only</footer></body></html><?php }
