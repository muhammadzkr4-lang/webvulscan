<?php
require __DIR__.'/includes/bootstrap.php';require_admin();
$rows=$pdo->query('SELECT a.*,u.name,u.email FROM audit_logs a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 250')->fetchAll();
page_header('Audit activity');?>
<div class="panel"><p class="muted">Recent authentication, account-management and scan events.</p><div class="table-wrap"><table><thead><tr><th>Time</th><th>User</th><th>Action</th><th>Details</th><th>IP</th></tr></thead><tbody><?php foreach($rows as $x):?><tr><td><?=e($x['created_at'])?></td><td><?=e($x['name']??'System')?> <span class="muted"><?=e($x['email']??'')?></span></td><td><?=e($x['action'])?></td><td><?=e($x['details']??'')?></td><td><?=e($x['ip_address']??'')?></td></tr><?php endforeach;?></tbody></table></div></div><?php page_footer(); ?>
