<?php
require __DIR__.'/includes/bootstrap.php';$u=require_login();
if($u['role']==='admin')$q=$pdo->query('SELECT s.*,t.target_url,u.name owner FROM scans s JOIN scan_targets t ON t.id=s.target_id JOIN users u ON u.id=s.user_id ORDER BY s.id DESC LIMIT 200');
else{$q=$pdo->prepare('SELECT s.*,t.target_url FROM scans s JOIN scan_targets t ON t.id=s.target_id WHERE s.user_id=? ORDER BY s.id DESC LIMIT 200');$q->execute([$u['id']]);}
$rows=$q->fetchAll();page_header('Scan history');?>
<div class="panel"><div class="table-wrap"><table><thead><tr><th>Target</th><?php if($u['role']==='admin'):?><th>Owner</th><?php endif;?><th>Status</th><th>URLs</th><th>Findings</th><th>Created</th><th></th></tr></thead><tbody><?php foreach($rows as $x):?><tr><td><?=e($x['target_url'])?></td><?php if($u['role']==='admin'):?><td><?=e($x['owner'])?></td><?php endif;?><td><?=e($x['status'])?></td><td><?=$x['urls_found']?></td><td><?=$x['findings_count']?></td><td><?=e($x['created_at'])?></td><td><a href="scan_view.php?id=<?=$x['id']?>">Open</a></td></tr><?php endforeach;?></tbody></table></div></div><?php page_footer(); ?>
