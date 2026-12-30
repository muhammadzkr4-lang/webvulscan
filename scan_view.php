<?php
require __DIR__.'/includes/bootstrap.php';$u=require_login();$id=(int)($_GET['id']??0);
$s=$pdo->prepare('SELECT s.*,t.target_url FROM scans s JOIN scan_targets t ON t.id=s.target_id WHERE s.id=?');$s->execute([$id]);$scan=$s->fetch();
if(!$scan || ($u['role']!=='admin' && (int)$scan['user_id']!==(int)$u['id'])){http_response_code(404);exit('Scan not found.');}
$f=$pdo->prepare('SELECT * FROM findings WHERE scan_id=? ORDER BY FIELD(severity,"critical","high","medium","low","info"),id');$f->execute([$id]);$findings=$f->fetchAll();
page_header('Assessment results');?>
<div class="grid"><div class="stat"><strong><?=e((string)$scan['status'])?></strong><span>Scan status</span></div><div class="stat"><strong><?=$scan['urls_found']?></strong><span>URLs visited</span></div><div class="stat"><strong><?=$scan['findings_count']?></strong><span>Observations</span></div></div>
<div class="panel" style="margin-top:20px"><div class="page-title"><div><h2><?=e($scan['target_url'])?></h2><p class="muted">Created <?=e($scan['created_at'])?> · This is a passive baseline assessment, not a full penetration test.</p></div><a class="btn secondary" href="report.php?id=<?=$id?>">View report</a></div>
<?php if($scan['error_message']):?><div class="alert"><?=e($scan['error_message'])?></div><?php endif;?>
<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Finding</th><th>Category</th><th>Affected URL</th></tr></thead><tbody><?php foreach($findings as $x):?><tr><td><span class="pill"><?=e($x['severity'])?></span></td><td><strong><?=e($x['title'])?></strong><br><span class="muted"><?=e($x['description'])?></span><br><b>Recommendation:</b> <?=e($x['recommendation'])?></td><td><?=e($x['category'])?></td><td><?=e($x['affected_url'])?></td></tr><?php endforeach;?><?php if(!$findings):?><tr><td colspan="4" class="muted">No observations were recorded by the enabled checks.</td></tr><?php endif;?></tbody></table></div></div>
<?php page_footer(); ?>
