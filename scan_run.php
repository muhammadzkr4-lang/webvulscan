<?php
require __DIR__.'/includes/bootstrap.php';require_once __DIR__.'/includes/scanner.php';$u=require_login();
$id=(int)($_GET['id']??$_POST['id']??0);$s=$pdo->prepare('SELECT s.*,t.target_url FROM scans s JOIN scan_targets t ON t.id=s.target_id WHERE s.id=?');$s->execute([$id]);$scan=$s->fetch();
if(!$scan || ($u['role']!=='admin' && (int)$scan['user_id']!==(int)$u['id'])){http_response_code(404);exit('Scan not found.');}
if($_SERVER['REQUEST_METHOD']==='POST'){
 csrf_check();
 if($scan['status']==='queued')run_passive_scan($pdo,$id,$scan['target_url'],$config);
 header('Location: scan_view.php?id='.$id);exit;
}
page_header('Run security assessment');?>
<div class="panel form"><h2>Confirm assessment</h2><p><strong>Target:</strong> <?=e($scan['target_url'])?></p><p class="muted">This will perform a limited, low-impact HTTP crawl and passive configuration checks. It does not exploit vulnerabilities. Make sure your authorization covers this assessment.</p><form method="post"><input type="hidden" name="csrf" value="<?=e(csrf_token())?>"><input type="hidden" name="id" value="<?=$id?>"><button class="btn">Start passive assessment</button> <a class="btn secondary" href="dashboard.php">Cancel</a></form></div>
<?php page_footer(); ?>
