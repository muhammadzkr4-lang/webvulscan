<?php
require __DIR__.'/includes/bootstrap.php';$u=require_login();$error='';
if($_SERVER['REQUEST_METHOD']==='POST'){
 csrf_check();$url=trim($_POST['target_url']??'');$approval=isset($_POST['authorized']);
 if(!$approval)$error='You must confirm that you own this website or have written permission to test it.';
 elseif(!filter_var($url,FILTER_VALIDATE_URL) || !in_array(strtolower((string)parse_url($url,PHP_URL_SCHEME)),['http','https'],true) || !parse_url($url,PHP_URL_HOST))$error='Enter a valid HTTP or HTTPS website URL.';
 else{
  $s=$pdo->prepare('INSERT INTO scan_targets(user_id,target_url,approved_at,approval_note) VALUES(?,?,NOW(),?)');$s->execute([$u['id'],$url,'User confirmed ownership or written authorization']);
  $targetId=(int)$pdo->lastInsertId();$s=$pdo->prepare("INSERT INTO scans(user_id,target_id,status) VALUES(?,?,'queued')");$s->execute([$u['id'],$targetId]);$scanId=(int)$pdo->lastInsertId();
  audit($pdo,(int)$u['id'],'scan.created',"Scan {$scanId} for {$url}");header('Location: scan_run.php?id='.$scanId);exit;
 }
}
page_header('New website assessment');?>
<div class="panel form"><h2>Target details</h2><p class="muted">The initial scanner runs low-impact configuration checks only. Do not enter a third-party website without explicit authorization.</p><?php if($error):?><div class="alert"><?=e($error)?></div><?php endif;?><form method="post"><input type="hidden" name="csrf" value="<?=e(csrf_token())?>"><label>Website URL</label><input type="url" name="target_url" placeholder="https://example.com" required><label style="display:flex;gap:10px;align-items:flex-start;font-weight:400"><input type="checkbox" name="authorized" value="1" required style="width:auto;margin-top:5px"> I own this website or have explicit written permission from its owner to perform this security assessment.</label><p><button class="btn">Create assessment</button></p></form></div>
<?php page_footer(); ?>
