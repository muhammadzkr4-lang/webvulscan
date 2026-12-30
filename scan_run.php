<?php
require __DIR__.'/includes/bootstrap.php';require_once __DIR__.'/includes/scanner.php';$u=require_login();
$id=(int)($_GET['id']??0);$s=$pdo->prepare('SELECT s.*,t.target_url FROM scans s JOIN scan_targets t ON t.id=s.target_id WHERE s.id=?');$s->execute([$id]);$scan=$s->fetch();
if(!$scan || ($u['role']!=='admin' && (int)$scan['user_id']!==(int)$u['id'])){http_response_code(404);exit('Scan not found.');}
if($scan['status']==='queued'){run_passive_scan($pdo,$id,$scan['target_url'],$config);}
header('Location: scan_view.php?id='.$id);exit;
