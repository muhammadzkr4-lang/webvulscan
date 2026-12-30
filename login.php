<?php
require __DIR__.'/includes/bootstrap.php';
if(current_user()){header('Location: dashboard.php');exit;}
$error='';
if($_SERVER['REQUEST_METHOD']==='POST'){
 csrf_check();$email=strtolower(trim($_POST['email']??''));$pass=(string)($_POST['password']??'');
 $s=$pdo->prepare("SELECT id,name,email,password_hash,role,status FROM users WHERE email=? LIMIT 1");$s->execute([$email]);$u=$s->fetch();
 if($u && $u['status']==='active' && password_verify($pass,$u['password_hash'])){
  session_regenerate_id(true);unset($u['password_hash']);$_SESSION['user']=$u;audit($pdo,(int)$u['id'],'auth.login');header('Location: dashboard.php');exit;
 } else {$error='Invalid login details or account is inactive.';}
}
page_header('Welcome back'); ?>
<div class="auth"><div class="panel"><p class="eyebrow">SECURE WORKSPACE</p><h2>Sign in</h2><?php if(isset($_GET['inactive'])):?><div class="alert">Your account is inactive. Contact the administrator.</div><?php endif;?><?php if(isset($_GET['registered'])):?><div class="alert success">Account created. Sign in below.</div><?php endif;?><?php if(isset($_GET['setup'])):?><div class="alert success">Administrator created. Sign in below.</div><?php endif;?><?php if($error):?><div class="alert"><?=e($error)?></div><?php endif;?><form method="post"><input type="hidden" name="csrf" value="<?=e(csrf_token())?>"><label>Email address</label><input type="email" name="email" required autocomplete="username"><label>Password</label><input type="password" name="password" required autocomplete="current-password"><button class="btn">Sign in</button></form><p class="hint">Need an account? <a href="register.php">Create one</a>.</p></div></div><?php page_footer(); ?>
