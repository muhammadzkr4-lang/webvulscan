<?php
require __DIR__.'/includes/bootstrap.php';$u=current_user();if($u){header('Location: dashboard.php');exit;}
$error='';
if($_SERVER['REQUEST_METHOD']==='POST'){csrf_check();$name=trim($_POST['name']??'');$email=strtolower(trim($_POST['email']??''));$pass=(string)($_POST['password']??'');
 if($name===''||!filter_var($email,FILTER_VALIDATE_EMAIL)||strlen($pass)<12)$error='Enter a name, valid email and password of at least 12 characters.';
 else{try{$q=$pdo->prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'user')");$q->execute([$name,$email,password_hash($pass,PASSWORD_DEFAULT)]);audit($pdo,(int)$pdo->lastInsertId(),'auth.register');header('Location: login.php?registered=1');exit;}catch(PDOException $e){$error='That email address may already be registered.';}}
}
page_header('Create account');?>
<div class="auth"><div class="panel"><h2>Register</h2><?php if($error):?><div class="alert"><?=e($error)?></div><?php endif;?><form method="post"><input type="hidden" name="csrf" value="<?=e(csrf_token())?>"><label>Full name</label><input name="name" maxlength="120" required><label>Email</label><input type="email" name="email" required><label>Password (12+ characters)</label><input type="password" name="password" minlength="12" required><button class="btn">Create account</button></form><p><a href="login.php">Already registered? Sign in</a></p></div></div><?php page_footer(); ?>
