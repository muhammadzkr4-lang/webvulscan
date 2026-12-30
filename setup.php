<?php
require __DIR__.'/includes/bootstrap.php';
$count=(int)$pdo->query("SELECT COUNT(*) FROM users WHERE role='admin'")->fetchColumn();
$error='';
if ($_SERVER['REQUEST_METHOD']==='POST' && $count===0) {
 csrf_check();
 $name=trim($_POST['name']??'');$email=strtolower(trim($_POST['email']??''));$pass=(string)($_POST['password']??'');
 if ($name==='' || !filter_var($email,FILTER_VALIDATE_EMAIL) || strlen($pass)<12) $error='Enter a name, valid email and password of at least 12 characters.';
 else {
  $q=$pdo->prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'admin')");
  $q->execute([$name,$email,password_hash($pass,PASSWORD_DEFAULT)]);
  audit($pdo,(int)$pdo->lastInsertId(),'admin.initialized','First administrator created');
  header('Location: login.php?setup=done');exit;
 }
}
page_header('Initialize administrator');
?>
<div class="panel form"><h2>First-run setup</h2><?php if($count>0): ?><div class="alert">An administrator already exists. Setup is locked.</div><?php else: ?><p class="muted">Create the first administrator. Use a unique password with at least 12 characters. Delete setup.php after completing setup.</p><?php if($error): ?><div class="alert"><?=$error?></div><?php endif; ?><form method="post"><input type="hidden" name="csrf" value="<?=e(csrf_token())?>"><label>Administrator name</label><input name="name" required maxlength="120"><label>Email</label><input type="email" name="email" required><label>Password</label><input type="password" name="password" minlength="12" required><button class="btn">Create administrator</button></form><?php endif; ?></div>
<?php page_footer(); ?>
