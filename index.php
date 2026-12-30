<?php
require __DIR__.'/includes/bootstrap.php';
header('Location: '.(current_user()?'dashboard.php':'login.php'));
exit;
