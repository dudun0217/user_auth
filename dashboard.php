<?php
require_once 'config.php';
requireLogin(); // 强制登录验证
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <title>用户中心</title>
</head>
<body>
    <h1>欢迎回来，<?php echo htmlspecialchars($_SESSION['username']); ?>！</h1>
    <p>这是您的个人中心页面</p>
    <p><a href="logout.php">退出登录</a></p>
</body>
</html>
