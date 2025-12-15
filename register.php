<?php
require_once 'utils.php';

$errors = [];
$success = false;

// 处理注册提交
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // 验证CSRF令牌
    if (!validateCSRFToken('register', $_POST['csrf_token'])) {
        $errors[] = '请求验证失败，请刷新页面重试';
    } else {
        // 收集并验证输入
        $username = sanitizeInput($_POST['username']);
        $email = sanitizeInput($_POST['email']);
        $password = $_POST['password'];
        $confirmPassword = $_POST['confirm_password'];
        
        // 验证用户名
        if (!validateUsername($username)) {
            $errors[] = '用户名必须是3-20位字母、数字或下划线';
        }
        
        // 验证邮箱
        if (!validateEmail($email)) {
            $errors[] = '邮箱格式不正确';
        }
        
        // 验证密码
        if (!validatePassword($password)) {
            $errors[] = '密码至少8位，需包含大小写字母、数字和特殊字符（@$!%*?&）';
        }
        
        // 验证密码确认
        if ($password !== $confirmPassword) {
            $errors[] = '两次输入的密码不一致';
        }
        
        // 无验证错误，检查数据库
        if (empty($errors)) {
            $db = getDB();
            
            // 检查用户名是否已存在
            $stmt = $db->prepare("SELECT id FROM users WHERE username = :username");
            $stmt->bindParam(':username', $username, PDO::PARAM_STR);
            $stmt->execute();
            if ($stmt->rowCount() > 0) {
                $errors[] = '用户名已被占用';
            }
            
            // 检查邮箱是否已存在
            $stmt = $db->prepare("SELECT id FROM users WHERE email = :email");
            $stmt->bindParam(':email', $email, PDO::PARAM_STR);
            $stmt->execute();
            if ($stmt->rowCount() > 0) {
                $errors[] = '邮箱已被注册';
            }
            
            // 插入新用户
            if (empty($errors)) {
                $passwordHash = hashPassword($password);
                $stmt = $db->prepare("INSERT INTO users (username, email, password) 
                                      VALUES (:username, :email, :password)");
                $stmt->bindParam(':username', $username, PDO::PARAM_STR);
                $stmt->bindParam(':email', $email, PDO::PARAM_STR);
                $stmt->bindParam(':password', $passwordHash, PDO::PARAM_STR);
                
                if ($stmt->execute()) {
                    $success = true;
                } else {
                    $errors[] = '注册失败，请稍后再试';
                }
            }
        }
    }
}

// 生成CSRF令牌
$csrfToken = generateCSRFToken('register');
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <title>用户注册</title>
    <style>
        .error { color: red; }
        .success { color: green; }
        .form-group { margin: 10px 0; }
        label { display: inline-block; width: 100px; }
        input { padding: 5px; width: 300px; }
        button { padding: 8px 20px; background: #007bff; color: white; border: none; border-radius: 4px; }
    </style>
</head>
<body>
    <h1>用户注册</h1>
    <?php if ($success): ?>
        <div class="success">注册成功！<a href="login.php">立即登录</a></div>
    <?php else: ?>
        <?php if (!empty($errors)): ?>
            <div class="error">
                <ul>
                    <?php foreach ($errors as $error): ?>
                        <li><?php echo $error; ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
        <?php endif; ?>
        
        <form method="POST" action="register.php">
            <input type="hidden" name="csrf_token" value="<?php echo $csrfToken; ?>">
            
            <div class="form-group">
                <label>用户名：</label>
                <input type="text" name="username" required value="<?php echo isset($_POST['username']) ? htmlspecialchars($_POST['username']) : ''; ?>">
            </div>
            
            <div class="form-group">
                <label>邮箱：</label>
                <input type="email" name="email" required value="<?php echo isset($_POST['email']) ? htmlspecialchars($_POST['email']) : ''; ?>">
            </div>
            
            <div class="form-group">
                <label>密码：</label>
                <input type="password" name="password" required>
            </div>
            
            <div class="form-group">
                <label>确认密码：</label>
                <input type="password" name="confirm_password" required>
            </div>
            
            <div class="form-group">
                <button type="submit">注册</button>
            </div>
        </form>
        <p>已有账号？<a href="login.php">立即登录</a></p>
    <?php endif; ?>
</body>
</html>
