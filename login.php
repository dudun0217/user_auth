<?php
require_once 'utils.php';

$errors = [];

// 检查是否已登录
if (isLoggedIn()) {
    header('Location: dashboard.php');
    exit;
}

// 处理登录提交
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // 验证CSRF令牌
    if (!validateCSRFToken('login', $_POST['csrf_token'])) {
        $errors[] = '请求验证失败，请刷新页面重试';
    } else {
        // 收集输入
        $loginId = sanitizeInput($_POST['login_id']); // 支持用户名/邮箱登录
        $password = $_POST['password'];
        
        // 验证输入不为空
        if (empty($loginId) || empty($password)) {
            $errors[] = '请输入账号和密码';
        } else {
            $db = getDB();
            
            // 查询用户（支持用户名/邮箱）
            $stmt = $db->prepare("SELECT id, username, password FROM users WHERE username = :login_id OR email = :login_id AND is_active = 1");
            $stmt->bindParam(':login_id', $loginId, PDO::PARAM_STR);
            $stmt->execute();
            $user = $stmt->fetch();
            
            // 验证密码
            if (!$user || !verifyPassword($password, $user['password'])) {
                $errors[] = '账号或密码错误';
                // 记录登录失败日志（可选）
                error_log("登录失败: 账号={$loginId}, IP={$_SERVER['REMOTE_ADDR']}");
            } else {
                // 登录成功，初始化会话
                initSession();
                session_regenerate_id(true); // 重新生成会话ID，防止会话固定攻击
                
                // 设置用户会话信息
                $_SESSION['user_id'] = $user['id'];
                $_SESSION['username'] = $user['username'];
                $_SESSION['user_token'] = generateUserToken($user['id']);
                $_SESSION['last_activity'] = time();
                
                // 记录登录日志
                logLogin($user['id']);
                
                // 跳转到首页
                header('Location: dashboard.php');
                exit;
            }
        }
    }
}

// 处理URL参数错误
if (isset($_GET['error'])) {
    switch ($_GET['error']) {
        case 'timeout':
            $errors[] = '会话已超时，请重新登录';
            break;
        case 'require_login':
            $errors[] = '请先登录';
            break;
        case 'logout':
            $errors[] = '已成功退出登录';
            break;
    }
}

// 生成CSRF令牌
$csrfToken = generateCSRFToken('login');
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <title>用户登录</title>
    <style>
        .error { color: red; }
        .form-group { margin: 10px 0; }
        label { display: inline-block; width: 100px; }
        input { padding: 5px; width: 300px; }
        button { padding: 8px 20px; background: #007bff; color: white; border: none; border-radius: 4px; }
    </style>
</head>
<body>
    <h1>用户登录</h1>
    <?php if (!empty($errors)): ?>
        <div class="error">
            <ul>
                <?php foreach ($errors as $error): ?>
                    <li><?php echo $error; ?></li>
                <?php endforeach; ?>
            </ul>
        </div>
    <?php endif; ?>
    
    <form method="POST" action="login.php">
        <input type="hidden" name="csrf_token" value="<?php echo $csrfToken; ?>">
        
        <div class="form-group">
            <label>账号：</label>
            <input type="text" name="login_id" required placeholder="用户名/邮箱">
        </div>
        
        <div class="form-group">
            <label>密码：</label>
            <input type="password" name="password" required>
        </div>
        
        <div class="form-group">
            <button type="submit">登录</button>
        </div>
    </form>
    <p>没有账号？<a href="register.php">立即注册</a></p>
</body>
</html>
