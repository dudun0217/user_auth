<?php
/**
 * 数据库配置 & 全局常量
 */
error_reporting(E_ALL);
ini_set('display_errors', 0); // 生产环境关闭错误显示
ini_set('log_errors', 1);
ini_set('error_log', __DIR__ . '/error.log');

// 数据库配置
define('DB_HOST', 'localhost');
define('DB_USER', 'root');
define('DB_PASS', 'your_password'); // 替换为实际密码
define('DB_NAME', 'user_auth');

// 会话配置
define('SESSION_TIMEOUT', 3600); // 会话超时时间（秒）
define('SESSION_COOKIE_SECURE', false); // HTTPS环境下设为true
define('SESSION_COOKIE_HTTPONLY', true); // 防止JS访问Cookie
define('SESSION_COOKIE_SAMESITE', 'Lax'); // 防止CSRF

// 密码哈希配置
define('PASSWORD_ALGO', PASSWORD_DEFAULT);
define('PASSWORD_COST', 12); // 哈希计算强度

// 初始化数据库连接
function getDB() {
    static $db;
    if ($db === null) {
        try {
            $db = new PDO(
                "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=utf8mb4",
                DB_USER,
                DB_PASS,
                [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_EMULATE_PREPARES => false // 禁用模拟预处理，防止SQL注入
                ]
            );
        } catch (PDOException $e) {
            error_log("数据库连接失败: " . $e->getMessage());
            die("系统维护中，请稍后再试");
        }
    }
    return $db;
}

// 初始化会话
function initSession() {
    if (session_status() === PHP_SESSION_NONE) {
        session_set_cookie_params([
            'lifetime' => SESSION_TIMEOUT,
            'path' => '/',
            'domain' => '', // 生产环境填写域名
            'secure' => SESSION_COOKIE_SECURE,
            'httponly' => SESSION_COOKIE_HTTPONLY,
            'samesite' => SESSION_COOKIE_SAMESITE
        ]);
        session_name('USER_AUTH_SESSION'); // 自定义会话名，避免默认PHPSESSID
        session_start();
        
        // 检查会话超时
        if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity'] > SESSION_TIMEOUT)) {
            session_unset();
            session_destroy();
            header('Location: login.php?error=timeout');
            exit;
        }
        $_SESSION['last_activity'] = time(); // 更新最后活动时间
    }
}

// 验证用户是否已登录
function isLoggedIn() {
    initSession();
    return isset($_SESSION['user_id']) && isset($_SESSION['user_token']) 
        && $_SESSION['user_token'] === generateUserToken($_SESSION['user_id']);
}

// 生成用户令牌（防止会话固定攻击）
function generateUserToken($userId) {
    return hash('sha256', $userId . $_SERVER['HTTP_USER_AGENT'] . file_get_contents('/etc/machine-id'));
}

// 强制登录验证
function requireLogin() {
    if (!isLoggedIn()) {
        header('Location: login.php?error=require_login');
        exit;
    }
}
