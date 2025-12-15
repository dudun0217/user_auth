<?php
require_once 'config.php';

/**
 * 输入验证与过滤
 */
function sanitizeInput($data) {
    $data = trim($data);
    $data = stripslashes($data);
    $data = htmlspecialchars($data, ENT_QUOTES, 'UTF-8');
    return $data;
}

/**
 * 验证邮箱格式
 */
function validateEmail($email) {
    return filter_var($email, FILTER_VALIDATE_EMAIL) !== false;
}

/**
 * 验证用户名（3-20位字母数字下划线）
 */
function validateUsername($username) {
    return preg_match('/^[a-zA-Z0-9_]{3,20}$/', $username) === 1;
}

/**
 * 验证密码强度（至少8位，包含大小写字母、数字、特殊字符）
 */
function validatePassword($password) {
    return preg_match('/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$/', $password) === 1;
}

/**
 * 生成CSRF令牌
 */
function generateCSRFToken($formName) {
    initSession();
    $token = bin2hex(random_bytes(32));
    $_SESSION['csrf_tokens'][$formName] = [
        'token' => $token,
        'expires' => time() + 3600
    ];
    return $token;
}

/**
 * 验证CSRF令牌
 */
function validateCSRFToken($formName, $token) {
    initSession();
    if (!isset($_SESSION['csrf_tokens'][$formName])) {
        return false;
    }
    $stored = $_SESSION['csrf_tokens'][$formName];
    if ($stored['expires'] < time() || $stored['token'] !== $token) {
        unset($_SESSION['csrf_tokens'][$formName]);
        return false;
    }
    unset($_SESSION['csrf_tokens'][$formName]); // 一次性使用，防止重放攻击
    return true;
}

/**
 * 密码哈希
 */
function hashPassword($password) {
    return password_hash($password, PASSWORD_ALGO, ['cost' => PASSWORD_COST]);
}

/**
 * 验证密码
 */
function verifyPassword($password, $hash) {
    return password_verify($password, $hash);
}

/**
 * 记录用户登录日志
 */
function logLogin($userId) {
    $db = getDB();
    $ip = $_SERVER['REMOTE_ADDR'];
    $userAgent = $_SERVER['HTTP_USER_AGENT'];
    $sessionId = session_id();
    $expiresAt = date('Y-m-d H:i:s', time() + SESSION_TIMEOUT);
    
    // 更新用户最后登录时间
    $stmt = $db->prepare("UPDATE users SET last_login_at = CURRENT_TIMESTAMP WHERE id = :user_id");
    $stmt->bindParam(':user_id', $userId, PDO::PARAM_INT);
    $stmt->execute();
    
    // 记录会话信息
    $stmt = $db->prepare("INSERT INTO user_sessions (user_id, session_id, ip_address, user_agent, expires_at) 
                          VALUES (:user_id, :session_id, :ip, :user_agent, :expires_at)");
    $stmt->bindParam(':user_id', $userId, PDO::PARAM_INT);
    $stmt->bindParam(':session_id', $sessionId, PDO::PARAM_STR);
    $stmt->bindParam(':ip', $ip, PDO::PARAM_STR);
    $stmt->bindParam(':user_agent', $userAgent, PDO::PARAM_STR);
    $stmt->bindParam(':expires_at', $expiresAt, PDO::PARAM_STR);
    $stmt->execute();
}

/**
 * 清理过期会话
 */
function cleanExpiredSessions() {
    $db = getDB();
    $stmt = $db->prepare("DELETE FROM user_sessions WHERE expires_at < CURRENT_TIMESTAMP");
    $stmt->execute();
}

// 自动清理过期会话（每小时执行一次）
if (rand(1, 3600) === 1) {
    cleanExpiredSessions();
}
