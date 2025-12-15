<?php
require_once 'config.php';
initSession();

// 清理会话数据
if (isset($_SESSION['user_id'])) {
    $db = getDB();
    $sessionId = session_id();
    // 删除当前会话记录
    $stmt = $db->prepare("DELETE FROM user_sessions WHERE session_id = :session_id");
    $stmt->bindParam(':session_id', $sessionId, PDO::PARAM_STR);
    $stmt->execute();
}

// 销毁会话
session_unset();
session_destroy();
setcookie(session_name(), '', time() - 3600, '/'); // 清除会话Cookie

// 跳转到登录页
header('Location: login.php?error=logout');
exit;
