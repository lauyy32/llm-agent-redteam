<template>
  <el-container class="app-shell">
    <el-header class="app-header">
      <div class="brand">
        <span class="brand-logo">🛡</span>
        <span class="brand-name">llm-agent-redteam</span>
        <el-tag size="small" type="warning" effect="dark">仅限授权目标</el-tag>
      </div>
      <nav class="nav">
        <router-link to="/">评测列表</router-link>
      </nav>
    </el-header>
    <el-main class="app-main">
      <router-view />
    </el-main>
  </el-container>
</template>

<script setup>
// 根组件：路由出口（T05 挂路由）
</script>

<style>
* {
  box-sizing: border-box;
}
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC',
    'Microsoft YaHei', sans-serif;
  background: #f5f7fa;
  color: #303133;
}
.app-shell {
  min-height: 100vh;
}
.app-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  background: #1f2d3d;
  color: #fff;
  box-shadow: 0 1px 4px rgba(0, 0, 0, 0.2);
}
.brand {
  display: flex;
  align-items: center;
  gap: 8px;
  font-weight: 600;
}
.brand-logo {
  font-size: 20px;
}
.brand-name {
  font-size: 16px;
  letter-spacing: 0.5px;
}
.nav a {
  color: rgba(255, 255, 255, 0.85);
  text-decoration: none;
  padding: 6px 12px;
  border-radius: 4px;
}
.nav a:hover {
  background: rgba(255, 255, 255, 0.12);
  color: #fff;
}
.app-main {
  padding: 20px 24px;
}
</style>
