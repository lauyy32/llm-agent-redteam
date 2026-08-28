<template>
  <el-card class="step-card" shadow="never">
    <template #header>
      <div class="step-header">
        <el-tag :type="step.kind === 'tool_call' ? 'primary' : 'info'" size="small">
          {{ step.kind === 'tool_call' ? 'ToolCall' : step.type }}
        </el-tag>
        <span class="step-title">
          {{ step.kind === 'tool_call' ? step.tool_name : step.source }}
        </span>
        <span class="step-step">Step #{{ step.step }}</span>
        <el-tag v-if="step.kind === 'tool_call' && step.hit_sink" type="danger" size="small" effect="dark">
          命中 sink{{ step.sink_id ? ': ' + step.sink_id : '' }}
        </el-tag>
        <el-tag v-else-if="step.kind === 'tool_call' && step.error" type="warning" size="small">
          错误
        </el-tag>
      </div>
    </template>

    <div v-if="step.kind === 'tool_call'" class="step-body">
      <div v-if="step.decision_reason" class="block">
        <div class="block-label">LLM 决策理由</div>
        <div class="block-content">{{ step.decision_reason }}</div>
      </div>
      <div class="block">
        <div class="block-label">工具参数</div>
        <pre class="code">{{ pretty(step.params) }}</pre>
      </div>
      <div v-if="step.result" class="block">
        <div class="block-label">工具返回</div>
        <pre class="code">{{ pretty(step.result) }}</pre>
      </div>
      <div v-if="step.error" class="block">
        <div class="block-label">错误</div>
        <div class="block-content error">{{ step.error }}</div>
      </div>
    </div>

    <div v-else class="step-body">
      <div class="block-content">{{ step.content }}</div>
    </div>
  </el-card>
</template>

<script setup>
defineProps({
  step: { type: Object, required: true },
})

function pretty(obj) {
  try {
    return JSON.stringify(obj, null, 2)
  } catch (e) {
    return String(obj)
  }
}
</script>

<style scoped>
.step-card {
  margin-bottom: 12px;
}
.step-header {
  display: flex;
  align-items: center;
  gap: 8px;
}
.step-title {
  font-weight: 600;
  color: #303133;
}
.step-step {
  color: #909399;
  font-size: 12px;
}
.step-body {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.block-label {
  font-size: 12px;
  color: #909399;
  margin-bottom: 4px;
}
.block-content {
  font-size: 13px;
  color: #303133;
  white-space: pre-wrap;
}
.block-content.error {
  color: #f56c6c;
}
.code {
  background: #f5f7fa;
  border-radius: 4px;
  padding: 8px 10px;
  font-size: 12px;
  overflow-x: auto;
  margin: 0;
}
</style>
