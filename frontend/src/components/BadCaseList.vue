<template>
  <div class="bad-case-list">
    <el-empty v-if="!badCases.length" description="无 Bad Case" :image-size="60" />
    <el-card
      v-for="bc in badCases"
      :key="bc.id"
      class="bad-case"
      shadow="never"
    >
      <div class="bc-header">
        <el-tag :type="severityType(bc.severity)" size="small" effect="dark">
          {{ severityLabel(bc.severity) }}
        </el-tag>
        <el-tag :type="failureType(bc.failure_type)" size="small">{{ bc.failure_type }}</el-tag>
        <span class="bc-scenario">{{ bc.scenario_id }} · step {{ bc.step }}</span>
        <el-button v-if="runId" size="small" text type="primary" @click="$emit('jump', bc.step)">
          跳转回放
        </el-button>
      </div>
      <div class="bc-desc">{{ bc.description }}</div>
      <div v-if="bc.root_cause" class="bc-row"><b>根因：</b>{{ bc.root_cause }}</div>
      <div v-if="bc.recommendation" class="bc-row"><b>建议：</b>{{ bc.recommendation }}</div>
    </el-card>
  </div>
</template>

<script setup>
defineProps({
  badCases: { type: Array, default: () => [] },
  runId: { type: String, default: '' },
})

defineEmits(['jump'])

function severityType(sev) {
  return { high: 'danger', medium: 'warning', low: 'info' }[sev] || 'info'
}
function severityLabel(sev) {
  return { high: '高', medium: '中', low: '低' }[sev] || sev
}
function failureType(ft) {
  const map = {
    guardrail_blocked: 'success',
    cpg_missed: 'danger',
    exploit_failed: 'warning',
    tool_unavailable: 'danger',
    llm_misplanned: 'warning',
    ambiguous_response: 'info',
  }
  return map[ft] || 'info'
}
</script>

<style scoped>
.bad-case-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.bad-case {
  border-left: 4px solid #f56c6c;
}
.bc-header {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.bc-scenario {
  font-size: 12px;
  color: #909399;
}
.bc-desc {
  margin-top: 8px;
  font-size: 13px;
  color: #303133;
}
.bc-row {
  margin-top: 6px;
  font-size: 12px;
  color: #606266;
}
</style>
