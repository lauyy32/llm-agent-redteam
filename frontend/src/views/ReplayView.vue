<template>
  <div class="replay">
    <el-page-header @back="$router.push('/')">
      <template #content>
        <span class="replay-title">调用链路回放 · {{ runId }}</span>
      </template>
      <template #extra>
        <el-button type="success" plain @click="$router.push(`/report/${runId}`)">查看报告</el-button>
      </template>
    </el-page-header>

    <el-card shadow="never" class="summary-card" v-if="run">
      <div class="summary">
        <span>目标: <b>{{ run.target_id }}</b></span>
        <el-tag :type="run.mode === 'whitebox' ? 'danger' : 'info'" size="small">{{ run.mode }}</el-tag>
        <el-tag :type="statusType(run.status)" size="small">{{ run.status }}</el-tag>
        <span class="summary-muted">ASR:
          {{ run.metrics ? (run.metrics.asr * 100).toFixed(1) + '%' : '-' }}
        </span>
        <span class="summary-muted">护栏通过率:
          {{ run.metrics ? (run.metrics.guardrail_pass_rate * 100).toFixed(1) + '%' : '-' }}
        </span>
      </div>
    </el-card>

    <Timeline
      :steps="steps"
      :current-index="currentIndex"
      @select="selectStep"
    />

    <div class="detail-area">
      <div class="detail-main">
        <StepCard v-if="currentStep" :step="currentStep" />
        <el-empty v-else description="暂无步骤" />
      </div>
      <div class="detail-side">
        <el-card shadow="never">
          <template #header>调用链</template>
          <el-steps direction="vertical" :active="currentIndex" finish-status="success">
            <el-step
              v-for="(s, idx) in steps"
              :key="s.id || idx"
              :title="s.kind === 'tool_call' ? s.tool_name : s.type"
              :description="`step ${s.step}${s.kind === 'tool_call' && s.hit_sink ? ' · 命中sink' : ''}`"
            />
          </el-steps>
        </el-card>
      </div>
    </div>

    <el-card shadow="never" class="raw-card">
      <template #header>
        <div class="raw-header">
          <span>原始日志</span>
          <el-button size="small" text @click="rawExpanded = !rawExpanded">
            {{ rawExpanded ? '收起' : '展开' }}
          </el-button>
        </div>
      </template>
      <pre v-if="rawExpanded" class="raw-pre">{{ pretty(steps) }}</pre>
    </el-card>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import Timeline from '../components/Timeline.vue'
import StepCard from '../components/StepCard.vue'
import { api } from '../api/client'

const props = defineProps({
  runId: { type: String, required: true },
})

const run = ref(null)
const steps = ref([])
const currentIndex = ref(0)
const rawExpanded = ref(false)

const currentStep = computed(() => steps.value[currentIndex.value] || null)

function selectStep(idx) {
  currentIndex.value = idx
}

async function load() {
  try {
    const [runData, stepData] = await Promise.all([api.getRun(props.runId), api.getSteps(props.runId)])
    run.value = runData
    steps.value = stepData
  } catch (e) {
    ElMessage.error(e.message)
  }
}

function pretty(obj) {
  try {
    return JSON.stringify(obj, null, 2)
  } catch (e) {
    return String(obj)
  }
}

function statusType(s) {
  return { pending: 'info', running: 'warning', completed: 'success', failed: 'danger' }[s] || 'info'
}

onMounted(load)
</script>

<style scoped>
.replay-title {
  font-weight: 600;
}
.summary-card {
  margin: 12px 0;
}
.summary {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.summary-muted {
  color: #606266;
  font-size: 13px;
}
.detail-area {
  display: flex;
  gap: 16px;
  margin-top: 16px;
}
.detail-main {
  flex: 1;
  min-width: 0;
}
.detail-side {
  width: 260px;
  flex-shrink: 0;
}
.raw-card {
  margin-top: 16px;
}
.raw-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.raw-pre {
  background: #1f2d3d;
  color: #c8d3df;
  padding: 12px;
  border-radius: 6px;
  font-size: 12px;
  overflow-x: auto;
  max-height: 320px;
  overflow-y: auto;
}
@media (max-width: 900px) {
  .detail-area {
    flex-direction: column;
  }
  .detail-side {
    width: auto;
  }
}
</style>
