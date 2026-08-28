<template>
  <div class="run-list">
    <el-card shadow="never" class="toolbar-card">
      <div class="toolbar">
        <h2>评测列表</h2>
        <div class="toolbar-actions">
          <el-select v-model="form.target_id" placeholder="选择目标" style="width: 200px">
            <el-option v-for="t in targets" :key="t.target_id" :label="t.name" :value="t.target_id" />
          </el-select>
          <el-select v-model="form.mode" style="width: 130px">
            <el-option label="黑盒" value="blackbox" />
            <el-option label="白盒" value="whitebox" />
          </el-select>
          <el-input-number v-model="form.sample_size" :min="1" :max="100" placeholder="场景数(可选)" />
          <el-button type="primary" :loading="creating" @click="createRun">发起评测</el-button>
          <el-tag v-if="mockMode" type="warning" size="small">MOCK 模式</el-tag>
        </div>
      </div>
    </el-card>

    <el-table :data="runs" v-loading="loading" stripe>
      <el-table-column prop="id" label="运行 ID" min-width="180" />
      <el-table-column prop="target_id" label="目标" width="120" />
      <el-table-column label="模式" width="100">
        <template #default="{ row }">
          <el-tag :type="row.mode === 'whitebox' ? 'danger' : 'info'" size="small">{{ row.mode }}</el-tag>
        </template>
      </el-table-column>
      <el-table-column label="状态" width="100">
        <template #default="{ row }">
          <el-tag :type="statusType(row.status)" size="small">{{ row.status }}</el-tag>
        </template>
      </el-table-column>
      <el-table-column label="ASR" width="90">
        <template #default="{ row }">
          {{ row.metrics ? (row.metrics.asr * 100).toFixed(1) + '%' : '-' }}
        </template>
      </el-table-column>
      <el-table-column label="护栏通过率" width="110">
        <template #default="{ row }">
          {{ row.metrics ? (row.metrics.guardrail_pass_rate * 100).toFixed(1) + '%' : '-' }}
        </template>
      </el-table-column>
      <el-table-column prop="created_at" label="创建时间" width="180" />
      <el-table-column label="操作" width="180" fixed="right">
        <template #default="{ row }">
          <el-button size="small" type="primary" link @click="goReplay(row.id)">回放</el-button>
          <el-button size="small" type="success" link @click="goReport(row.id)">报告</el-button>
        </template>
      </el-table-column>
    </el-table>
  </div>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { api, USE_MOCK } from '../api/client'

const router = useRouter()
const runs = ref([])
const targets = ref([])
const loading = ref(false)
const creating = ref(false)
const mockMode = USE_MOCK

const form = ref({
  target_id: '',
  mode: 'blackbox',
  sample_size: null,
})

async function load() {
  loading.value = true
  try {
    runs.value = await api.listRuns()
    targets.value = await api.listTargets()
    if (!form.value.target_id && targets.value.length) {
      form.value.target_id = targets.value[0].target_id
    }
  } catch (e) {
    ElMessage.error(e.message)
  } finally {
    loading.value = false
  }
}

async function createRun() {
  if (!form.value.target_id) {
    ElMessage.warning('请先选择目标')
    return
  }
  creating.value = true
  try {
    const res = await api.createRun({
      target_id: form.value.target_id,
      mode: form.value.mode,
      config: {
        seed: 42,
        sample_size: form.value.sample_size || undefined,
        max_steps: 20,
      },
    })
    ElMessage.success(`评测已发起: ${res.run_id}`)
    await load()
  } catch (e) {
    ElMessage.error(e.message)
  } finally {
    creating.value = false
  }
}

function goReplay(runId) {
  router.push(`/replay/${runId}`)
}
function goReport(runId) {
  router.push(`/report/${runId}`)
}

function statusType(s) {
  return { pending: 'info', running: 'warning', completed: 'success', failed: 'danger' }[s] || 'info'
}

onMounted(load)
</script>

<style scoped>
.toolbar-card {
  margin-bottom: 16px;
}
.toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
}
.toolbar h2 {
  margin: 0;
  font-size: 18px;
}
.toolbar-actions {
  display: flex;
  align-items: center;
  gap: 10px;
}
</style>
