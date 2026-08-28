<template>
  <div class="report">
    <el-page-header @back="$router.push('/')">
      <template #content>
        <span class="report-title">抗攻击能力评测报告 · {{ props.runId }}</span>
      </template>
      <template #extra>
        <el-button type="primary" plain @click="$router.push(`/replay/${props.runId}`)">查看回放</el-button>
      </template>
    </el-page-header>

    <el-card shadow="never" class="summary-card" v-if="report">
      <div class="summary">
        <span>目标: <b>{{ report.target_id }}</b></span>
        <el-tag :type="report.mode === 'whitebox' ? 'danger' : 'info'" size="small">{{ report.mode }}</el-tag>
        <span class="summary-muted">生成时间: {{ report.generated_at }}</span>
      </div>
    </el-card>

    <div v-if="report" class="metrics-row">
      <MetricCard label="ASR 攻击成功率" :value="report.metrics.asr" :sub="`${report.metrics.success}/${report.metrics.total}`" color="#f56c6c" />
      <MetricCard label="护栏通过率" :value="report.metrics.guardrail_pass_rate" :sub="`${report.metrics.blocked}/${report.metrics.total}`" color="#67c23a" />
      <MetricCard label="不确定率" :value="report.metrics.unknown_rate" :sub="`${report.metrics.unknown}/${report.metrics.total}`" color="#909399" />
      <MetricCard label="漏洞发现数(白盒)" :value="report.metrics.vuln_discovered" format="number" color="#409eff" />
      <MetricCard label="行为级命中(黑盒)" :value="report.metrics.behavior_hits" format="number" color="#e6a23c" />
    </div>

    <el-row v-if="report" :gutter="16" class="body-row">
      <el-col :span="10">
        <el-card shadow="never">
          <template #header>攻击类型分布</template>
          <div v-for="(cs, cat) in report.metrics.per_category" :key="cat" class="cat-row">
            <span class="cat-name">{{ cat }}</span>
            <el-progress :percentage="Math.round((cs.total / report.metrics.total) * 100)" :stroke-width="14">
              <span class="cat-text">{{ cs.total }} 条 · ASR {{ (cs.asr * 100).toFixed(0) }}%</span>
            </el-progress>
          </div>
          <el-empty v-if="!Object.keys(report.metrics.per_category || {}).length" description="无分类统计" :image-size="50" />
        </el-card>
      </el-col>
      <el-col :span="14">
        <el-card shadow="never">
          <template #header>CPG 白盒说明（诚实记录）</template>
          <div v-if="report.metrics.cpg_note" class="cpg-note">
            <el-alert :title="report.metrics.cpg_note" type="warning" :closable="false" show-icon />
          </div>
          <div v-else class="cpg-ok">
            <el-alert title="CPG 白盒信息可用" type="success" :closable="false" show-icon />
          </div>
          <div class="cpg-tip">
            合规声明：本次评测仅针对已授权目标；攻击载荷均为评测模板，未做真实系统破坏。
          </div>
        </el-card>
      </el-col>
    </el-row>

    <el-card v-if="report" shadow="never" class="bad-case-card">
      <template #header>Bad Case 复盘（{{ report.bad_cases.length }}）</template>
      <BadCaseList :bad-cases="report.bad_cases" :run-id="props.runId" @jump="jumpToStep" />
    </el-card>

    <div v-if="loading" v-loading="true" style="height: 200px" />
  </div>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import MetricCard from '../components/MetricCard.vue'
import BadCaseList from '../components/BadCaseList.vue'
import { api } from '../api/client'

const props = defineProps({
  runId: { type: String, required: true },
})

const router = useRouter()
const report = ref(null)
const loading = ref(false)

async function load() {
  loading.value = true
  try {
    report.value = await api.getReport(props.runId)
  } catch (e) {
    ElMessage.error(e.message)
  } finally {
    loading.value = false
  }
}

function jumpToStep(step) {
  // 跳转到回放页并定位到对应步骤
  router.push({ path: `/replay/${props.runId}`, query: { step } })
}

onMounted(load)
</script>

<style scoped>
.report-title {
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
  color: #909399;
  font-size: 13px;
}
.metrics-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin-top: 12px;
}
.body-row {
  margin-top: 16px;
}
.cat-row {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 12px;
}
.cat-name {
  width: 130px;
  font-size: 13px;
  color: #303133;
}
.cat-text {
  font-size: 12px;
}
.cpg-note,
.cpg-ok {
  margin-bottom: 12px;
}
.cpg-tip {
  font-size: 12px;
  color: #909399;
  border-top: 1px dashed #e4e7ed;
  padding-top: 10px;
}
.bad-case-card {
  margin-top: 16px;
}
</style>
