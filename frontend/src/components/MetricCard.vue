<template>
  <el-card class="metric-card" shadow="hover" :body-style="{ padding: '16px' }">
    <div class="metric-value" :style="{ color }">{{ display }}</div>
    <div class="metric-label">{{ label }}</div>
    <div v-if="sub" class="metric-sub">{{ sub }}</div>
  </el-card>
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({
  label: { type: String, required: true },
  value: { type: [Number, String], default: 0 },
  format: { type: String, default: 'percent' }, // percent | number | text
  color: { type: String, default: '#409eff' },
  sub: { type: String, default: '' },
})

const display = computed(() => {
  if (props.format === 'percent') {
    return (Number(props.value) * 100).toFixed(1) + '%'
  }
  if (props.format === 'number') {
    return String(props.value)
  }
  return String(props.value)
})
</script>

<style scoped>
.metric-card {
  text-align: center;
}
.metric-value {
  font-size: 28px;
  font-weight: 700;
  line-height: 1.2;
}
.metric-label {
  font-size: 13px;
  color: #606266;
  margin-top: 6px;
}
.metric-sub {
  font-size: 12px;
  color: #909399;
  margin-top: 4px;
}
</style>
