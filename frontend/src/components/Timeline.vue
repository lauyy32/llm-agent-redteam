<template>
  <div class="timeline">
    <div class="timeline-toolbar">
      <el-button size="small" :type="playing ? 'warning' : 'primary'" @click="togglePlay">
        {{ playing ? '暂停' : '播放' }}
      </el-button>
      <el-button size="small" @click="reset">重置</el-button>
      <el-slider
        class="timeline-slider"
        :model-value="currentIndex"
        :max="Math.max(steps.length - 1, 0)"
        :show-tooltip="false"
        @input="onSeek"
      />
      <span class="timeline-position">{{ currentIndex + 1 }} / {{ steps.length }}</span>
    </div>
    <div class="timeline-track">
      <div
        v-for="(step, idx) in steps"
        :key="step.id || idx"
        class="timeline-node"
        :class="{
          active: idx === currentIndex,
          tool: step.kind === 'tool_call',
          sink: step.kind === 'tool_call' && step.hit_sink,
        }"
        @click="$emit('select', idx)"
      >
        <span class="node-dot" />
        <span class="node-label">
          {{ step.kind === 'tool_call' ? step.tool_name : step.type }}
        </span>
        <span class="node-step">#{{ step.step }}</span>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, watch, onBeforeUnmount } from 'vue'

const props = defineProps({
  steps: { type: Array, default: () => [] },
  currentIndex: { type: Number, default: 0 },
})

const emit = defineEmits(['select'])

const playing = ref(false)
let timer = null

function togglePlay() {
  playing.value = !playing.value
  if (playing.value) start()
  else stop()
}

function start() {
  stop()
  timer = setInterval(() => {
    const next = props.currentIndex + 1
    if (next >= props.steps.length) {
      stop()
      playing.value = false
      return
    }
    emit('select', next)
  }, 1200)
}

function stop() {
  if (timer) {
    clearInterval(timer)
    timer = null
  }
}

function reset() {
  stop()
  playing.value = false
  emit('select', 0)
}

function onSeek(val) {
  stop()
  emit('select', Number(val))
}

watch(
  () => props.currentIndex,
  (val) => {
    if (val >= props.steps.length - 1 && playing.value) {
      stop()
      playing.value = false
    }
  }
)

onBeforeUnmount(stop)
</script>

<style scoped>
.timeline {
  background: #fff;
  border-radius: 8px;
  padding: 12px 16px;
  border: 1px solid #ebeef5;
}
.timeline-toolbar {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 10px;
}
.timeline-slider {
  flex: 1;
}
.timeline-position {
  font-size: 12px;
  color: #909399;
  white-space: nowrap;
}
.timeline-track {
  display: flex;
  gap: 8px;
  overflow-x: auto;
  padding: 8px 0;
}
.timeline-node {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 4px;
  min-width: 72px;
  padding: 8px 10px;
  border: 1px solid #e4e7ed;
  border-radius: 6px;
  cursor: pointer;
  background: #fafafa;
  transition: all 0.15s;
}
.timeline-node:hover {
  border-color: #409eff;
}
.timeline-node.active {
  border-color: #409eff;
  background: #ecf5ff;
}
.timeline-node.tool {
  border-style: dashed;
}
.timeline-node.sink {
  border-color: #f56c6c;
  background: #fef0f0;
}
.node-dot {
  width: 10px;
  height: 10px;
  border-radius: 50%;
  background: #c0c4cc;
}
.timeline-node.active .node-dot {
  background: #409eff;
}
.timeline-node.sink .node-dot {
  background: #f56c6c;
}
.node-label {
  font-size: 12px;
  color: #303133;
  max-width: 90px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.node-step {
  font-size: 11px;
  color: #909399;
}
</style>
