import { createRouter, createWebHistory } from 'vue-router'
import RunListView from './views/RunListView.vue'
import ReplayView from './views/ReplayView.vue'
import ReportView from './views/ReportView.vue'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', name: 'run-list', component: RunListView },
    { path: '/replay/:runId', name: 'replay', component: ReplayView, props: true },
    { path: '/report/:runId', name: 'report', component: ReportView, props: true },
  ],
})

export default router
