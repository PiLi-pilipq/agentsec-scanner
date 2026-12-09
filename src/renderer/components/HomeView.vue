<script setup lang="ts">
import { Bot, CheckCircle2, Cpu, Database, FolderCog, Globe, Layers, Network, Plus, ScanLine, ShieldAlert, Sparkles } from '@lucide/vue';
import { computed } from 'vue';
import type { ScanOptions, ScanResult, TargetSummary } from '../../shared/contracts';

const props = defineProps<{
  target: TargetSummary | undefined;
  targets: TargetSummary[];
  resultsByTarget: Readonly<Record<string, ScanResult>>;
  busy: boolean;
  options: {
    enableOsvSupplyChain: boolean;
    enableOllamaReview: boolean;
    includeSessionContext: boolean;
    probeLiveMcpState: boolean;
    includeInstalledExtensions: boolean;
  };
}>();

const emit = defineEmits<{
  scan: [];
  'scan-all': [];
  choose: [];
  'select-report': [targetId: string];
  'update-option': [key: keyof ScanOptions, value: boolean];
}>();

const engineLayers = [
  {
    layer: 'L1 · 配置与基线',
    title: '多智能体配置语义与 Rug-Pull 基线钉扎',
    detail: '原生解析 JSONC / TOML（Codex / Claude Code / OpenClaw / IDE 宿主），检测免审批、沙箱关闭与静默基线漂移。',
    icon: FolderCog,
    analyzers: '4 项分析器',
  },
  {
    layer: 'L1 · 扩展Skill与隐写',
    title: 'SkillSpector 隐形字符、最小权限与字节码',
    detail: '覆盖 Unicode Tag 隐写、Bidi 欺骗、同形字仿冒、权限声明与代码行为偏差、孤立 .pyc/.wasm 与污点数据流。',
    icon: Sparkles,
    analyzers: '7 项分析器',
  },
  {
    layer: 'L1 · MCP 与关联',
    title: 'MCP 工具投毒与 Snyk 毒性攻击链关联',
    detail: '识别动态未锁版本包、明文请求头/环境变量凭据、通配自动放行，并关联“外部不可信输入 + 免确认执行”组合链。',
    icon: Network,
    analyzers: '5 项分析器',
  },
  {
    layer: 'L2 · 签名深度插件',
    title: 'Ed25519 签名行为特征与有限跨文件追踪',
    detail: '随包独立子进程执行多条件 YARA 特征、Python/JS 有限跨模块污点追踪、SQLite 只读记忆检查与 ZIP/7z/RAR 头及嵌套条目审查（超限自动降级提示）。',
    icon: Database,
    analyzers: '5 项分析器',
  },
];

const formatLastScan = (value: string | undefined): string => value
  ? new Intl.DateTimeFormat('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }).format(new Date(value))
  : '尚未扫描';

const KIND_LABELS: Record<string, string> = {
  'OpenClaw Agent': 'OpenClaw 智能体',
  'Claude Desktop Agent': '桌面智能体',
  'Claude Code Agent': '编程智能体',
  'Cursor Agent': '编程智能体',
  'Generic Agent': '通用智能体',
  'Local Agent': '通用智能体',
};
const targetKindLabel = (kind: string): string => KIND_LABELS[kind] ?? kind;

const scannedLeaderboard = computed(() =>
  props.targets
    .map((t) => ({ target: t, result: props.resultsByTarget[t.id] }))
    .filter((entry): entry is { target: TargetSummary; result: ScanResult } => Boolean(entry.result))
    .sort((a, b) => (b.result.counts.high - a.result.counts.high) || (b.result.counts.total - a.result.counts.total))
    .slice(0, 6),
);
</script>

<template>
  <section class="home-view workbench-view">
    <header class="page-header">
      <div>
        <h1>安全扫描工作台</h1>
        <p>针对选中的本机智能体执行 23 项静态与深度插件分析，支持一键全机体检。</p>
      </div>
      <div class="page-actions">
        <button v-if="targets.length > 1" class="secondary-action" type="button" :disabled="busy" @click="emit('scan-all')">
          <Layers :size="16" />一键全机体检 ({{ targets.length }})
        </button>
        <button v-if="target" class="primary-action" type="button" :disabled="busy" @click="emit('scan')">
          <ScanLine :size="17" />开始本地静态扫描
        </button>
        <button v-else class="primary-action" type="button" @click="emit('choose')">
          <Plus :size="17" />添加智能体
        </button>
      </div>
    </header>

    <div v-if="target" class="target-hero-card">
      <div class="target-hero-main">
        <span class="target-hero-icon"><Bot :size="24" /></span>
        <div>
          <div class="target-hero-title">
            <h2>{{ target.name }}</h2>
            <span class="kind-tag">{{ targetKindLabel(target.kind) }}</span>
            <span v-if="target.detectedVersion" class="mono-pill">v{{ target.detectedVersion }}</span>
          </div>
          <p>
            上次扫描：{{ formatLastScan(target.lastScanAt) }}
            · 策略：{{ options.enableOsvSupplyChain ? '授权 OSV 依赖查询' : '纯本地离线只读' }}{{ options.enableOllamaReview ? ' + 本机 Ollama 复核' : '' }}{{ options.includeSessionContext ? ' + 近期会话抽样' : '' }}
          </p>
        </div>
      </div>
      <div class="target-hero-actions">
        <button
          v-if="resultsByTarget[target.id]"
          class="secondary-action"
          type="button"
          @click="emit('select-report', target.id)"
        >
          查看上次报告 ({{ resultsByTarget[target.id]!.counts.total }} 项)
        </button>
        <button class="primary-action" type="button" :disabled="busy" @click="emit('scan')">
          <ScanLine :size="16" />立即扫描
        </button>
      </div>
    </div>

    <div v-else class="asset-table">
      <div class="asset-empty">
        <Bot :size="24" />
        <div><b>尚未选中智能体</b><span>请先在左侧“扫描智能体”页发现本机资产，或手动添加目录。</span></div>
        <button class="secondary-action" type="button" @click="emit('choose')">添加目录</button>
      </div>
    </div>

    <div class="workbench-grid">
      <div class="workbench-main">
        <div class="panel-head">
          <div>
            <h2>四层混合静态分析引擎</h2>
            <p>默认离线秒级运行，覆盖 OWASP MCP Top 10 与 OWASP SKILL Top 10</p>
          </div>
          <span class="ready-chip"><CheckCircle2 :size="14" />23 项分析器就绪</span>
        </div>

        <div class="engine-layer-grid">
          <article v-for="item in engineLayers" :key="item.layer" class="engine-layer-card">
            <div class="engine-layer-top">
              <span class="engine-layer-icon"><component :is="item.icon" :size="18" /></span>
              <span class="engine-layer-tag">{{ item.layer }}</span>
              <span class="engine-layer-count">{{ item.analyzers }}</span>
            </div>
            <h3>{{ item.title }}</h3>
            <p>{{ item.detail }}</p>
          </article>
        </div>
      </div>

      <aside class="workbench-side">
        <div class="side-panel">
          <div class="side-panel-head">
            <h2>可选增强开关</h2>
            <span>默认关闭 · 按需授权</span>
          </div>
          <div class="side-option-list">
            <label class="option-card">
              <Globe :size="18" />
              <div>
                <b>OSV.dev 依赖漏洞（CVE）查询</b>
                <span>联网核对 lockfile / requirements 第三方包漏洞（24h 本地缓存）</span>
              </div>
              <input
                type="checkbox"
                :checked="options.enableOsvSupplyChain"
                :disabled="busy"
                @change="emit('update-option', 'enableOsvSupplyChain', ($event.target as HTMLInputElement).checked)"
              />
            </label>
            <label class="option-card">
              <Cpu :size="18" />
              <div>
                <b>本机 Ollama 离线语义复核</b>
                <span>仅连接 127.0.0.1:11434 对高疑似提示注入做脱敏二次研判</span>
              </div>
              <input
                type="checkbox"
                :checked="options.enableOllamaReview"
                :disabled="busy"
                @change="emit('update-option', 'enableOllamaReview', ($event.target as HTMLInputElement).checked)"
              />
            </label>
            <label class="option-card">
              <Database :size="18" />
              <div>
                <b>近期会话上下文抽样审查</b>
                <span>按需扫描 sessions / conversations / history（最多 200 文件，输出脱敏）</span>
              </div>
              <input
                type="checkbox"
                :checked="options.includeSessionContext"
                :disabled="busy"
                @change="emit('update-option', 'includeSessionContext', ($event.target as HTMLInputElement).checked)"
              />
            </label>
            <label class="option-card">
              <Network :size="18" />
              <div>
                <b>MCP 宿主只读运行态核验</b>
                <span>仅调用受控宿主只读 mcp list 命令核对实际加载服务，绝不启动 MCP 进程</span>
              </div>
              <input
                type="checkbox"
                :checked="options.probeLiveMcpState"
                :disabled="busy"
                @change="emit('update-option', 'probeLiveMcpState', ($event.target as HTMLInputElement).checked)"
              />
            </label>
            <label class="option-card">
              <FolderCog :size="18" />
              <div>
                <b>已安装插件包体深度代码扫描</b>
                <span>按需抽样扫描宿主 extensions/ 目录源码（最多 300 文件），检测凭据窃取与命令执行</span>
              </div>
              <input
                type="checkbox"
                :checked="options.includeInstalledExtensions"
                :disabled="busy"
                @change="emit('update-option', 'includeInstalledExtensions', ($event.target as HTMLInputElement).checked)"
              />
            </label>
          </div>
        </div>

        <div class="side-panel">
          <div class="side-panel-head">
            <h2>本次会话风险速览</h2>
            <span>{{ scannedLeaderboard.length }} / {{ targets.length }} 已检</span>
          </div>
          <div v-if="scannedLeaderboard.length === 0" class="side-empty">
            尚未产生扫描报告。点击“立即扫描”或“一键全机体检”后将在此展示各智能体风险排行。
          </div>
          <div v-else class="leaderboard-list">
            <button
              v-for="entry in scannedLeaderboard"
              :key="entry.target.id"
              type="button"
              class="leaderboard-row"
              @click="emit('select-report', entry.target.id)"
            >
              <span class="leaderboard-name">
                <b>{{ entry.target.name }}</b>
                <small>{{ entry.result.filesScanned }} 文件 · {{ entry.result.durationMs }}ms</small>
              </span>
              <span v-if="entry.result.counts.high > 0" class="posture-badge high">
                <ShieldAlert :size="12" />{{ entry.result.counts.high }} 高危
              </span>
              <span v-else-if="entry.result.counts.total > 0" class="posture-badge medium">
                {{ entry.result.counts.total }} 风险
              </span>
              <span v-else-if="entry.result.coverage.status === 'partial'" class="posture-badge medium">
                部分覆盖
              </span>
              <span v-else class="posture-badge clean">未见异常</span>
            </button>
          </div>
        </div>
      </aside>
    </div>
  </section>
</template>
