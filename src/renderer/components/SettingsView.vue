<script setup lang="ts">
import {
  CheckCircle2,
  Cpu,
  Database,
  Eye,
  FileDown,
  Filter,
  FolderCog,
  FolderOpen,
  FolderPlus,
  Globe,
  HardDrive,
  Info,
  Monitor,
  Moon,
  Network,
  Palette,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Trash2,
  Wifi,
  X,
  XCircle,
  Zap,
} from '@lucide/vue';
import { computed, ref } from 'vue';
import {
  QUICK_RULE_PACK_VERSION,
  type EngineDiagnostics,
  type OllamaProbeResult,
  type ReportExportFormat,
  type RuleCatalogItem,
  type ScanCategory,
  type ScanProfileMode,
  type TargetSummary,
} from '../../shared/contracts';
import { APP_VERSION_TAG } from '../../shared/version';
import type {
  BatchConcurrencyMode,
  EditableScanOptions,
  SettingsSection,
  ThemeMode,
  UiDensity,
  UiPreferences,
} from '../composables/use-scanner';
import AgentAvatar from './AgentAvatar.vue';

const props = defineProps<{
  activeSection: SettingsSection;
  theme: ThemeMode;
  uiPrefs: UiPreferences;
  scanOptions: EditableScanOptions;
  targets: TargetSummary[];
  ruleCatalog: RuleCatalogItem[];
  suppressedCount: number;
  diagnostics: EngineDiagnostics | null;
  diagnosticsLoading: boolean;
  ollamaProbe: OllamaProbeResult | null;
  ollamaProbing: boolean;
  busy: boolean;
}>();

const emit = defineEmits<{
  'update:activeSection': [section: SettingsSection];
  'set-theme': [mode: ThemeMode];
  'update-pref': [key: keyof UiPreferences, value: UiPreferences[keyof UiPreferences]];
  'update-scan-option': [key: keyof EditableScanOptions, value: boolean | string | number];
  'apply-profile': [profile: ScanProfileMode];
  'add-exclusion': [pattern: string];
  'remove-exclusion': [pattern: string];
  'pick-exclusion-dir': [];
  'toggle-excluded-target': [targetId: string];
  'toggle-rule': [ruleId: string];
  'reset-rules': [];
  'reset-offline': [];
  'probe-ollama': [];
  'refresh-diagnostics': [];
  'clear-cache': [];
  'clear-suppressed': [];
  'open-data-dir': [];
}>();

const newExclusionInput = ref('');
const ruleSearch = ref('');
const ruleCategoryFilter = ref<'all' | ScanCategory>('all');

const PRESET_EXCLUSIONS = ['tests', 'examples', 'fixtures', 'demo-project'];

const enabledOptionCount = computed(() =>
  [
    props.scanOptions.enableOsvSupplyChain,
    props.scanOptions.enableOllamaReview,
    props.scanOptions.includeSessionContext,
    props.scanOptions.probeLiveMcpState,
    props.scanOptions.includeInstalledExtensions,
  ].filter(Boolean).length,
);

const exclusionAndRuleBadgeCount = computed(
  () => props.scanOptions.excludedPaths.length
    + props.scanOptions.excludedTargetIds.length
    + props.scanOptions.disabledRuleIds.length,
);

const filteredRules = computed(() => {
  const q = ruleSearch.value.trim().toLocaleLowerCase('zh-CN');
  return props.ruleCatalog.filter((rule) => {
    if (ruleCategoryFilter.value !== 'all' && rule.category !== ruleCategoryFilter.value) return false;
    if (!q) return true;
    return [rule.id, rule.title, rule.explanation].some((v) => v.toLocaleLowerCase('zh-CN').includes(q));
  });
});

const categoryLabels: Record<ScanCategory, string> = {
  configuration: '配置',
  skill: '技能',
  mcp: 'MCP',
  memory: '记忆',
  secret: '密钥',
};

const severityLabels: Record<RuleCatalogItem['severity'], string> = {
  high: '高危',
  medium: '中危',
  low: '低危',
};

const formatBytes = (bytes: number): string => {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 KB';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
};

const rulePackShort = computed(() =>
  (props.diagnostics?.rulePackVersion ?? QUICK_RULE_PACK_VERSION).replace('agentsec.quick.', 'v'),
);

const sections: Array<{ id: SettingsSection; label: string; desc: string }> = [
  { id: 'general', label: '常规与外观', desc: '主题、密度与过滤偏好' },
  { id: 'engine', label: '扫描引擎与策略', desc: '扫描档位、增强项与 Ollama' },
  { id: 'rules', label: '排除项与规则', desc: '白名单路径、排除应用与规则开关' },
  { id: 'storage', label: '报告导出与数据', desc: '导出格式、脱敏、缓存与目录' },
  { id: 'about', label: '关于与引擎自检', desc: '安全校验、离线模型与版本' },
];

const submitExclusion = (): void => {
  const cleaned = newExclusionInput.value.trim();
  if (!cleaned) return;
  emit('add-exclusion', cleaned);
  newExclusionInput.value = '';
};

const setDensity = (density: UiDensity): void => emit('update-pref', 'density', density);
const setConcurrency = (mode: BatchConcurrencyMode): void => emit('update-pref', 'batchConcurrency', mode);
const setReportFormat = (format: ReportExportFormat): void => emit('update-pref', 'reportFormat', format);
const setMaxFileBytes = (bytes: number): void => emit('update-scan-option', 'maxFileBytes', bytes);
</script>

<template>
  <section class="settings-view">
    <header class="page-header">
      <div>
        <h1>设置中心</h1>
        <p>管理外观主题、扫描档位、排除白名单、规则启停、报告导出与本地引擎自检，所有偏好仅存于本机。</p>
      </div>
    </header>

    <div class="settings-shell">
      <nav class="settings-nav" aria-label="设置分类">
        <button
          v-for="item in sections"
          :key="item.id"
          type="button"
          class="settings-nav-item"
          :class="{ active: activeSection === item.id }"
          @click="emit('update:activeSection', item.id)"
        >
          <Palette v-if="item.id === 'general'" :size="16" />
          <Cpu v-else-if="item.id === 'engine'" :size="16" />
          <Filter v-else-if="item.id === 'rules'" :size="16" />
          <HardDrive v-else-if="item.id === 'storage'" :size="16" />
          <ShieldCheck v-else :size="16" />
          <span class="settings-nav-copy">
            <b>{{ item.label }}</b>
            <small>{{ item.desc }}</small>
          </span>
          <span v-if="item.id === 'engine' && enabledOptionCount > 0" class="settings-nav-pill">{{ enabledOptionCount }}</span>
          <span v-else-if="item.id === 'rules' && exclusionAndRuleBadgeCount > 0" class="settings-nav-pill">{{ exclusionAndRuleBadgeCount }}</span>
        </button>
      </nav>

      <div class="settings-content">
        <!-- Section 1: General & Appearance -->
        <template v-if="activeSection === 'general'">
          <section class="settings-card">
            <div class="settings-card-head">
              <div>
                <h2>外观主题</h2>
                <p>默认采用浅色安全工作台，支持一键切换或自动跟随操作系统外观。</p>
              </div>
            </div>
            <div class="theme-card-grid" role="radiogroup" aria-label="外观主题选择">
              <button
                type="button"
                class="theme-preview-card"
                :class="{ active: theme === 'light' }"
                role="radio"
                :aria-checked="theme === 'light'"
                @click="emit('set-theme', 'light')"
              >
                <div class="theme-swatch swatch-light" aria-hidden="true">
                  <span class="swatch-rail" />
                  <span class="swatch-body">
                    <i class="swatch-hero" />
                    <i class="swatch-line" />
                    <i class="swatch-line short" />
                  </span>
                </div>
                <div class="theme-card-label">
                  <Sun :size="14" />
                  <b>浅色模式</b>
                  <span class="theme-rec-tag">默认</span>
                </div>
              </button>

              <button
                type="button"
                class="theme-preview-card"
                :class="{ active: theme === 'system' }"
                role="radio"
                :aria-checked="theme === 'system'"
                @click="emit('set-theme', 'system')"
              >
                <div class="theme-swatch swatch-system" aria-hidden="true">
                  <span class="swatch-half-l" />
                  <span class="swatch-half-r" />
                </div>
                <div class="theme-card-label">
                  <Monitor :size="14" />
                  <b>跟随系统</b>
                </div>
              </button>

              <button
                type="button"
                class="theme-preview-card"
                :class="{ active: theme === 'dark' }"
                role="radio"
                :aria-checked="theme === 'dark'"
                @click="emit('set-theme', 'dark')"
              >
                <div class="theme-swatch swatch-dark" aria-hidden="true">
                  <span class="swatch-rail" />
                  <span class="swatch-body">
                    <i class="swatch-hero" />
                    <i class="swatch-line" />
                    <i class="swatch-line short" />
                  </span>
                </div>
                <div class="theme-card-label">
                  <Moon :size="14" />
                  <b>深色模式</b>
                </div>
              </button>
            </div>
          </section>

          <section class="settings-card">
            <div class="settings-card-head">
              <div>
                <h2>界面密度与工作习惯</h2>
                <p>按您的屏幕尺寸和排查习惯调整列表紧凑度、告警展示与自动化行为。</p>
              </div>
            </div>

            <div class="settings-row">
              <div class="settings-row-info">
                <b>列表与工作台密度</b>
                <span>紧凑模式可缩小表格与风险列表行高，一屏展示更多应用与告警。</span>
              </div>
              <div class="segmented-control" role="radiogroup" aria-label="界面密度">
                <button
                  type="button"
                  class="seg-option"
                  :class="{ active: uiPrefs.density === 'comfortable' }"
                  @click="setDensity('comfortable')"
                >
                  舒适（默认）
                </button>
                <button
                  type="button"
                  class="seg-option"
                  :class="{ active: uiPrefs.density === 'compact' }"
                  @click="setDensity('compact')"
                >
                  紧凑
                </button>
              </div>
            </div>

            <label class="settings-row interactive">
              <div class="settings-row-info">
                <b>风险列表默认隐藏低危提示</b>
                <span>进入「风险与修复」时默认聚焦高、中危风险，点击顶部「低」筛选标签可随时展开查看。</span>
              </div>
              <input
                type="checkbox"
                class="toggle-switch"
                :checked="uiPrefs.hideLowByDefault"
                @change="emit('update-pref', 'hideLowByDefault', ($event.target as HTMLInputElement).checked)"
              />
            </label>

            <label class="settings-row interactive">
              <div class="settings-row-info">
                <b>启动时自动识别本机 AI 应用</b>
                <span>打开客户端后自动执行一次本地只读宿主识别，无需手动点击「开始扫描」。</span>
              </div>
              <input
                type="checkbox"
                class="toggle-switch"
                :checked="uiPrefs.autoDiscoverOnLaunch"
                @change="emit('update-pref', 'autoDiscoverOnLaunch', ($event.target as HTMLInputElement).checked)"
              />
            </label>

            <label class="settings-row interactive">
              <div class="settings-row-info">
                <b>选中风险时自动展开脱敏源码预览</b>
                <span>在「风险与修复」双栏中切换条目时自动读取并高亮命中代码行。</span>
              </div>
              <input
                type="checkbox"
                class="toggle-switch"
                :checked="uiPrefs.autoExpandPreview"
                @change="emit('update-pref', 'autoExpandPreview', ($event.target as HTMLInputElement).checked)"
              />
            </label>

            <label class="settings-row interactive">
              <div class="settings-row-info">
                <b>记住高级扫描策略与规则配置</b>
                <span>持久化保存您的扫描档位、排除列表、规则开关与本机 Ollama 配置，重启软件后自动保留。</span>
              </div>
              <input
                type="checkbox"
                class="toggle-switch"
                :checked="uiPrefs.rememberScanOptions"
                @change="emit('update-pref', 'rememberScanOptions', ($event.target as HTMLInputElement).checked)"
              />
            </label>
          </section>
        </template>

        <!-- Section 2: Scan Engine & Policy -->
        <template v-else-if="activeSection === 'engine'">
          <section class="settings-card">
            <div class="settings-card-head">
              <div>
                <h2>扫描预设档位</h2>
                <p>一键切换扫描覆盖深度，或在下方的细节项中按需微调。</p>
              </div>
              <button
                v-if="enabledOptionCount > 0 || scanOptions.scanProfile !== 'standard'"
                type="button"
                class="secondary-action compact-action"
                :disabled="busy"
                @click="emit('reset-offline')"
              >
                <RotateCcw :size="13" />恢复默认标准策略
              </button>
            </div>

            <div class="profile-card-grid" role="radiogroup" aria-label="扫描预设档位">
              <button
                type="button"
                class="profile-preset-card"
                :class="{ active: scanOptions.scanProfile === 'quick' }"
                :disabled="busy"
                @click="emit('apply-profile', 'quick')"
              >
                <div class="profile-preset-top">
                  <Zap :size="15" />
                  <b>快速体检</b>
                </div>
                <p>聚焦核心配置文件、MCP 清单、密钥与 SKILL.md 声明，跳过深度脚本分析，毫秒级出结果。</p>
              </button>

              <button
                type="button"
                class="profile-preset-card"
                :class="{ active: scanOptions.scanProfile === 'standard' }"
                :disabled="busy"
                @click="emit('apply-profile', 'standard')"
              >
                <div class="profile-preset-top">
                  <ShieldCheck :size="15" />
                  <b>标准全检</b>
                  <span class="theme-rec-tag">推荐</span>
                </div>
                <p>纯离线全面检查配置文件、扩展脚本与恶意指令注入，兼顾速度与准确度。</p>
              </button>

              <button
                type="button"
                class="profile-preset-card"
                :class="{ active: scanOptions.scanProfile === 'deep' }"
                :disabled="busy"
                @click="emit('apply-profile', 'deep')"
              >
                <div class="profile-preset-top">
                  <Cpu :size="15" />
                  <b>深度审计</b>
                </div>
                <p>在标准全检基础上，额外核验 MCP 实际运行状态并深度检查已安装插件代码。</p>
              </button>
            </div>

            <div class="settings-row">
              <div class="settings-row-info">
                <b>单文件最大扫描体积</b>
                <span>超过此体积的超大文本文件将被跳过以防止卡顿；检查超大打包脚本时可适当调高。</span>
              </div>
              <div class="segmented-control" role="radiogroup" aria-label="单文件最大扫描体积">
                <button type="button" class="seg-option" :class="{ active: scanOptions.maxFileBytes === 512 * 1024 }" @click="setMaxFileBytes(512 * 1024)">512 KB</button>
                <button type="button" class="seg-option" :class="{ active: scanOptions.maxFileBytes === 2 * 1024 * 1024 }" @click="setMaxFileBytes(2 * 1024 * 1024)">2 MB（默认）</button>
                <button type="button" class="seg-option" :class="{ active: scanOptions.maxFileBytes === 4 * 1024 * 1024 }" @click="setMaxFileBytes(4 * 1024 * 1024)">4 MB</button>
              </div>
            </div>

            <div class="settings-row">
              <div class="settings-row-info">
                <b>批量扫描并行数</b>
                <span>控制「全部扫描」时同时调度的多核扫描线程上限，不影响检测精度。</span>
              </div>
              <div class="segmented-control" role="radiogroup" aria-label="批量扫描并行数">
                <button type="button" class="seg-option" :class="{ active: uiPrefs.batchConcurrency === 'eco' }" @click="setConcurrency('eco')">节能 (2)</button>
                <button type="button" class="seg-option" :class="{ active: uiPrefs.batchConcurrency === 'auto' }" @click="setConcurrency('auto')">自动（推荐）</button>
                <button type="button" class="seg-option" :class="{ active: uiPrefs.batchConcurrency === 'fast' }" @click="setConcurrency('fast')">极速 (6)</button>
              </div>
            </div>
          </section>

          <section class="settings-card">
            <div class="settings-card-head">
              <div>
                <h2>高级增强检测</h2>
                <p>以下增强项按需单独开关，全部仅对后续扫描生效。</p>
              </div>
            </div>

            <label class="settings-row interactive">
              <div class="settings-row-lead">
                <span class="settings-icon-badge"><Globe :size="16" /></span>
                <div class="settings-row-info">
                  <b>第三方依赖漏洞查询（需联网）</b>
                  <span>联网查询第三方组件是否存在已知公开安全漏洞（使用 OSV 漏洞库，本地缓存 24 小时）。</span>
                </div>
              </div>
              <input
                type="checkbox"
                class="toggle-switch"
                :checked="scanOptions.enableOsvSupplyChain"
                :disabled="busy"
                @change="emit('update-scan-option', 'enableOsvSupplyChain', ($event.target as HTMLInputElement).checked)"
              />
            </label>

            <label class="settings-row interactive">
              <div class="settings-row-lead">
                <span class="settings-icon-badge"><Cpu :size="16" /></span>
                <div class="settings-row-info">
                  <b>本地 Ollama 语义复核</b>
                  <span>仅连接本机回环地址，对疑似提示词注入告警进行脱敏二次研判以进一步降误报。</span>
                </div>
              </div>
              <input
                type="checkbox"
                class="toggle-switch"
                :checked="scanOptions.enableOllamaReview"
                :disabled="busy"
                @change="emit('update-scan-option', 'enableOllamaReview', ($event.target as HTMLInputElement).checked)"
              />
            </label>

            <label class="settings-row interactive">
              <div class="settings-row-lead">
                <span class="settings-icon-badge"><Database :size="16" /></span>
                <div class="settings-row-info">
                  <b>近期会话记录抽样检查</b>
                  <span>按需抽样检查本地会话历史中的敏感凭据泄露风险（最多 200 个文件，结果自动脱敏）。</span>
                </div>
              </div>
              <input
                type="checkbox"
                class="toggle-switch"
                :checked="scanOptions.includeSessionContext"
                :disabled="busy"
                @change="emit('update-scan-option', 'includeSessionContext', ($event.target as HTMLInputElement).checked)"
              />
            </label>

            <label class="settings-row interactive">
              <div class="settings-row-lead">
                <span class="settings-icon-badge"><Network :size="16" /></span>
                <div class="settings-row-info">
                  <b>MCP 实际加载状态核验</b>
                  <span>通过只读 CLI 命令核对宿主实际生效的 MCP 服务清单，不会启动任何第三方服务。</span>
                </div>
              </div>
              <input
                type="checkbox"
                class="toggle-switch"
                :checked="scanOptions.probeLiveMcpState"
                :disabled="busy"
                @change="emit('update-scan-option', 'probeLiveMcpState', ($event.target as HTMLInputElement).checked)"
              />
            </label>

            <label class="settings-row interactive">
              <div class="settings-row-lead">
                <span class="settings-icon-badge"><FolderCog :size="16" /></span>
                <div class="settings-row-info">
                  <b>已安装插件源码深度检查</b>
                  <span>抽样扫描本地插件目录中的代码文件（最多 300 个），识别窃取凭据或异常执行行为。</span>
                </div>
              </div>
              <input
                type="checkbox"
                class="toggle-switch"
                :checked="scanOptions.includeInstalledExtensions"
                :disabled="busy"
                @change="emit('update-scan-option', 'includeInstalledExtensions', ($event.target as HTMLInputElement).checked)"
              />
            </label>
          </section>

          <section class="settings-card">
            <div class="settings-card-head">
              <div>
                <h2>本机 Ollama 服务配置</h2>
                <p>仅允许连接本机运行的 Ollama 服务（127.0.0.1），数据不会发送到外网。</p>
              </div>
              <button
                type="button"
                class="secondary-action compact-action"
                :disabled="ollamaProbing"
                @click="emit('probe-ollama')"
              >
                <Wifi :size="13" />{{ ollamaProbing ? '正在检测…' : '检测连接' }}
              </button>
            </div>

            <div class="ollama-config-grid">
              <label class="settings-field">
                <span>本机服务地址</span>
                <input
                  type="text"
                  class="settings-text-input"
                  :value="scanOptions.ollamaBaseUrl"
                  placeholder="http://127.0.0.1:11434"
                  @input="emit('update-scan-option', 'ollamaBaseUrl', ($event.target as HTMLInputElement).value)"
                />
              </label>
              <label class="settings-field">
                <span>偏好复核模型</span>
                <select
                  v-if="ollamaProbe?.reachable && ollamaProbe.models.length > 0"
                  class="settings-select-input"
                  :value="scanOptions.ollamaModel"
                  @change="emit('update-scan-option', 'ollamaModel', ($event.target as HTMLSelectElement).value)"
                >
                  <option value="">自动选择首个可用对话模型</option>
                  <option v-for="model in ollamaProbe.models" :key="model" :value="model">{{ model }}</option>
                </select>
                <input
                  v-else
                  type="text"
                  class="settings-text-input"
                  :value="scanOptions.ollamaModel"
                  placeholder="留空则自动选择（如 qwen2:7b）"
                  @input="emit('update-scan-option', 'ollamaModel', ($event.target as HTMLInputElement).value)"
                />
              </label>
            </div>

            <div v-if="ollamaProbe" class="probe-status-bar" :class="ollamaProbe.reachable ? 'ok' : 'fail'">
              <CheckCircle2 v-if="ollamaProbe.reachable" :size="15" />
              <XCircle v-else :size="15" />
              <span v-if="ollamaProbe.reachable && ollamaProbe.models.length > 0">
                连接正常（{{ ollamaProbe.baseUrl }}）· 已发现 {{ ollamaProbe.models.length }} 个对话模型：{{ ollamaProbe.models.slice(0, 4).join('、') }}
              </span>
              <span v-else>{{ ollamaProbe.error || '未能连接到本机 Ollama 服务。' }}</span>
            </div>
          </section>
        </template>

        <!-- Section 3: Exclusions & Rule Customization -->
        <template v-else-if="activeSection === 'rules'">
          <section class="settings-card">
            <div class="settings-card-head">
              <div>
                <h2>扫描排除路径 / 白名单目录</h2>
                <p>匹配以下目录名、相对路径、绝对目录或通配规则的文件将在扫描时自动跳过。</p>
              </div>
              <button type="button" class="secondary-action compact-action" @click="emit('pick-exclusion-dir')">
                <FolderPlus :size="13" />选择本地目录
              </button>
            </div>

            <div class="exclusion-editor">
              <div class="exclusion-input-row">
                <input
                  v-model="newExclusionInput"
                  type="text"
                  class="settings-text-input"
                  placeholder="输入要跳过的文件夹名或路径，例如 tests、demo-project"
                  @keydown.enter.prevent="submitExclusion"
                />
                <button type="button" class="primary-action compact-action" :disabled="!newExclusionInput.trim()" @click="submitExclusion">
                  <Plus :size="14" />添加排除项
                </button>
              </div>

              <div class="preset-exclusion-row">
                <span>快捷添加：</span>
                <button
                  v-for="preset in PRESET_EXCLUSIONS"
                  :key="preset"
                  type="button"
                  class="preset-chip-btn"
                  :disabled="scanOptions.excludedPaths.includes(preset)"
                  @click="emit('add-exclusion', preset)"
                >
                  + {{ preset }}
                </button>
              </div>

              <div v-if="scanOptions.excludedPaths.length === 0" class="inline-empty-note">
                当前尚未添加任何自定义排除路径。
              </div>
              <div v-else class="exclusion-list">
                <div v-for="pattern in scanOptions.excludedPaths" :key="pattern" class="exclusion-item">
                  <code>{{ pattern }}</code>
                  <button type="button" class="icon-ghost-btn" title="移除此排除项" @click="emit('remove-exclusion', pattern)">
                    <X :size="13" />
                  </button>
                </div>
              </div>
            </div>
          </section>

          <section v-if="targets.length > 0" class="settings-card">
            <div class="settings-card-head">
              <div>
                <h2>批量扫描排除应用</h2>
                <p>勾选的应用在点击「全部扫描」或「仅扫未检」时将自动跳过（仍可单独手动点重扫）。</p>
              </div>
              <span v-if="scanOptions.excludedTargetIds.length > 0" class="settings-nav-pill">
                已排除 {{ scanOptions.excludedTargetIds.length }} 个
              </span>
            </div>
            <div class="excluded-targets-grid">
              <label
                v-for="target in targets"
                :key="target.id"
                class="excluded-target-tile"
                :class="{ excluded: scanOptions.excludedTargetIds.includes(target.id) }"
              >
                <AgentAvatar :name="target.name" :adapter-id="target.adapterId" size="xs" />
                <span class="excluded-target-name">{{ target.name }}</span>
                <input
                  type="checkbox"
                  class="toggle-switch compact-switch"
                  :checked="scanOptions.excludedTargetIds.includes(target.id)"
                  @change="emit('toggle-excluded-target', target.id)"
                />
              </label>
            </div>
          </section>

          <section class="settings-card">
            <div class="settings-card-head">
              <div>
                <h2>内置安全规则开关</h2>
                <p>按分类浏览并按需停用不符合个人工作流的单条规则，停用后在下次扫描时自动过滤。</p>
              </div>
              <button
                v-if="scanOptions.disabledRuleIds.length > 0"
                type="button"
                class="secondary-action compact-action"
                @click="emit('reset-rules')"
              >
                <RotateCcw :size="13" />恢复全部默认 (已停用 {{ scanOptions.disabledRuleIds.length }})
              </button>
            </div>

            <div class="rule-manager-toolbar">
              <div class="rule-search-box">
                <Search :size="14" />
                <input v-model="ruleSearch" type="text" placeholder="搜索规则编号、名称或说明…" />
              </div>
              <div class="chip-bar compact">
                <button type="button" class="filter-chip" :class="{ active: ruleCategoryFilter === 'all' }" @click="ruleCategoryFilter = 'all'">
                  全部 ({{ ruleCatalog.length }})
                </button>
                <button
                  v-for="(label, cat) in categoryLabels"
                  :key="cat"
                  type="button"
                  class="filter-chip"
                  :class="{ active: ruleCategoryFilter === cat }"
                  @click="ruleCategoryFilter = cat"
                >
                  {{ label }}
                </button>
              </div>
            </div>

            <div v-if="filteredRules.length === 0" class="inline-empty-note padded">
              当前筛选条件下暂无匹配规则。
            </div>
            <div v-else class="rule-catalog-list">
              <label
                v-for="rule in filteredRules"
                :key="rule.id"
                class="rule-catalog-row"
                :class="{ disabled: scanOptions.disabledRuleIds.includes(rule.id) }"
              >
                <div class="rule-catalog-info">
                  <div class="rule-catalog-top">
                    <span class="severity-label" :class="rule.severity">{{ severityLabels[rule.severity] }}</span>
                    <span class="kind-tag">{{ categoryLabels[rule.category] }}</span>
                    <b>{{ rule.title }}</b>
                    <code class="rule-inline-code">{{ rule.id }}</code>
                  </div>
                  <p>{{ rule.explanation }}</p>
                </div>
                <input
                  type="checkbox"
                  class="toggle-switch"
                  :checked="!scanOptions.disabledRuleIds.includes(rule.id)"
                  @change="emit('toggle-rule', rule.id)"
                />
              </label>
            </div>
          </section>
        </template>

        <!-- Section 4: Report Export, Cache & Storage -->
        <template v-else-if="activeSection === 'storage'">
          <section class="settings-card">
            <div class="settings-card-head">
              <div>
                <h2>报告导出偏好与隐私脱敏</h2>
                <p>在「风险与修复」点击「导出报告」时将按以下默认格式与脱敏策略生成文件。</p>
              </div>
            </div>

            <div class="export-format-grid" role="radiogroup" aria-label="默认报告导出格式">
              <button
                type="button"
                class="export-format-card"
                :class="{ active: uiPrefs.reportFormat === 'html' }"
                @click="setReportFormat('html')"
              >
                <div class="export-format-top">
                  <FileDown :size="15" />
                  <b>网页报告（HTML）</b>
                  <span class="theme-rec-tag">推荐</span>
                </div>
                <small>独立单文件网页，浏览器即开即看，支持直接打印保存为 PDF 分享汇报。</small>
              </button>

              <button
                type="button"
                class="export-format-card"
                :class="{ active: uiPrefs.reportFormat === 'markdown' }"
                @click="setReportFormat('markdown')"
              >
                <div class="export-format-top">
                  <FileDown :size="15" />
                  <b>Markdown 摘要</b>
                </div>
                <small>结构化纯文本安全清单，适合粘贴到知识库、工单或 PR 评审记录。</small>
              </button>

              <button
                type="button"
                class="export-format-card"
                :class="{ active: uiPrefs.reportFormat === 'sarif' }"
                @click="setReportFormat('sarif')"
              >
                <div class="export-format-top">
                  <FileDown :size="15" />
                  <b>SARIF 2.1.0</b>
                </div>
                <small>国际静态分析交换标准，兼容 GitHub Code Scanning 与企业 CI 门禁。</small>
              </button>

              <button
                type="button"
                class="export-format-card"
                :class="{ active: uiPrefs.reportFormat === 'json' }"
                @click="setReportFormat('json')"
              >
                <div class="export-format-top">
                  <FileDown :size="15" />
                  <b>结构化 JSON</b>
                </div>
                <small>包含完整评分、覆盖率与告警明细，方便自定义脚本二次解析归档。</small>
              </button>
            </div>

            <label class="settings-row interactive">
              <div class="settings-row-info">
                <b>导出报告时自动脱敏本机路径与用户名</b>
                <span>将导出文件中的本机用户目录（如 C:\Users\用户名）自动替换为 &lt;HOME&gt;，分享报告不泄密。</span>
              </div>
              <input
                type="checkbox"
                class="toggle-switch"
                :checked="uiPrefs.redactExportPaths"
                @change="emit('update-pref', 'redactExportPaths', ($event.target as HTMLInputElement).checked)"
              />
            </label>
          </section>

          <section class="settings-card">
            <div class="settings-card-head">
              <div>
                <h2>本地扫描缓存</h2>
                <p>记录已扫描文件的状态以加速再次扫描；清理后不会影响信任名单或自动备份。</p>
              </div>
              <div class="settings-head-actions">
                <button type="button" class="icon-ghost-btn" title="刷新缓存统计" :disabled="diagnosticsLoading" @click="emit('refresh-diagnostics')">
                  <RefreshCw :size="14" :class="{ spin: diagnosticsLoading }" />
                </button>
                <button type="button" class="secondary-action compact-action" :disabled="busy" @click="emit('clear-cache')">
                  <Trash2 :size="13" />清理扫描缓存
                </button>
              </div>
            </div>

            <div class="storage-stat-grid">
              <div class="storage-stat-tile">
                <span>已缓存文件数</span>
                <strong>{{ (diagnostics?.cacheFileCount ?? 0).toLocaleString() }}</strong>
                <small>个文件</small>
              </div>
              <div class="storage-stat-tile">
                <span>已缓存应用数</span>
                <strong>{{ (diagnostics?.cacheDeepCount ?? 0).toLocaleString() }}</strong>
                <small>个应用</small>
              </div>
              <div class="storage-stat-tile">
                <span>缓存磁盘占用</span>
                <strong>{{ formatBytes(diagnostics?.cacheBytes ?? 0) }}</strong>
                <small>本地缓存</small>
              </div>
            </div>
          </section>

          <section class="settings-card">
            <div class="settings-card-head">
              <div>
                <h2>临时隐藏项与本地数据目录</h2>
                <p>透明管理所有本地持久化数据；任何配置修改前均会在此目录创建自动备份。</p>
              </div>
            </div>

            <div class="settings-row">
              <div class="settings-row-info">
                <b>临时隐藏的告警</b>
                <span>当前共有 {{ suppressedCount }} 条在视图中临时隐藏的告警（不影响内容指纹信任名单）。</span>
              </div>
              <button
                type="button"
                class="secondary-action compact-action"
                :disabled="suppressedCount === 0"
                @click="emit('clear-suppressed')"
              >
                <Eye :size="13" />恢复全部隐藏项 ({{ suppressedCount }})
              </button>
            </div>

            <div class="settings-row">
              <div class="settings-row-info">
                <b>本地数据与自动备份目录</b>
                <code class="settings-path-code">{{ diagnostics?.dataDirectory || '正在读取本地路径…' }}</code>
              </div>
              <button type="button" class="secondary-action compact-action" @click="emit('open-data-dir')">
                <FolderOpen :size="13" />在文件夹中打开
              </button>
            </div>
          </section>
        </template>

        <!-- Section 5: About & Engine Diagnostics -->
        <template v-else>
          <section class="settings-card">
            <div class="settings-card-head">
              <div>
                <h2>核心引擎运行自检</h2>
                <p>实时检查本地检测引擎完整性、离线防注入模型与多语言代码分析组件状态。</p>
              </div>
              <button type="button" class="secondary-action compact-action" :disabled="diagnosticsLoading" @click="emit('refresh-diagnostics')">
                <RefreshCw :size="13" :class="{ spin: diagnosticsLoading }" />重新自检
              </button>
            </div>

            <div class="diag-list">
              <div class="diag-row">
                <div class="diag-main">
                  <b>深度检测引擎完整性校验</b>
                  <span v-if="diagnostics?.deepPluginVerified">
                    内置深度检测组件 v{{ diagnostics.deepPluginVersion }} · 数字签名与完整性校验正常
                  </span>
                  <span v-else>{{ diagnostics?.deepPluginError || '正在校验组件完整性…' }}</span>
                </div>
                <span class="diag-badge" :class="diagnostics?.deepPluginVerified ? 'ok' : 'warn'">
                  <CheckCircle2 v-if="diagnostics?.deepPluginVerified" :size="12" />
                  <Info v-else :size="12" />
                  {{ diagnostics?.deepPluginVerified ? '校验通过' : '未启用' }}
                </span>
              </div>

              <div class="diag-row">
                <div class="diag-main">
                  <b>本地语义防注入模型</b>
                  <span v-if="diagnostics?.onnxAvailable">
                    已安装（{{ formatBytes(diagnostics.onnxModelBytes) }} · 纯本地离线推理）
                  </span>
                  <span v-else>未安装本地语义模型（基础安全检测仍正常运行）</span>
                </div>
                <span class="diag-badge" :class="diagnostics?.onnxAvailable ? 'ok' : 'warn'">
                  <CheckCircle2 v-if="diagnostics?.onnxAvailable" :size="12" />
                  <Info v-else :size="12" />
                  {{ diagnostics?.onnxAvailable ? '已就绪' : '未安装' }}
                </span>
              </div>

              <div class="diag-row">
                <div class="diag-main">
                  <b>多语言语法解析器</b>
                  <span>{{ (diagnostics?.treeSitterLanguages ?? ['Python', 'JavaScript', 'TypeScript', 'TSX', 'Bash']).join(' · ') }}</span>
                </div>
                <span class="diag-badge ok"><CheckCircle2 :size="12" />5 语种就绪</span>
              </div>

              <div class="diag-row">
                <div class="diag-main">
                  <b>客户端与规则包版本</b>
                  <span>AgentSec Scanner <code>{{ APP_VERSION_TAG }}</code> · 安全规则库 <code>{{ rulePackShort }}</code></span>
                </div>
                <span class="diag-badge neutral"><SlidersHorizontal :size="12" />纯本地只读</span>
              </div>
            </div>
          </section>

          <section class="settings-card">
            <div class="settings-card-head">
              <div>
                <h2>隐私与本地安全承诺</h2>
                <p>面向个人与团队的纯本地桌面安全保护，所有体检与修复全程受控可逆。</p>
              </div>
            </div>
            <div class="privacy-pillars">
              <div class="privacy-pillar">
                <span class="privacy-pillar-icon"><ShieldCheck :size="15" /></span>
                <div>
                  <b>默认纯离线运行</b>
                  <span>扫描与修复均在本机完成，不向外部上传配置文件、对话内容或访问密钥。</span>
                </div>
              </div>
              <div class="privacy-pillar">
                <span class="privacy-pillar-icon"><RotateCcw :size="15" /></span>
                <div>
                  <b>所有变更均可撤销</b>
                  <span>修改配置前自动创建备份，隔离文件不会直接删除，随时可在「隔离与恢复」中一键还原。</span>
                </div>
              </div>
              <div class="privacy-pillar">
                <span class="privacy-pillar-icon"><Eye :size="15" /></span>
                <div>
                  <b>敏感信息自动脱敏</b>
                  <span>预览风险原文与导出报告时自动隐藏密钥与本地路径，避免敏感信息二次泄露。</span>
                </div>
              </div>
            </div>
          </section>
        </template>
      </div>
    </div>
  </section>
</template>
