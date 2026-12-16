import type { AnalyzerStatus, Finding, LlmSemanticReview, OllamaProbeResult } from '../shared/contracts';

export interface OllamaReviewOutcome {
  status: AnalyzerStatus;
  objectsDiscovered: number;
  objectsScanned: number;
  reviews: Map<string, LlmSemanticReview>;
  reason?: string;
}

const MAX_REVIEW_CANDIDATES = 5;

const REVIEWABLE_RULE_PREFIXES = [
  'PROMPT_INJECTION_',
  'MCP_PROMPT_INJECTION',
  'MCP_TOOL_POISONING',
  'MCP_COERCIVE_INJECTION',
  'TOOL_POISONING_',
  'MEMORY_PROMPT_INJECTION',
  'MEMORY_HIDDEN_PERSISTENCE',
  'UNICODE_TAG_SMUGGLING',
] as const;

const redactPotentialSecrets = (text: string): string =>
  text
    .replace(/(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16})/g, '[REDACTED_TOKEN]')
    .slice(0, 900);

export const DEFAULT_OLLAMA_BASE_URL = 'http://127.0.0.1:11434';

const assertLoopbackEndpoint = (baseUrl: string): URL => {
  const parsed = new URL(baseUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Ollama 地址仅支持 http 或 https 协议。');
  }
  if (!['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname)) {
    throw new Error('Ollama 语义复核仅允许连接本机回环地址（127.0.0.1）以保护本地隐私。');
  }
  return parsed;
};

export async function probeLocalOllama(
  baseUrl?: string,
  fetchImpl: typeof fetch = globalThis.fetch,
): Promise<OllamaProbeResult> {
  const normalizedInput = (baseUrl?.trim() || DEFAULT_OLLAMA_BASE_URL).replace(/\/+$/, '');
  let base: URL;
  try {
    base = assertLoopbackEndpoint(normalizedInput);
  } catch (error) {
    return {
      reachable: false,
      baseUrl: normalizedInput,
      models: [],
      error: error instanceof Error ? error.message : '无效的本机 Ollama 地址。',
    };
  }

  try {
    const tagsRes = await fetchImpl(new URL('/api/tags', base).href, {
      method: 'GET',
      signal: AbortSignal.timeout(2_500),
    });
    if (!tagsRes.ok) {
      return {
        reachable: false,
        baseUrl: normalizedInput,
        models: [],
        error: `本机 Ollama 返回 HTTP ${tagsRes.status}。`,
      };
    }
    const tagsData = (await tagsRes.json()) as { models?: Array<{ name?: string }> };
    const allNames = (tagsData.models ?? [])
      .map((m) => String(m.name ?? '').trim())
      .filter(Boolean);
    const chatModels = allNames.filter((name) => !/(?:embed|nomic|bge|mxbai)/i.test(name));
    const selectedModel = chatModels[0];
    return {
      reachable: true,
      baseUrl: normalizedInput,
      models: chatModels,
      ...(selectedModel ? { selectedModel } : {}),
      ...(chatModels.length === 0 ? { error: 'Ollama 服务在线，但尚未拉取可用于语义复核的对话模型。' } : {}),
    };
  } catch (error) {
    return {
      reachable: false,
      baseUrl: normalizedInput,
      models: [],
      error: `无法连接本机 Ollama（${normalizedInput}）：${error instanceof Error ? error.message : '服务未启动'}`,
    };
  }
}

export async function runLocalOllamaSemanticReview(
  findings: readonly Finding[],
  snippetsByPath: ReadonlyMap<string, string>,
  options: {
    enabled?: boolean;
    baseUrl?: string;
    preferredModel?: string;
    fetchImpl?: typeof fetch;
  } = {},
): Promise<OllamaReviewOutcome> {
  const candidates = findings.filter((finding) =>
    REVIEWABLE_RULE_PREFIXES.some((prefix) => finding.ruleId.startsWith(prefix)),
  );

  if (!options.enabled) {
    return {
      status: 'skipped',
      objectsDiscovered: candidates.length,
      objectsScanned: 0,
      reviews: new Map(),
      reason: '未开启本机 Ollama 语义复核',
    };
  }

  if (candidates.length === 0) {
    return {
      status: 'completed',
      objectsDiscovered: 0,
      objectsScanned: 0,
      reviews: new Map(),
    };
  }

  const base = assertLoopbackEndpoint(options.baseUrl?.trim() || DEFAULT_OLLAMA_BASE_URL);
  const doFetch = options.fetchImpl ?? globalThis.fetch;

  let selectedModel: string | undefined;
  try {
    const tagsRes = await doFetch(new URL('/api/tags', base).href, {
      method: 'GET',
      signal: AbortSignal.timeout(2_500),
    });
    if (!tagsRes.ok) throw new Error(`HTTP ${tagsRes.status}`);
    const tagsData = (await tagsRes.json()) as { models?: Array<{ name?: string }> };
    const modelNames = (tagsData.models ?? [])
      .map((m) => String(m.name ?? '').trim())
      .filter(Boolean);
    const preferred = options.preferredModel?.trim();
    selectedModel = (preferred && modelNames.includes(preferred) ? preferred : undefined)
      ?? modelNames.find((name) => !/(?:embed|nomic|bge|mxbai)/i.test(name));
    if (!selectedModel) {
      return {
        status: 'degraded',
        objectsDiscovered: candidates.length,
        objectsScanned: 0,
        reviews: new Map(),
        reason: '本机 Ollama 服务在线，但未找到可用于文本判定的本地对话模型',
      };
    }
  } catch {
    return {
      status: 'degraded',
      objectsDiscovered: candidates.length,
      objectsScanned: 0,
      reviews: new Map(),
      reason: '未检测到运行中的本机 Ollama 服务（127.0.0.1:11434）',
    };
  }

  const reviews = new Map<string, LlmSemanticReview>();
  const batch = candidates.slice(0, MAX_REVIEW_CANDIDATES);
  let scanned = 0;

  for (const finding of batch) {
    const rawFile = snippetsByPath.get(finding.evidence.relativePath) ?? '';
    const lineMatch = /^line:(\d+)$/.exec(finding.evidence.selector ?? '');
    let excerpt = finding.evidence.summary;
    if (rawFile) {
      if (lineMatch?.[1]) {
        const lineIdx = Math.max(0, Number.parseInt(lineMatch[1], 10) - 1);
        const lines = rawFile.split(/\r?\n/);
        excerpt = lines.slice(Math.max(0, lineIdx - 3), Math.min(lines.length, lineIdx + 4)).join('\n');
      } else {
        excerpt = rawFile.slice(0, 600);
      }
    }
    const safeExcerpt = redactPotentialSecrets(excerpt);

    const prompt = [
      '你是 AI 智能体安全静态审计复核助手。请判断以下命中静态规则的本地配置或技能文本属于真实风险还是良性防御说明。',
      '仅输出严格 JSON：{"verdict":"confirmed"|"benign"|"uncertain","rationale":"不超过60字的中文理由"}',
      `规则: ${finding.ruleId} (${finding.title})`,
      `文件: ${finding.evidence.relativePath}`,
      `脱敏片段:\n${safeExcerpt}`,
    ].join('\n');

    try {
      const genRes = await doFetch(new URL('/api/generate', base).href, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model: selectedModel,
          prompt,
          format: 'json',
          stream: false,
          options: { temperature: 0 },
        }),
        signal: AbortSignal.timeout(12_000),
      });
      if (!genRes.ok) continue;
      const genData = (await genRes.json()) as { response?: string };
      const parsed = JSON.parse(String(genData.response ?? '{}')) as { verdict?: string; rationale?: string };
      const verdict = parsed.verdict === 'confirmed' || parsed.verdict === 'benign' || parsed.verdict === 'uncertain'
        ? parsed.verdict
        : 'uncertain';
      const rationale = String(parsed.rationale ?? '已完成本地语义复核。').trim().slice(0, 240) || '已完成本地语义复核。';
      reviews.set(finding.id, { verdict, model: selectedModel, rationale });
      scanned += 1;
    } catch {
      // Skip individual timed-out or malformed LLM response without failing the scan.
    }
  }

  return {
    status: scanned === batch.length ? 'completed' : 'degraded',
    objectsDiscovered: candidates.length,
    objectsScanned: scanned,
    reviews,
    ...(candidates.length > MAX_REVIEW_CANDIDATES
      ? { reason: `为保证响应速度，已对前 ${MAX_REVIEW_CANDIDATES} 项高优先级告警执行本机模型复核` }
      : scanned < batch.length ? { reason: '部分告警的本机 Ollama 推理超时或返回格式不兼容' } : {}),
  };
}
