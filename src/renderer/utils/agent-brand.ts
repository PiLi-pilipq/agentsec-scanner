export interface AgentBrandVisual {
  monogram: string;
  accent: string;
  tint: string;
  border: string;
}

interface BrandRule {
  match: RegExp;
  monogram: string;
  accent: string;
}

const BRAND_RULES: readonly BrandRule[] = [
  { match: /claude/i, monogram: 'CL', accent: '#d97757' },
  { match: /codex|openai/i, monogram: 'CX', accent: '#10b981' },
  { match: /copilot/i, monogram: 'CP', accent: '#6366f1' },
  { match: /cursor/i, monogram: 'CR', accent: '#3b82f6' },
  { match: /windsurf/i, monogram: 'WS', accent: '#06b6d4' },
  { match: /gemini/i, monogram: 'GM', accent: '#4285f4' },
  { match: /antigravity/i, monogram: 'AG', accent: '#8b5cf6' },
  { match: /workbuddy/i, monogram: 'WB', accent: '#7c3aed' },
  { match: /codebuddy/i, monogram: 'CB', accent: '#2563eb' },
  { match: /cherry/i, monogram: 'CS', accent: '#e11d48' },
  { match: /cc\s*switch/i, monogram: 'CC', accent: '#0ea5e9' },
  { match: /agent\s*skills|\.agents/i, monogram: 'AS', accent: '#f59e0b' },
  { match: /skills?\s*manager/i, monogram: 'SM', accent: '#eab308' },
  { match: /vs\s*code|vscode/i, monogram: 'VS', accent: '#007acc' },
  { match: /openclaw/i, monogram: 'OC', accent: '#ef4444' },
  { match: /trae/i, monogram: 'TR', accent: '#14b8a6' },
  { match: /qoder/i, monogram: 'QD', accent: '#8b5cf6' },
  { match: /cline|roo\s*code|kilo/i, monogram: 'CN', accent: '#10b981' },
  { match: /opencode/i, monogram: 'OP', accent: '#64748b' },
  { match: /qwen/i, monogram: 'QW', accent: '#6366f1' },
  { match: /ollama|lm\s*studio|anythingllm/i, monogram: 'LM', accent: '#0891b2' },
  { match: /aider|goose|continue|kiro|zed|augment/i, monogram: 'AI', accent: '#0284c7' },
];

const FALLBACK_PALETTE = ['#2563eb', '#7c3aed', '#0891b2', '#059669', '#d97706', '#e11d48'];

const hashText = (value: string): number => {
  let hash = 0;
  for (let i = 0; i < value.length; i += 1) {
    hash = ((hash << 5) - hash + value.charCodeAt(i)) | 0;
  }
  return Math.abs(hash);
};

const extractMonogram = (name: string): string => {
  const cleaned = name.replace(/^项目\s*[·・-]\s*/u, '').trim();
  const asciiWords = cleaned.match(/[A-Za-z0-9]+/g);
  if (asciiWords && asciiWords.length >= 2) {
    return `${asciiWords[0]![0]}${asciiWords[1]![0]}`.toUpperCase();
  }
  if (asciiWords && asciiWords[0] && asciiWords[0].length >= 2) {
    return asciiWords[0].slice(0, 2).toUpperCase();
  }
  return cleaned.slice(0, 2).toUpperCase() || 'AI';
};

export function resolveAgentBrand(name: string, adapterId?: string): AgentBrandVisual {
  const probe = `${name} ${adapterId ?? ''}`;
  const matched = BRAND_RULES.find((rule) => rule.match.test(probe));
  const accent = matched?.accent ?? FALLBACK_PALETTE[hashText(name) % FALLBACK_PALETTE.length]!;
  const monogram = matched?.monogram ?? extractMonogram(name);

  return {
    monogram,
    accent,
    tint: `color-mix(in srgb, ${accent} 13%, transparent)`,
    border: `color-mix(in srgb, ${accent} 28%, transparent)`,
  };
}
