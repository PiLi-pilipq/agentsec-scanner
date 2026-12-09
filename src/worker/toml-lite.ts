type TomlObject = Record<string, unknown>;

const isRecord = (value: unknown): value is TomlObject =>
  value !== null && typeof value === 'object' && !Array.isArray(value);

const stripInlineComment = (line: string): string => {
  let inBasic = false;
  let inLiteral = false;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i] ?? '';
    if (inBasic) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inBasic = false;
      continue;
    }
    if (inLiteral) {
      if (ch === "'") inLiteral = false;
      continue;
    }
    if (ch === '"') {
      inBasic = true;
      continue;
    }
    if (ch === "'") {
      inLiteral = true;
      continue;
    }
    if (ch === '#') return line.slice(0, i);
  }
  return line;
};

const unescapeBasicString = (raw: string): string =>
  raw.replace(/\\(["\\/bfnrt]|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})/g, (_match, token: string) => {
    switch (token) {
      case '"': return '"';
      case '\\': return '\\';
      case '/': return '/';
      case 'b': return '\b';
      case 'f': return '\f';
      case 'n': return '\n';
      case 'r': return '\r';
      case 't': return '\t';
      default: {
        if (token.startsWith('u') || token.startsWith('U')) {
          const code = Number.parseInt(token.slice(1), 16);
          return Number.isNaN(code) ? token : String.fromCodePoint(code);
        }
        return token;
      }
    }
  });

const splitDottedPath = (raw: string): string[] => {
  const parts: string[] = [];
  let current = '';
  let quote: '"' | "'" | undefined;
  let wasBasicQuoted = false;
  let hasQuotedContent = false;
  let escaped = false;

  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i] ?? '';
    if (quote) {
      if (quote === '"' && !escaped && ch === '\\') {
        escaped = true;
        current += ch;
        continue;
      }
      if (!escaped && ch === quote) {
        quote = undefined;
        continue;
      }
      escaped = false;
      current += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      hasQuotedContent = true;
      if (ch === '"') wasBasicQuoted = true;
      continue;
    }
    if (ch === '.') {
      const segment = hasQuotedContent ? current : current.trim();
      if (!segment && !hasQuotedContent) throw new Error('TOML 键路径包含空段');
      parts.push(wasBasicQuoted ? unescapeBasicString(segment) : segment);
      current = '';
      wasBasicQuoted = false;
      hasQuotedContent = false;
      continue;
    }
    current += ch;
  }

  if (quote) throw new Error('TOML 键名引号未闭合');
  const last = hasQuotedContent ? current : current.trim();
  if (!last && !hasQuotedContent) throw new Error('TOML 键路径为空');
  parts.push(wasBasicQuoted ? unescapeBasicString(last) : last);
  return parts;
};

const splitTopLevel = (input: string, separator: string): string[] => {
  const items: string[] = [];
  let current = '';
  let inBasic = false;
  let inLiteral = false;
  let escaped = false;
  let bracketDepth = 0;
  let braceDepth = 0;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i] ?? '';
    if (inBasic) {
      current += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inBasic = false;
      continue;
    }
    if (inLiteral) {
      current += ch;
      if (ch === "'") inLiteral = false;
      continue;
    }
    if (ch === '"') {
      inBasic = true;
      current += ch;
      continue;
    }
    if (ch === "'") {
      inLiteral = true;
      current += ch;
      continue;
    }
    if (ch === '[') bracketDepth += 1;
    else if (ch === ']') bracketDepth -= 1;
    else if (ch === '{') braceDepth += 1;
    else if (ch === '}') braceDepth -= 1;

    if (bracketDepth < 0 || braceDepth < 0) throw new Error('TOML 括号不匹配');
    if (ch === separator && bracketDepth === 0 && braceDepth === 0) {
      items.push(current);
      current = '';
      continue;
    }
    current += ch;
  }

  if (inBasic || inLiteral || bracketDepth !== 0 || braceDepth !== 0) {
    throw new Error('TOML 复合值未闭合');
  }
  if (current.trim()) items.push(current);
  return items;
};

const findKeyEquals = (line: string): number => {
  let quote: '"' | "'" | undefined;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i] ?? '';
    if (quote) {
      if (quote === '"' && !escaped && ch === '\\') {
        escaped = true;
        continue;
      }
      if (!escaped && ch === quote) quote = undefined;
      escaped = false;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '=') return i;
  }
  return -1;
};

const parseValue = (rawValue: string): unknown => {
  const trimmed = rawValue.trim();
  if (!trimmed) throw new Error('TOML 缺少值');

  if (trimmed.startsWith('"""') && trimmed.endsWith('"""') && trimmed.length >= 6) {
    return unescapeBasicString(trimmed.slice(3, -3).replace(/^\r?\n/, ''));
  }
  if (trimmed.startsWith("'''") && trimmed.endsWith("'''") && trimmed.length >= 6) {
    return trimmed.slice(3, -3).replace(/^\r?\n/, '');
  }
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    return unescapeBasicString(trimmed.slice(1, -1));
  }
  if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) {
    return trimmed.slice(1, -1);
  }
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;

  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevel(inner, ',')
      .map((item) => item.trim())
      .filter(Boolean)
      .map((item) => parseValue(item));
  }

  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    const inner = trimmed.slice(1, -1).trim();
    const obj: TomlObject = {};
    if (!inner) return obj;
    for (const pair of splitTopLevel(inner, ',')) {
      const entry = pair.trim();
      if (!entry) continue;
      const eq = findKeyEquals(entry);
      if (eq <= 0) throw new Error('TOML 内联表缺少键值分隔符');
      const keys = splitDottedPath(entry.slice(0, eq).trim());
      assignNested(obj, keys, parseValue(entry.slice(eq + 1)));
    }
    return obj;
  }

  if (/^[+-]?(?:0x[0-9a-fA-F_]+|0o[0-7_]+|0b[01_]+|\d[\d_]*(?:\.[\d_]+)?(?:[eE][+-]?[\d_]+)?)$/.test(trimmed)) {
    const normalized = trimmed.replaceAll('_', '');
    const numeric = Number(normalized);
    if (!Number.isNaN(numeric)) return numeric;
  }

  if (/^\d{4}-\d{2}-\d{2}/.test(trimmed)) return trimmed;

  throw new Error(`无法解析的 TOML 值：${trimmed.slice(0, 32)}`);
};

const ensureTable = (root: TomlObject, keys: readonly string[]): TomlObject => {
  let current: TomlObject = root;
  for (const key of keys) {
    const existing = current[key];
    if (existing === undefined) {
      const created: TomlObject = {};
      current[key] = created;
      current = created;
    } else if (isRecord(existing)) {
      current = existing;
    } else if (Array.isArray(existing) && isRecord(existing.at(-1))) {
      current = existing.at(-1) as TomlObject;
    } else {
      throw new Error(`TOML 表路径冲突：${key}`);
    }
  }
  return current;
};

const ensureArrayTable = (root: TomlObject, keys: readonly string[]): TomlObject => {
  const parent = ensureTable(root, keys.slice(0, -1));
  const last = keys.at(-1);
  if (!last) throw new Error('TOML 数组表名称为空');
  const existing = parent[last];
  const created: TomlObject = {};
  if (existing === undefined) {
    parent[last] = [created];
  } else if (Array.isArray(existing)) {
    existing.push(created);
  } else {
    throw new Error(`TOML 数组表冲突：${last}`);
  }
  return created;
};

const assignNested = (target: TomlObject, keys: readonly string[], value: unknown): void => {
  const parent = ensureTable(target, keys.slice(0, -1));
  const last = keys.at(-1);
  if (!last) throw new Error('TOML 键名为空');
  parent[last] = value;
};

const isBalancedExpression = (expr: string): boolean => {
  const trimmed = expr.trim();
  if (trimmed.startsWith('"""') && !(trimmed.endsWith('"""') && trimmed.length >= 6)) return false;
  if (trimmed.startsWith("'''") && !(trimmed.endsWith("'''") && trimmed.length >= 6)) return false;
  if (trimmed.startsWith('"""') || trimmed.startsWith("'''")) return true;

  let inBasic = false;
  let inLiteral = false;
  let escaped = false;
  let brackets = 0;
  let braces = 0;

  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i] ?? '';
    if (inBasic) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inBasic = false;
      continue;
    }
    if (inLiteral) {
      if (ch === "'") inLiteral = false;
      continue;
    }
    if (ch === '"') inBasic = true;
    else if (ch === "'") inLiteral = true;
    else if (ch === '[') brackets += 1;
    else if (ch === ']') brackets -= 1;
    else if (ch === '{') braces += 1;
    else if (ch === '}') braces -= 1;
  }

  return !inBasic && !inLiteral && brackets === 0 && braces === 0;
};

export function parseToml(content: string): TomlObject {
  const root: TomlObject = {};
  let currentSection: TomlObject = root;
  const lines = content.replace(/^\uFEFF/, '').split(/\r?\n/);

  let index = 0;
  while (index < lines.length) {
    const rawLine = lines[index] ?? '';
    index += 1;
    const cleaned = stripInlineComment(rawLine).trim();
    if (!cleaned) continue;

    if (cleaned.startsWith('[[') && cleaned.endsWith(']]')) {
      const header = cleaned.slice(2, -2).trim();
      currentSection = ensureArrayTable(root, splitDottedPath(header));
      continue;
    }
    if (cleaned.startsWith('[') && cleaned.endsWith(']')) {
      const header = cleaned.slice(1, -1).trim();
      currentSection = ensureTable(root, splitDottedPath(header));
      continue;
    }

    const eq = findKeyEquals(rawLine);
    if (eq <= 0) throw new Error(`无效的 TOML 语句（第 ${index} 行）`);
    const keyPart = rawLine.slice(0, eq).trim();
    let valuePart = rawLine.slice(eq + 1);
    const trimmedStart = valuePart.trimStart();
    const isMultilineString = trimmedStart.startsWith('"""') || trimmedStart.startsWith("'''");
    if (!isMultilineString) valuePart = stripInlineComment(valuePart);

    while (!isBalancedExpression(valuePart) && index < lines.length) {
      const nextRaw = lines[index] ?? '';
      index += 1;
      valuePart += `\n${isMultilineString ? nextRaw : stripInlineComment(nextRaw)}`;
    }

    const keys = splitDottedPath(keyPart);
    assignNested(currentSection, keys, parseValue(valuePart));
  }

  return root;
}
