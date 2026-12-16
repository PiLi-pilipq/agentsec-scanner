export type JsoncNode =
  | JsoncObjectNode
  | JsoncArrayNode
  | JsoncPrimitiveNode;

export interface JsoncObjectNode {
  kind: 'object';
  start: number;
  end: number;
  properties: JsoncPropertyNode[];
}

export interface JsoncPropertyNode {
  key: string;
  keyStart: number;
  keyEnd: number;
  colonIndex: number;
  value: JsoncNode;
  commaIndex?: number;
}

export interface JsoncArrayNode {
  kind: 'array';
  start: number;
  end: number;
  elements: Array<{ node: JsoncNode; commaIndex?: number }>;
}

export interface JsoncPrimitiveNode {
  kind: 'primitive';
  start: number;
  end: number;
  value: string | number | boolean | null;
}

export interface TextEdit {
  start: number;
  end: number;
  text: string;
}

export interface JsoncDocument {
  rawText: string;
  root: JsoncObjectNode;
  data: Record<string, unknown>;
  isStrictJson: boolean;
  eol: '\r\n' | '\n';
  indentUnit: string;
  trailingNewline: boolean;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

export function detectJsonStyle(rawText: string): {
  eol: '\r\n' | '\n';
  indentUnit: string;
  trailingNewline: boolean;
} {
  const eol: '\r\n' | '\n' = rawText.includes('\r\n') ? '\r\n' : '\n';
  const trailingNewline = /\r?\n$/.test(rawText);
  const lines = rawText.split(/\r?\n/);
  let indentUnit = '  ';
  for (const line of lines) {
    const trimmed = line.trimStart();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) {
      continue;
    }
    const match = /^([ \t]+)"/.exec(line);
    if (match?.[1]) {
      const ws = match[1];
      indentUnit = ws.startsWith('\t')
        ? '\t'
        : ' '.repeat(Math.min(8, Math.max(1, ws.length)));
      break;
    }
  }
  return { eol, indentUnit, trailingNewline };
}

export function formatJsonPreservingStyle(obj: Record<string, unknown>, originalText: string): string {
  const { eol, indentUnit, trailingNewline } = detectJsonStyle(originalText);
  const body = JSON.stringify(obj, null, indentUnit).replace(/\n/g, eol);
  return trailingNewline ? `${body}${eol}` : body;
}

export function parseJsoncDocument(rawText: string): JsoncDocument {
  const hasBom = rawText.startsWith('\uFEFF');
  let cursor = hasBom ? 1 : 0;
  const len = rawText.length;

  const skipTrivia = (): void => {
    while (cursor < len) {
      const ch = rawText.charCodeAt(cursor);
      // Whitespace
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        cursor += 1;
        continue;
      }
      // Comments
      if (ch === 0x2f && cursor + 1 < len) {
        const next = rawText.charCodeAt(cursor + 1);
        if (next === 0x2f) {
          cursor += 2;
          while (cursor < len && rawText.charCodeAt(cursor) !== 0x0a && rawText.charCodeAt(cursor) !== 0x0d) {
            cursor += 1;
          }
          continue;
        }
        if (next === 0x2a) {
          const closeIdx = rawText.indexOf('*/', cursor + 2);
          if (closeIdx < 0) {
            throw new Error('JSONC 块注释未闭合。');
          }
          cursor = closeIdx + 2;
          continue;
        }
      }
      break;
    }
  };

  const parseStringToken = (): { value: string; start: number; end: number } => {
    const start = cursor;
    if (rawText[cursor] !== '"') {
      throw new Error(`JSONC 解析错误：位置 ${cursor} 期望字符串引号。`);
    }
    cursor += 1;
    while (cursor < len) {
      const ch = rawText[cursor];
      if (ch === '\\') {
        cursor += 2;
        continue;
      }
      if (ch === '"') {
        cursor += 1;
        const rawLiteral = rawText.slice(start, cursor);
        const value = JSON.parse(rawLiteral) as string;
        return { value, start, end: cursor };
      }
      cursor += 1;
    }
    throw new Error('JSONC 字符串未闭合。');
  };

  const parseValue = (): JsoncNode => {
    skipTrivia();
    if (cursor >= len) {
      throw new Error('JSONC 意外结束。');
    }
    const ch = rawText[cursor];
    if (ch === '{') return parseObject();
    if (ch === '[') return parseArray();
    if (ch === '"') {
      const str = parseStringToken();
      return { kind: 'primitive', start: str.start, end: str.end, value: str.value };
    }
    const start = cursor;
    while (
      cursor < len
      && !/[\s,\]}\/]/.test(rawText[cursor] ?? '')
    ) {
      cursor += 1;
    }
    const token = rawText.slice(start, cursor);
    if (!token) {
      throw new Error(`JSONC 解析错误：位置 ${start} 出现非法字符。`);
    }
    const parsed = JSON.parse(token) as number | boolean | null;
    return { kind: 'primitive', start, end: cursor, value: parsed };
  };

  const parseObject = (): JsoncObjectNode => {
    const start = cursor;
    cursor += 1; // '{'
    const properties: JsoncPropertyNode[] = [];
    skipTrivia();
    while (cursor < len && rawText[cursor] !== '}') {
      const keyToken = parseStringToken();
      skipTrivia();
      if (rawText[cursor] !== ':') {
        throw new Error(`JSONC 对象属性 ${keyToken.value} 缺少冒号。`);
      }
      const colonIndex = cursor;
      cursor += 1;
      const value = parseValue();
      skipTrivia();
      let commaIndex: number | undefined;
      if (rawText[cursor] === ',') {
        commaIndex = cursor;
        cursor += 1;
        skipTrivia();
      }
      properties.push({
        key: keyToken.value,
        keyStart: keyToken.start,
        keyEnd: keyToken.end,
        colonIndex,
        value,
        ...(commaIndex !== undefined ? { commaIndex } : {}),
      });
    }
    if (rawText[cursor] !== '}') {
      throw new Error('JSONC 对象缺少闭合花括号。');
    }
    cursor += 1;
    return { kind: 'object', start, end: cursor, properties };
  };

  const parseArray = (): JsoncArrayNode => {
    const start = cursor;
    cursor += 1; // '['
    const elements: Array<{ node: JsoncNode; commaIndex?: number }> = [];
    skipTrivia();
    while (cursor < len && rawText[cursor] !== ']') {
      const node = parseValue();
      skipTrivia();
      let commaIndex: number | undefined;
      if (rawText[cursor] === ',') {
        commaIndex = cursor;
        cursor += 1;
        skipTrivia();
      }
      elements.push({
        node,
        ...(commaIndex !== undefined ? { commaIndex } : {}),
      });
    }
    if (rawText[cursor] !== ']') {
      throw new Error('JSONC 数组缺少闭合方括号。');
    }
    cursor += 1;
    return { kind: 'array', start, end: cursor, elements };
  };

  skipTrivia();
  if (rawText[cursor] !== '{') {
    throw new Error('目标配置文件根节点不是有效 JSON/JSONC 对象。');
  }
  const root = parseObject();
  skipTrivia();
  if (cursor < len) {
    throw new Error('目标配置文件根节点后存在多余非注释内容。');
  }

  const toPlain = (node: JsoncNode): unknown => {
    if (node.kind === 'primitive') return node.value;
    if (node.kind === 'array') return node.elements.map((el) => toPlain(el.node));
    const out: Record<string, unknown> = {};
    for (const prop of node.properties) {
      out[prop.key] = toPlain(prop.value);
    }
    return out;
  };

  let isStrictJson = false;
  try {
    const strictParsed = JSON.parse(hasBom ? rawText.slice(1) : rawText);
    isStrictJson = isRecord(strictParsed);
  } catch {
    isStrictJson = false;
  }

  const style = detectJsonStyle(rawText);
  return {
    rawText,
    root,
    data: toPlain(root) as Record<string, unknown>,
    isStrictJson,
    ...style,
  };
}

const getLineIndentAt = (rawText: string, index: number): string => {
  const lineStart = rawText.lastIndexOf('\n', Math.max(0, index - 1)) + 1;
  const match = /^[ \t]*/.exec(rawText.slice(lineStart, index));
  return match?.[0] ?? '';
};

const isMultiLineSpan = (rawText: string, start: number, end: number): boolean =>
  rawText.slice(start, end).includes('\n');

const formatValueSnippet = (
  value: unknown,
  baseIndent: string,
  indentUnit: string,
  eol: string,
  preferInlineArray = false,
): string => {
  if (
    preferInlineArray
    && Array.isArray(value)
    && value.every((item) => typeof item !== 'object' || item === null)
  ) {
    const inline = `[${value.map((item) => JSON.stringify(item)).join(', ')}]`;
    if (inline.length <= 100) return inline;
  }
  const raw = JSON.stringify(value, null, indentUnit);
  const lines = raw.split('\n');
  if (lines.length <= 1) return raw;
  return lines
    .map((line, idx) => (idx === 0 ? line : `${baseIndent}${line}`))
    .join(eol);
};

export function findObjectProperty(
  objNode: JsoncObjectNode,
  key: string,
): JsoncPropertyNode | undefined {
  for (let i = objNode.properties.length - 1; i >= 0; i -= 1) {
    if (objNode.properties[i]?.key === key) return objNode.properties[i];
  }
  return undefined;
}

export function findNestedObjectNode(
  root: JsoncObjectNode,
  segments: readonly string[],
): JsoncObjectNode | undefined {
  let current: JsoncObjectNode = root;
  for (const seg of segments) {
    const prop = findObjectProperty(current, seg);
    if (!prop || prop.value.kind !== 'object') return undefined;
    current = prop.value;
  }
  return current;
}

export function buildSetPropertyEdits(
  doc: JsoncDocument,
  objNode: JsoncObjectNode,
  key: string,
  newValue: unknown,
): TextEdit[] {
  const existing = findObjectProperty(objNode, key);
  if (existing) {
    const lineIndent = getLineIndentAt(doc.rawText, existing.keyStart);
    const wasInlineArray = existing.value.kind === 'array'
      && !isMultiLineSpan(doc.rawText, existing.value.start, existing.value.end);
    const formatted = formatValueSnippet(newValue, lineIndent, doc.indentUnit, doc.eol, wasInlineArray);
    return [{
      start: existing.value.start,
      end: existing.value.end,
      text: formatted,
    }];
  }

  const objIndent = getLineIndentAt(doc.rawText, objNode.start);
  const childIndent = objNode.properties[0]
    ? getLineIndentAt(doc.rawText, objNode.properties[0].keyStart)
    : `${objIndent}${doc.indentUnit}`;
  const multiLine = isMultiLineSpan(doc.rawText, objNode.start, objNode.end);
  const formatted = formatValueSnippet(newValue, childIndent, doc.indentUnit, doc.eol, true);

  if (objNode.properties.length === 0) {
    const insertPos = objNode.end - 1;
    if (!multiLine) {
      return [{
        start: objNode.start,
        end: objNode.end,
        text: `{${doc.eol}${childIndent}${JSON.stringify(key)}: ${formatted}${doc.eol}${objIndent}}`,
      }];
    }
    return [{
      start: insertPos,
      end: insertPos,
      text: `${childIndent}${JSON.stringify(key)}: ${formatted}${doc.eol}${objIndent}`,
    }];
  }

  const lastProp = objNode.properties[objNode.properties.length - 1]!;
  if (!multiLine) {
    if (lastProp.commaIndex !== undefined) {
      return [{
        start: lastProp.commaIndex + 1,
        end: lastProp.commaIndex + 1,
        text: ` ${JSON.stringify(key)}: ${formatted}`,
      }];
    }
    return [{
      start: lastProp.value.end,
      end: lastProp.value.end,
      text: `, ${JSON.stringify(key)}: ${formatted}`,
    }];
  }

  const edits: TextEdit[] = [];
  if (lastProp.commaIndex === undefined) {
    edits.push({
      start: lastProp.value.end,
      end: lastProp.value.end,
      text: ',',
    });
  }

  // Advance past any trailing whitespace or same-line comment after the last property before inserting a newline.
  let insertAt = lastProp.commaIndex !== undefined ? lastProp.commaIndex + 1 : lastProp.value.end;
  const maxPos = objNode.end - 1;
  while (insertAt < maxPos) {
    const ch = doc.rawText[insertAt];
    if (ch === '\r' || ch === '\n') break;
    insertAt += 1;
  }

  edits.push({
    start: insertAt,
    end: insertAt,
    text: `${doc.eol}${childIndent}${JSON.stringify(key)}: ${formatted}`,
  });
  return edits;
}

export function buildDeletePropertyEdits(
  doc: JsoncDocument,
  objNode: JsoncObjectNode,
  key: string,
): TextEdit[] {
  const idx = objNode.properties.findIndex((p) => p.key === key);
  if (idx < 0) return [];
  const prop = objNode.properties[idx]!;
  const edits: TextEdit[] = [];

  let removeStart = prop.keyStart;
  const lineStart = doc.rawText.lastIndexOf('\n', Math.max(0, prop.keyStart - 1)) + 1;
  if (/^[ \t]*$/.test(doc.rawText.slice(lineStart, prop.keyStart))) {
    if (lineStart >= 2 && doc.rawText.slice(lineStart - 2, lineStart) === '\r\n') {
      removeStart = lineStart - 2;
    } else if (lineStart >= 1 && doc.rawText[lineStart - 1] === '\n') {
      removeStart = lineStart - 1;
    }
  }

  let removeEnd = prop.commaIndex !== undefined ? prop.commaIndex + 1 : prop.value.end;
  if (prop.commaIndex === undefined && idx > 0) {
    const prev = objNode.properties[idx - 1]!;
    if (prev.commaIndex !== undefined) {
      edits.push({ start: prev.commaIndex, end: prev.commaIndex + 1, text: '' });
    }
  } else if (prop.commaIndex !== undefined && removeStart === prop.keyStart) {
    while (removeEnd < objNode.end - 1 && (doc.rawText[removeEnd] === ' ' || doc.rawText[removeEnd] === '\t')) {
      removeEnd += 1;
    }
  }

  edits.push({ start: removeStart, end: removeEnd, text: '' });
  return edits;
}

export function applyJsoncEdits(doc: JsoncDocument, edits: readonly TextEdit[]): string {
  if (edits.length === 0) return doc.rawText;
  const sorted = [...edits].sort((a, b) => (b.start - a.start) || (b.end - a.end));
  let output = doc.rawText;
  for (const edit of sorted) {
    output = `${output.slice(0, edit.start)}${edit.text}${output.slice(edit.end)}`;
  }
  // Validate resulting JSONC syntax and strict-JSON invariance.
  const reparsed = parseJsoncDocument(output);
  if (doc.isStrictJson && !reparsed.isStrictJson) {
    return formatJsonPreservingStyle(reparsed.data, doc.rawText);
  }
  return output;
}

export type McpAstContainerKind =
  | 'mcpServers'
  | 'vscode-servers'
  | 'opencode-mcp'
  | 'project-mcpServers';

export function locateMcpServerAstNode(
  root: JsoncObjectNode,
  serverName: string,
): { serverNode: JsoncObjectNode; containerKind: McpAstContainerKind } | undefined {
  for (const mapKey of ['mcpServers', 'mcp_servers', 'context_servers'] as const) {
    const mapProp = findObjectProperty(root, mapKey);
    if (mapProp?.value.kind === 'object') {
      const srvProp = findObjectProperty(mapProp.value, serverName);
      if (srvProp?.value.kind === 'object') {
        return { serverNode: srvProp.value, containerKind: 'mcpServers' };
      }
    }
  }

  const serversProp = findObjectProperty(root, 'servers');
  if (serversProp?.value.kind === 'object') {
    const srvProp = findObjectProperty(serversProp.value, serverName);
    if (srvProp?.value.kind === 'object') {
      return { serverNode: srvProp.value, containerKind: 'vscode-servers' };
    }
  } else if (serversProp?.value.kind === 'array') {
    for (let i = 0; i < serversProp.value.elements.length; i += 1) {
      const el = serversProp.value.elements[i]?.node;
      if (el?.kind !== 'object') continue;
      const nameProp = findObjectProperty(el, 'name') ?? findObjectProperty(el, 'url');
      const label = nameProp?.value.kind === 'primitive' && nameProp.value.value !== null
        ? String(nameProp.value.value)
        : `server-${i}`;
      if (label === serverName) {
        return { serverNode: el, containerKind: 'vscode-servers' };
      }
    }
  }

  const mcpProp = findObjectProperty(root, 'mcp');
  if (mcpProp?.value.kind === 'object') {
    const nestedServers = findObjectProperty(mcpProp.value, 'servers');
    if (nestedServers?.value.kind === 'object') {
      const srvProp = findObjectProperty(nestedServers.value, serverName);
      if (srvProp?.value.kind === 'object') {
        return { serverNode: srvProp.value, containerKind: 'vscode-servers' };
      }
    } else if (nestedServers?.value.kind === 'array') {
      for (let i = 0; i < nestedServers.value.elements.length; i += 1) {
        const el = nestedServers.value.elements[i]?.node;
        if (el?.kind !== 'object') continue;
        const nameProp = findObjectProperty(el, 'name') ?? findObjectProperty(el, 'url');
        const label = nameProp?.value.kind === 'primitive' && nameProp.value.value !== null
          ? String(nameProp.value.value)
          : `server-${i}`;
        if (label === serverName) {
          return { serverNode: el, containerKind: 'vscode-servers' };
        }
      }
    }
    const directSrv = findObjectProperty(mcpProp.value, serverName);
    if (directSrv?.value.kind === 'object') {
      return { serverNode: directSrv.value, containerKind: 'opencode-mcp' };
    }
  }

  if (serverName.startsWith('project:') && serverName.includes('/')) {
    const slashIdx = serverName.indexOf('/');
    const label = serverName.slice('project:'.length, slashIdx);
    const subName = serverName.slice(slashIdx + 1);
    const projectsProp = findObjectProperty(root, 'projects');
    if (projectsProp?.value.kind === 'object') {
      for (const projProp of projectsProp.value.properties) {
        if (projProp.value.kind !== 'object') continue;
        const normalizedKey = projProp.key.replaceAll('\\', '/').replace(/\/+$/, '');
        const base = normalizedKey.split('/').pop() || 'project';
        if (base !== label) continue;
        const mcpMap = findObjectProperty(projProp.value, 'mcpServers');
        if (mcpMap?.value.kind === 'object') {
          const srvProp = findObjectProperty(mcpMap.value, subName);
          if (srvProp?.value.kind === 'object') {
            return { serverNode: srvProp.value, containerKind: 'project-mcpServers' };
          }
        }
      }
    }
  }

  return undefined;
}
