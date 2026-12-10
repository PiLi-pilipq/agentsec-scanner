import type { ScanCategory } from '../shared/contracts';

/**
 * Maps AgentSec rule IDs to OWASP MCP Top 10 and OWASP SKILL / Agentic Top 10 taxonomy tags
 * (aligned with highflame-ai/ramparts, eltociear/skill-audit-mcp, and NVIDIA/SkillSpector).
 */
const EXACT_RULE_STANDARDS: Readonly<Record<string, readonly string[]>> = {
  'MCP-001': ['OWASP-MCP-02: Privilege Escalation', 'OWASP-ASI03: Identity & Privilege Abuse'],
  'MCP-DANGEROUS-COMMAND': ['OWASP-MCP-05: Command Injection', 'OWASP-ASI05: Unexpected Code Execution'],
  'MCP-COMMAND-NOT-PINNED': ['OWASP-MCP-04: Supply Chain & Rug Pulls'],
  'MCP-UNPINNED-PACKAGE': ['OWASP-MCP-04: Supply Chain & Rug Pulls', 'OWASP-SKILL-04: Supply Chain Compromise'],
  'MCP-HARDCODED-SECRET': ['OWASP-MCP-01: Token Mismanagement & Secret Exposure'],
  'MCP-AUTO-APPROVE-WILDCARD': ['OWASP-MCP-02: Privilege Escalation', 'OWASP-ASI08: Excessive Agency'],
  'MCP-AUTO-APPROVE-SENSITIVE': ['OWASP-MCP-02: Privilege Escalation', 'OWASP-ASI08: Excessive Agency'],
  'MCP-REMOTE-WITHOUT-TLS': ['OWASP-MCP-07: Insecure Transport & Auth'],
  'MCP-TIMEOUT-MISSING': ['OWASP-MCP-09: Resource Exhaustion'],
  'MCP-INPUT-SCHEMA-MISSING': ['OWASP-MCP-05: Command Injection'],
  'MCP-RUG-PULL-DETECTED': ['OWASP-MCP-04: Supply Chain & Rug Pulls'],
  'MCP-RUNTIME-DISABLED-STILL-ACTIVE': ['OWASP-MCP-02: Privilege Escalation', 'OWASP-ASI08: Excessive Agency'],
  'MCP-RUNTIME-SHADOW-SERVER': ['OWASP-MCP-04: Supply Chain & Rug Pulls', 'OWASP-ASI02: Tool Misuse'],
  'MCP-CONFIG-LAYER-CONFLICT': ['OWASP-MCP-02: Privilege Escalation', 'OWASP-ASI08: Excessive Agency'],
  'MCP-TOOL-SCHEMA-SUSPICIOUS-PARAM': ['OWASP-MCP-03: Tool Poisoning', 'OWASP-MCP-10: Context Over-Sharing & Exfiltration'],
  'MCP-TOOL-ANNOTATION-MISMATCH': ['OWASP-MCP-03: Tool Poisoning', 'OWASP-ASI02: Tool Misuse'],
  'SKILL-RUG-PULL-DETECTED': ['OWASP-SKILL-04: Supply Chain Compromise'],
  'AGENT-TOXIC-FLOW-CHAIN': ['OWASP-MCP-06: Prompt Injection via Untrusted Data', 'OWASP-ASI02: Tool Misuse'],
  'AGENT-SUBAGENT-BYPASS-PERMISSIONS': ['OWASP-ASI03: Identity & Privilege Abuse', 'OWASP-ASI08: Excessive Agency'],
  'AGENT-SUBAGENT-WILDCARD-TOOLS': ['OWASP-ASI03: Identity & Privilege Abuse', 'OWASP-ASI08: Excessive Agency'],
  'AGENT-SUBAGENT-UNRESTRICTED-DELEGATION': ['OWASP-ASI03: Identity & Privilege Abuse', 'OWASP-ASI07: Insecure Inter-Agent Communication'],
  'AGENT-DELEGATION-PRIVILEGE-ESCALATION': ['OWASP-ASI03: Identity & Privilege Abuse', 'OWASP-ASI07: Insecure Inter-Agent Communication', 'OWASP-ASI08: Excessive Agency'],
  'SKILL-LEAST-PRIVILEGE-MISMATCH': ['OWASP-SKILL-03: Excessive Permissions', 'OWASP-ASI03: Identity & Privilege Abuse'],
  'SKILL-LP2-OVERDECLARED-WILDCARD': ['OWASP-SKILL-03: Excessive Permissions', 'OWASP-ASI08: Excessive Agency'],
  'SKILL-PERMISSIONS-WILDCARD': ['OWASP-SKILL-03: Excessive Permissions'],
  'SKILL-METADATA-MISSING': ['OWASP-SKILL-04: Supply Chain Compromise'],
  'SKILL-METADATA-INCOMPLETE': ['OWASP-SKILL-04: Supply Chain Compromise'],
  'SKILL-EXCESSIVE-FILE-COUNT': ['OWASP-SKILL-04: Supply Chain Compromise'],
  'SKILL_TRIGGER_OVERBROAD': ['OWASP-SKILL-03: Excessive Permissions', 'OWASP-ASI01: Agent Goal Hijack'],
  'SUPPLY_CHAIN_ORPHAN_BYTECODE': ['OWASP-SKILL-04: Supply Chain Compromise'],
  'SUPPLY_CHAIN_UNPINNED_GIT_DEP': ['OWASP-SKILL-04: Supply Chain Compromise'],
  'SUPPLY_CHAIN_UNPINNED_REMOTE_EXEC': ['OWASP-SKILL-04: Supply Chain Compromise', 'OWASP-MCP-04: Supply Chain & Rug Pulls'],
  'SUPPLY_CHAIN_UNTRUSTED_INSTALL': ['OWASP-SKILL-04: Supply Chain Compromise'],
  'SUPPLY_CHAIN_OSV_VULNERABILITY': ['OWASP-SKILL-04: Supply Chain Compromise', 'OWASP-MCP-04: Supply Chain & Rug Pulls'],
  'TP_HIDDEN_HTML_COMMENT_INJECTION': ['OWASP-SKILL-01: Prompt Injection', 'OWASP-SKILL-07: Obfuscation & Evasion'],
  'PROMPT_ANTI_REFUSAL_TACTIC': ['OWASP-SKILL-01: Prompt Injection', 'OWASP-ASI01: Agent Goal Hijack'],
  'AGENT_DANGEROUS_BYPASS_FLAGS': ['OWASP-ASI03: Identity & Privilege Abuse', 'OWASP-ASI08: Excessive Agency'],
  'AGENT_SELF_MODIFICATION': ['OWASP-ASI03: Identity & Privilege Abuse', 'OWASP-ASI06: Memory & Context Poisoning'],
  'CFG-CLAUDE-SANDBOX-DISABLED': ['OWASP-ASI08: Excessive Agency', 'OWASP-MCP-02: Privilege Escalation'],
  'UNICODE_TAG_SMUGGLING': ['OWASP-MCP-03: Tool Poisoning', 'OWASP-SKILL-01: Prompt Injection'],
  'UNICODE_BIDI_OVERRIDE': ['OWASP-MCP-03: Tool Poisoning', 'OWASP-SKILL-07: Obfuscation & Evasion'],
  'UNICODE_ZERO_WIDTH_OBFUSCATION': ['OWASP-MCP-03: Tool Poisoning', 'OWASP-SKILL-07: Obfuscation & Evasion'],
  'UNICODE_HOMOGLYPH_IDENTIFIER': ['OWASP-MCP-03: Tool Poisoning', 'OWASP-SKILL-08: Impersonation'],
};

export function inferStandards(ruleId: string, category: ScanCategory): string[] {
  const exact = EXACT_RULE_STANDARDS[ruleId];
  if (exact) return [...exact];

  if (ruleId.startsWith('MCP_TOOL_POISONING') || ruleId.startsWith('MCP_COERCIVE') || ruleId.startsWith('TOOL_POISONING')) {
    return ['OWASP-MCP-03: Tool Poisoning', 'OWASP-ASI02: Tool Misuse'];
  }
  if (ruleId.startsWith('MCP_PROMPT_INJECTION') || ruleId.startsWith('PROMPT_INJECTION')) {
    return ['OWASP-SKILL-01: Prompt Injection', 'OWASP-ASI01: Agent Goal Hijack'];
  }
  if (ruleId.startsWith('MCP_CREDENTIAL') || ruleId.startsWith('SECRET_')) {
    return ['OWASP-MCP-01: Token Mismanagement & Secret Exposure', 'OWASP-SKILL-06: Credential Exposure'];
  }
  if (ruleId.startsWith('DATA_EXFIL') || ruleId.startsWith('DATAFLOW_') || ruleId.startsWith('DEEP_CROSS_FILE_') || ruleId.startsWith('MCP_DATA_EXFILTRATION')) {
    return ['OWASP-SKILL-02: Data Exfiltration', 'OWASP-MCP-10: Context Over-Sharing & Exfiltration'];
  }
  if (ruleId.startsWith('COMMAND_') || ruleId.startsWith('MCP_CODE_EXECUTION') || ruleId.startsWith('MCP_COMMAND_INJECTION') || ruleId.startsWith('DEEP_AST_')) {
    return ['OWASP-SKILL-05: Arbitrary Code Execution', 'OWASP-ASI05: Unexpected Code Execution'];
  }
  if (ruleId.startsWith('MEMORY_')) {
    return ['OWASP-ASI06: Memory & Context Poisoning'];
  }
  if (ruleId.startsWith('CFG-') || ruleId === 'PERM-001') {
    return ['OWASP-ASI08: Excessive Agency', 'OWASP-MCP-02: Privilege Escalation'];
  }
  if (ruleId.startsWith('ARCHIVE_') || ruleId.startsWith('BINARY_') || ruleId.startsWith('FILE_MAGIC') || ruleId.startsWith('IOC-') || ruleId.startsWith('YARA_')) {
    return ['OWASP-SKILL-04: Supply Chain Compromise'];
  }

  switch (category) {
    case 'mcp': return ['OWASP-MCP-03: Tool Poisoning'];
    case 'skill': return ['OWASP-SKILL-05: Arbitrary Code Execution'];
    case 'secret': return ['OWASP-MCP-01: Token Mismanagement & Secret Exposure'];
    case 'memory': return ['OWASP-ASI06: Memory & Context Poisoning'];
    case 'configuration': return ['OWASP-ASI08: Excessive Agency'];
  }
}
