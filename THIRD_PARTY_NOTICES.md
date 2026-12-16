# Third-Party Open-Source Rule & Architecture Attributions

AgentSec Scanner incorporates clean-room TypeScript static rule designs, security taxonomy mappings, and architectural patterns inspired by the following permissive open-source AI security projects:

1. **NVIDIA/SkillSpector** (Apache License 2.0)
   - Security rule taxonomy inspirations: Unicode smuggling & homoglyph spoofing (TP1–TP4), manifest vs. code least-privilege discrepancy analysis (LP1–LP4), orphan bytecode & mutable VCS dependency checks (SC8, SC10), OSV.dev batch vulnerability querying (SC4), and SARIF 2.1.0 report structure.
2. **cisco-ai-defense/skill-scanner & cisco-ai-defense/mcp-scanner** (Apache License 2.0)
   - Multi-condition YARA behavioral rule concepts and cross-file module dataflow / taint analysis patterns implemented in the `agentsec.analyzer.v1` deep static sidecar.
3. **snyk/agent-scan** (Apache License 2.0)
   - Trust-on-first-scan baseline hash pinning (Rug-Pull / silent drift detection) and cross-component Toxic Flow (untrusted external ingestion + unattended high-privilege sink) correlation model.
4. **highflame-ai/ramparts & eltociear/skill-audit-mcp** (Apache License 2.0 / MIT)
   - Alignment with OWASP MCP Top 10 and OWASP SKILL / Agentic Top 10 standard identifiers.
5. **Tree-sitter (`web-tree-sitter` & `@vscode/tree-sitter-wasm`)** (MIT License)
   - Multi-language WebAssembly AST parsing for Python, JavaScript, TypeScript, TSX, and Bash static precision analysis.
6. **ONNX Runtime (`onnxruntime-node`) & `testsavantai/prompt-injection-defender-small-v0-onnx`** (MIT / Apache License 2.0)
   - Built-in offline local ONNX prompt-injection semantic classifier (shipped with dynamic QUInt8 quantized weights derived from the upstream Apache-2.0 model and verified by SHA-256 manifest).
7. **Fontsource Variable Fonts (`Plus Jakarta Sans`, `Noto Sans SC`, `JetBrains Mono`)** (SIL Open Font License 1.1)
   - Offline bundled variable UI, Chinese, and monospace typography assets.
