# Asset discovery and identification

This module provides user-selected directory traversal, offline candidate identification (v2), noise filtering, and AI-BOM asset exposure posture profiling. It complements the existing Scanner discovery adapters and `asset-inventory` security analysis; it does not replace or overwrite either.

## Test

From the repository root:

```powershell
npm run --silent test:traversal
```

The CLI asks for a path, limits, optional exclusions, and whether to export a JSONL report. It does not use a fixed test path. Reports are created under the repository's `traversal-reports/` directory and include `asset-posture` risk-tier summaries alongside traversal and identification records.

## Capabilities (v2)

- **17 supported AI agents & skill hubs** (aligned with `discovery.ts` `adapterId`s): `openclaw`, `claude-code`, `claude-desktop`, `cursor`, `codex`, `gemini-cli`, `antigravity`, `windsurf`, `trae`, `qoder`, `github-copilot`, `kiro`, `cline`, `roo-code`, `continue`, `opencode`, and `agent-skills-hub` (`.agents`).
- **12 core static asset kinds**: `agent-directory`, `configuration`, `instruction`, `hook`, `skill`, `mcp`, `subagent`, `plugin`, `memory`, `dependency-manifest`, `application-entry`, and `archive`.
- **AI-BOM asset posture profiling (`asset-profile.ts`)**: classifies actionable assets into 3 exposure tiers (Execution / Instruction & Extension / Data & Supply-Chain), separates noise (`example` / `dependency-package` / `background` / `archive`), generates actionable scan recommendations, and formats both terminal summaries and Markdown reports.

## Boundaries

- Traversal includes hidden, cache, and dependency directories unless explicitly excluded. It skips symbolic links and Windows junctions, records inaccessible entries, and reports early stops separately from a completed walk with skipped coverage.
- Recognition v2 reads only bounded configuration, instruction, hook, plugin, and sub-agent metadata files. It does not execute programs, scripts, hooks, skills, contact MCP servers, read credential files (`auth.json`), or use the network.
- Recognition records are candidates and evidence, not proof of installation, authenticity, enablement, or safety.
- Identification output may contain local paths. It stays local; users choose whether to export it.
- Installer, cache, project, dependency, sample, and user-configuration assets remain separately classified. An asset count is not an installed-agent count.

## Existing scanner integration boundary

- `src/worker/discovery.ts`: multi-Agent system discovery (38+ adapters) and target registration; delegates to `asset-discovery` in `registerDirectoryTargets()` / `registerManualSingleTarget()` with bounded limits (`4,000` entries / depth `5` / `2.5s`) when users manually add non-standard or multi-instance directories via "添加目录".
- `src/worker/asset-inventory.ts`: security scanner's MCP, Skill, extension, and sub-agent inventory.
- `src/worker/asset-discovery/`: bounded selected-directory traversal, feature recognition, noise filtering (`example`/`dependency-package`/`cache`), instance grouping, AI-BOM posture profiling, and standalone local test report CLI (`npm run test:traversal`).
- See [docs/static-scan-asset-blueprint.md](../../../docs/static-scan-asset-blueprint.md) for the full static security scanning core asset taxonomy and roadmap.
