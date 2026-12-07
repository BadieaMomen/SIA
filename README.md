# SIA — Security Intelligence Agent

**SIA** is a modular, educational, and extensible AI Agent system for **authorized security information gathering, evidence preservation, and vulnerability intelligence**.

> [!IMPORTANT]
> SIA is designed strictly for **authorized security assessments**. It enforces explicit target allowlists, prohibits arbitrary shell execution by the LLM, and performs no exploitation or destructive actions.

---

## Project Structure

```text
.
├── README.md                    # Main project documentation
├── .gitignore                   # Excludes scan outputs, evidence, and Python cache
├── Dockerfile                   # Isolated Kali Linux + Nmap container image
├── nmap.bat / nmap.ps1          # Helper scripts for running containerized Nmap manually
├── scans/                       # Local output directory for Nmap scans (git-ignored)
└── SIA/                         # Core Security Intelligence Agent Python package
    ├── pyproject.toml           # Package metadata & minimal dependencies (pydantic)
    ├── Agents.md                # Engineering & learning principles
    ├── security.md              # Mandatory security rules
    ├── add-tools/SKILLs.md      # Guide for adding new independent tools
    ├── src/sia/
    │   ├── models/              # Pydantic contracts: Task, Evidence, Observation, Finding
    │   ├── observability/       # Structured JSON logger with automatic secret redaction
    │   ├── safety/              # [Planned] ScopeValidator, PolicyEngine, execution limits
    │   ├── storage/             # [Planned] Immutable EvidenceStore (SHA-256)
    │   ├── tools/               # [Planned] BaseTool interface, ToolRegistry, independent tools
    │   ├── pipeline/            # [Planned] Normalization pipeline (XML, JSON, CSV -> Observation)
    │   ├── intelligence/        # [Planned] Provider-agnostic LLMProvider (Ollama) + RuleEngine
    │   ├── core/                # [Planned] Explicit AgentLoop (Plan -> Policy -> Execute -> Evaluate)
    │   └── adapters/            # [Planned] Integration adapter for external reporting systems
    └── tests/
        └── unit/                # Unit tests for core contracts and components
```

---

## The Agent Loop

SIA uses an explicit, state-driven **Agent Loop** rather than an unconstrained LLM chat loop:

```mermaid
flowchart TD
    A["1. Goal & Scope Init"] --> B["2. Planner (Propose Task)"]
    B --> C{"3. Policy Engine Check"}
    C -- "Denied" --> D["Record Rejection & Re-plan / Stop"]
    C -- "Needs Human Approval" --> E["Pause for Explicit Approval"]
    C -- "Approved" --> F["4. Executor (Run Tool from Registry)"]
    F --> G["5. Save Immutable Evidence (Raw + SHA256)"]
    G --> H["6. Normalization Pipeline (JSON/XML/CSV -> Observation)"]
    H --> I["7. Evaluator (RuleEngine + LLM Reasoning -> Findings)"]
    I --> J{"8. Goal Met or Max Steps?"}
    J -- "No" --> B
    J -- "Yes" --> K["9. Export via Reporting Adapter"]
```

---

## Data Contracts & Traceability

Every conclusion in SIA must be traceable back to raw, unmodified tool output:

`Finding` ➔ `Observation` ➔ `Evidence` ➔ `Task`

| Model | Purpose | Key Guarantees |
| :--- | :--- | :--- |
| **`Task`** | Represents a planned unit of work | Tracks lifecycle (`proposed` → `approved`/`rejected` → `running` → `completed`/`failed`) |
| **`Evidence`** | Immutable reference to raw tool output | `frozen=True`, `immutable=True`, validated 64-char `sha256_hash` |
| **`Observation`** | Normalized technical fact | Extracted from `Evidence` without security opinion/inference |
| **`Finding`** | Security inference or hypothesis | Requires non-empty `evidence_ids`, bounded `confidence` (`0.0`–`1.0`), and `requires_verification` |

---

## Security Boundaries

1. **Explicit Allowlist (`ScopeValidator`)**: Only explicitly authorized targets are scanned; everything else is rejected.
2. **No Arbitrary Shell Execution**: The LLM selects a registered tool name and structured arguments only—never `bash` or `powershell` commands.
3. **Non-Bypassable Policy Gate**: Every `Task` must pass `PolicyEngine` before execution. The LLM cannot modify security policies.
4. **Untrusted Data Isolation**: External outputs (banners, HTTP headers, scan results) are treated as untrusted data to mitigate prompt injection.
5. **Version != Vulnerability**: An old software version alone is never treated as proof of an exploitable vulnerability.

---

## Milestones

- [x] **Milestone 1**: Project foundation, Pydantic domain models (`Task`, `Evidence`, `Observation`, `Finding`), and structured JSON logging with secret redaction.
- [ ] **Milestone 2**: `ScopeValidator` & `PolicyEngine` (allowlists, impact levels, execution limits).
- [ ] **Milestone 3**: `BaseTool`, `ToolRegistry`, and immutable `EvidenceStore`.
- [ ] **Milestone 4**: First independent tool (Dockerized `nmap` wrapper) & `Normalization Pipeline` (`XML`, `JSON`, `CSV`).
- [ ] **Milestone 5**: Provider-independent `LLMProvider` (`OllamaProvider`) + deterministic `RuleEngine`.
- [ ] **Milestone 6**: Full `AgentLoop` & CLI runner.
- [ ] **Milestone 7**: `ReportingAdapter` & end-to-end integration tests.

---

## Running Tests

From the repository root:

```powershell
$env:PYTHONPATH = "SIA\src"
python -m unittest discover -s SIA\tests\unit -v
```

---

## Containerized Nmap Helper (Infrastructure)

The root directory includes a Dockerized `nmap` setup (`Dockerfile`, `nmap.ps1`, `nmap.bat`) that blocks local/private targets by default and writes outputs to `scans/` (git-ignored). In **Milestone 4**, SIA will wrap this isolated container as an independent tool behind the `PolicyEngine`.

```powershell
# Example manual usage (outputs saved in scans/)
.\nmap.bat -sV -sC -oX /scans/result.xml example.com
```
