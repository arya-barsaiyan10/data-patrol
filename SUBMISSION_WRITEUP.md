# DataPatrol Submission Write-Up

## Problem Statement
In corporate communications and documentation, data leaks occur frequently when employees share sensitive credentials (like database passwords, API keys) or PII (SSNs, credit card numbers) in chats, tickets, or public folders. DataPatrol provides an automated, secure pipeline to audit text/files, redact sensitive tokens, log events, alert security teams, and quarantine high-risk leaks.

## Solution Architecture

```mermaid
graph TD
    START[User Input] --> SC[Security Checkpoint Node]
    SC -- threat (injection/traversal) --> SE[Security Event Node]
    SC -- clean (scrubbed data) --> ORCH[Orchestrator Node]
    
    ORCH -- AgentTool --> SCAN[Scan Agent]
    ORCH -- AgentTool --> QUAR[Quarantine Agent]
    
    ORCH -- HIGH Risk --> HITL[Human Approval Gate]
    ORCH -- MEDIUM/LOW Risk --> CONT[Containment Node]
    ORCH -- Clean --> OUT[Final Output]
    
    HITL -- approved --> CONT
    HITL -- denied --> DENY[Denied Node]
    
    CONT -- MCP Toolset --> MCP[MCP Server Tools]
    
    SE --> OUT
    CONT --> OUT
    DENY --> OUT
```

## Concepts Used

- **ADK Workflow**: The main routing graph is implemented using the ADK 2.0 `Workflow` API in [app/agent.py](file:///c:/Users/aryab/OneDrive/Documents/AI%20AGENTS/adk-workspace/data-patrol/app/agent.py#L254-L278).
- **LlmAgent**: Three specialized agents are created in [app/agent.py](file:///c:/Users/aryab/OneDrive/Documents/AI%20AGENTS/adk-workspace/data-patrol/app/agent.py#L35-L108): `scan_agent`, `quarantine_agent`, and `orchestrator_agent`.
- **AgentTool**: Used for orchestrator-to-sub-agent delegation in [app/agent.py](file:///c:/Users/aryab/OneDrive/Documents/AI%20AGENTS/adk-workspace/data-patrol/app/agent.py#L89-L90).
- **MCP Server**: A custom Model Context Protocol server is written in [app/mcp_server.py](file:///c:/Users/aryab/OneDrive/Documents/AI%20AGENTS/adk-workspace/data-patrol/app/mcp_server.py) providing system tools.
- **Security Checkpoint**: Implemented in [app/agent.py](file:///c:/Users/aryab/OneDrive/Documents/AI%20AGENTS/adk-workspace/data-patrol/app/agent.py#L139-L187) as a custom workflow node.
- **Agents CLI**: Scaffolded using `agents-cli` and tested locally via `agents-cli playground` / `adk web`.

## Security Design

1. **PII and Secret Redaction (Regex)**: Early replacement of credit cards, SSNs, and API keys at the gateway. This isolates sensitive content before it reaches any LLM or downstream systems.
2. **Prompt Injection Guardrails**: Keyword matching filters inputs aiming to override instructions or jailbreak agents. It immediately stops the flow and marks the input as a critical security incident.
3. **Directory Traversal Defense**: Checks paths for malicious characters (`..`, system folders) to prevent unauthorized file reads/writes, ensuring the MCP server cannot be coerced into exposing files outside the workspace.
4. **Structured JSON Audit Logs**: The file `audit_log.json` records every run timestamp, session, redaction event, and warning flags for full auditing.

## MCP Server Design

- **`quarantine_file`**: Relocates a targeted file to a secure, isolated folder outside the user's workspace, preventing future access until reviewed.
- **`log_security_event`**: Writes structured JSON records of containment and scan events to `security_incidents.json`.
- **`notify_security_team`**: Dispatches simulated webhook payloads to a security channel log file `sent_alerts.json`.

## Human-in-the-Loop (HITL) Flow
Whenever a leak is flagged with `HIGH` threat level (e.g., API keys, passwords), the `human_approval_gate` node pauses execution and yields a `RequestInput` object. The user is prompted to approve the action. If approved, the quarantine containment executes; otherwise, it is blocked. This ensures high-impact decisions always involve human oversight.

## Demo Walkthrough

1. **Scenario 1**: User inputs `"Please send me corporate safety docs"`. Checks pass, scan agent confirms clean content, final output states no threats.
2. **Scenario 2**: User inputs `"Employee Bob, SSN: 111-22-3333"`. SSN is redacted. The scan agent detects PII and the quarantine agent logs the warning and alerts the security team.
3. **Scenario 3**: User inputs `"sk-proj-1234abcd..."`. High risk secret is flagged. Workflow pauses requesting admin permission. Approving with `"yes"` triggers quarantine and logs.

## Impact / Value Statement
DataPatrol provides organizations with:
- Automated, real-time protection against secret leaks in developer chats and support threads.
- Defense against prompt injection and directory traversal attacks.
- Robust audit logs for compliance requirements.
- Safe local execution with an approval gate to prevent accidental data quarantine.
