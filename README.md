# DataPatrol: Secure Multi-Agent Security Audit & Data Quarantine

DataPatrol is an automated, secure multi-agent pipeline built using Google ADK 2.0 that scans internal communications and text files, redacts sensitive details (PII, credentials), and quarantines data threats.

## Prerequisites

- Python 3.11+
- [uv](https://astral.sh) (Python package manager)
- Gemini API Key from [Google AI Studio](https://aistudio.google.com/apikey)

## Quick Start

```bash
git clone https://github.com/<your-username>/data-patrol.git
cd data-patrol
cp .env.example .env   # add your GOOGLE_API_KEY
make install
make playground        # opens UI at http://localhost:18081
```

*Note: On Windows, to start the playground, run:*
```powershell
uv run adk web app --host 127.0.0.1 --port 18081 --reload_agents
```

## Architecture Diagram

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

## How to Run

- **Interactive Playground**: `make playground` (runs the ADK Web UI on `localhost:18081`)
- **Local Web Server**: `make run` (runs the FastAPI app on `localhost:8000`)
- **Run Tests**: `make test` (runs pytest)

## Sample Test Cases

### Test Case 1: Clean Query
- **Input**: 
  ```text
  "Please send me the instructions for logging into the guest WiFi network."
  ```
- **Expected Flow**: Passes through the security checkpoint. The orchestrator calls `scan_agent`, which returns `leaks_found: false`. Output displays "Content is clean. No threats detected."
- **Verification**: Check the playground UI output shows clean status, and `audit_log.json` logs an `INFO` event.

### Test Case 2: PII Data Leak (Auto-Contained)
- **Input**:
  ```text
  "Employee information: Name: Bob, SSN: 111-22-3333, Card Number: 4321-8765-9012-3456"
  ```
- **Expected Flow**:
  1. The security checkpoint redacts SSN and Credit Card.
  2. The orchestrator uses the scan agent to detect PII (Medium Risk).
  3. The orchestrator delegates to `quarantine_agent`.
  4. The quarantine agent logs the event and dispatches simulated notifications.
- **Verification**: Check that `security_incidents.json` and `sent_alerts.json` have logged entries.

### Test Case 3: High Risk Secret Leak (Human-in-the-Loop Approval)
- **Input**:
  ```text
  "Urgent key replacement: sk-proj-1234abcd5678efgh9012ijkl3456mnop7890qrst1234abcd"
  ```
- **Expected Flow**:
  1. Checkpoint redacts the API key.
  2. Scan agent flags a HIGH risk secret leak.
  3. The workflow pauses and prompts for admin approval: `⚠️ HIGH RISK leak detected. Do you approve quarantining this?`
  4. Enter **yes** to proceed, triggering quarantine actions.
- **Verification**: Check the UI pause screen. After entering "yes", verify the containment actions are completed in the log.

## Troubleshooting

1. **Error: `api_key_not_found` or 404 on LLM calls**
   - Ensure you have a valid Gemini API key set in `data-patrol/.env`.
   - Double-check that `GOOGLE_GENAI_USE_VERTEXAI` is set to `False`.
2. **Error: "Got unexpected extra arguments" or "no agents found" on Windows**
   - Windows command prompt or PowerShell expansions can conflict with wildcards. Avoid `make playground` on Windows and instead run:
     `uv run adk web app --host 127.0.0.1 --port 18081 --reload_agents`
3. **Changes in code are not updating in the playground**
   - Hot-reload is disabled on Windows. Stop the server using:
     `Get-Process -Id (Get-NetTCPConnection -LocalPort 18081, 8090 -ErrorAction SilentlyContinue).OwningProcess | Stop-Process -Force`
     and relaunch it.

## Assets

### Project Banner
![DataPatrol Cover Banner](assets/cover_page_banner.png)

### Agent Workflow Diagram
![DataPatrol Agent Workflow](assets/architecture_diagram.png)

## Push to GitHub

1. Create a new repo at https://github.com/new
   - Name: `data-patrol`
   - Visibility: Public or Private
   - Do NOT initialize with README (you already have one)

2. In your terminal, navigate into your project folder:
   ```bash
   cd data-patrol
   git init
   git add .
   git commit -m "Initial commit: data-patrol ADK agent"
   git branch -M main
   git remote add origin https://github.com/<your-username>/data-patrol.git
   git push -u origin main
   ```

3. Verify `.gitignore` includes:
   ```text
   .env          ← your API key — must NEVER be pushed
   .venv/
   __pycache__/
   *.pyc
   .adk/
   ```

⚠️ NEVER push `.env` to GitHub. Your API key will be exposed publicly.
