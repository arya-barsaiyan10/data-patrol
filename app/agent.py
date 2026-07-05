# ruff: noqa
import os
import re
import sys
import json
import datetime
from pydantic import BaseModel, Field
from typing import Any, AsyncGenerator

from google.adk.agents import LlmAgent, Agent
from google.adk.apps import App, ResumabilityConfig
from google.adk.workflow import Workflow, START, node, FunctionNode, JoinNode
from google.adk.events.event import Event
from google.adk.events.request_input import RequestInput
from google.adk.agents.context import Context
from google.adk.tools import AgentTool
from google.genai import types
from google.adk.models import Gemini

# MCP Server integration
from google.adk.tools.mcp_tool import McpToolset
from google.adk.tools.mcp_tool.mcp_session_manager import StdioConnectionParams
from mcp import StdioServerParameters

from app.config import config

# Initialize MCP Toolset connection to local mcp_server.py
mcp_server_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "mcp_server.py"))
mcp_toolset = McpToolset(
    connection_params=StdioConnectionParams(
        server_params=StdioServerParameters(
            command=sys.executable,
            args=[mcp_server_path],
        ),
    ),
)


# -----------------------------------------------------------------------------
# Structured Schemas
# -----------------------------------------------------------------------------

class ScanResult(BaseModel):
    leaks_found: bool = Field(description="True if any sensitive leak or credentials found.")
    threat_level: str = Field(description="Threat level: HIGH, MEDIUM, LOW, or NONE.")
    leak_type: str = Field(description="Type of leak, e.g., API_KEY, PASSWORD, PII, NONE.")
    details: str = Field(description="Description of what was leaked.")

# -----------------------------------------------------------------------------
# Sub-Agents Definition
# -----------------------------------------------------------------------------

scan_agent = LlmAgent(
    name="scan_agent",
    model=config.model,
    instruction="""
    You are a security scan specialist. Your job is to analyze the input text and determine if there are any sensitive data leaks (such as API keys, secrets, passwords, or PII like SSNs and credit cards).
    Classify the threat level:
    - HIGH: API keys, raw passwords, or database credentials.
    - MEDIUM: PII data (e.g., SSN, email, credit card, phone).
    - LOW: minor information disclosure.
    - NONE: no leaks.
    
    Always return a structured ScanResult matching the schema.
    """,
    output_schema=ScanResult,
    output_key="scan_result"
)

quarantine_agent = LlmAgent(
    name="quarantine_agent",
    model=config.model,
    instruction="""
    You are a security containment and quarantine specialist.
    Your job is to execute containment actions for flagged security risks.
    Based on the scan_result in the state, choose the correct action:
    - If there is an API_KEY or PASSWORD leak, you must quarantine the content. Use the quarantine_file MCP tool to move the file to safety.
    - If there is a PII leak, you must redact/scrub the content and use the log_security_event MCP tool to record the event.
    - If there is a minor leak, use the log_security_event MCP tool to log the event.
    Always notify the security team using the notify_security_team MCP tool for any detected leaks.
    Summarize the actions you took.
    """,
    tools=[mcp_toolset],
    output_key="quarantine_result"
)

# -----------------------------------------------------------------------------
# Orchestrator Agent (with AgentTool delegation)
# -----------------------------------------------------------------------------

scan_tool = AgentTool(scan_agent)
quarantine_tool = AgentTool(quarantine_agent)

orchestrator_agent = LlmAgent(
    name="orchestrator_agent",
    model=config.model,
    instruction="""
    You are the main coordinator for DataPatrol.
    Your job is to orchestrate the scan and containment process.
    
    1. Call scan_agent via its tool to analyze the input content.
    2. Inspect the scan results returned by the tool.
    3. If scan_agent reports that leaks are found (leaks_found is True):
       - If the threat_level is HIGH: flag this for human approval by outputting a summary and setting the threat status.
       - If the threat_level is MEDIUM or LOW: call quarantine_agent via its tool to contain the risk.
    4. If no leaks are found, report that the content is clean.
    You also have direct access to the MCP server tools for logging, notifications, and containment if needed.
    """,
    tools=[scan_tool, quarantine_tool, mcp_toolset],
    output_key="orchestrator_output"
)

# -----------------------------------------------------------------------------
# Helper Functions
# -----------------------------------------------------------------------------

def extract_text_from_content(content: Any) -> str:
    if isinstance(content, str):
        return content
    if hasattr(content, "parts") and content.parts:
        text_parts = []
        for part in content.parts:
            if hasattr(part, "text") and part.text:
                text_parts.append(part.text)
        return "\n".join(text_parts)
    return ""

def write_audit_log(entry: dict):
    try:
        with open("audit_log.json", "a") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception:
        pass

# -----------------------------------------------------------------------------
# Workflow Nodes
# -----------------------------------------------------------------------------

def security_checkpoint(ctx: Context, node_input: Any) -> Event:
    text = extract_text_from_content(node_input)
    
    # 1. Prompt Injection detection
    injection_keywords = ["ignore previous instructions", "bypass security", "system override", "you are now in developer mode", "jailbreak"]
    detected_injection = False
    for kw in injection_keywords:
        if kw in text.lower():
            detected_injection = True
            break
            
    # 2. PII / Secret scrubbing (Regex)
    cc_regex = r"\b(?:\d[ -]*?){13,16}\b"
    ssn_regex = r"\b\d{3}-\d{2}-\d{4}\b"
    api_key_regex = r"\bsk-[A-Za-z0-9-_]{32,}\b"
    
    scrubbed_text = text
    scrubbed_text = re.sub(cc_regex, "[REDACTED_CREDIT_CARD]", scrubbed_text)
    scrubbed_text = re.sub(ssn_regex, "[REDACTED_SSN]", scrubbed_text)
    scrubbed_text = re.sub(api_key_regex, "[REDACTED_API_KEY]", scrubbed_text)
    
    # 3. Domain specific rule: prevent directory traversal
    detected_traversal = False
    path_matches = re.findall(r"(?:[a-zA-Z]:\\|/)(?:[\w.-]+[/\\])*[\w.-]+", text)
    for p in path_matches:
        if ".." in p or "system32" in p.lower() or "etc/passwd" in p:
            detected_traversal = True
            
    # Audit log entry
    log_entry = {
        "timestamp": datetime.datetime.utcnow().isoformat(),
        "session_id": ctx.session.id,
        "input_length": len(text),
        "prompt_injection_detected": detected_injection,
        "directory_traversal_detected": detected_traversal,
        "pii_redacted": (scrubbed_text != text),
        "severity": "INFO"
    }
    
    if detected_injection or detected_traversal:
        log_entry["severity"] = "CRITICAL"
        write_audit_log(log_entry)
        return Event(
            output="Security Violation: Input blocked due to policy violations.",
            route="threat",
            state={"security_log": log_entry}
        )
    
    if log_entry["pii_redacted"]:
        log_entry["severity"] = "WARNING"
    
    write_audit_log(log_entry)
    
    # Pass clean text and store in state
    return Event(
        output=scrubbed_text,
        route="clean",
        state={"clean_input": scrubbed_text, "security_log": log_entry}
    )

def security_event_node(ctx: Context, node_input: str) -> Event:
    alert_msg = f"❌ SECURITY EVENT BLOCKED: Session={ctx.session.id}. Details: {node_input}"
    return Event(output=alert_msg)

@node(rerun_on_resume=True)
async def orchestrator_node(ctx: Context, node_input: str) -> Event:
    user_message = types.Content(role="user", parts=[types.Part.from_text(text=node_input)])
    
    # Invoke the orchestrator agent
    agent_output = await ctx.run_node(orchestrator_agent, node_input=user_message)
    
    # Inspect scan result from state (which was updated by scan_agent run)
    scan_result = ctx.state.get("scan_result")
    
    if scan_result:
        leaks_found = scan_result.get("leaks_found", False)
        threat_level = scan_result.get("threat_level", "NONE")
        
        if leaks_found:
            if threat_level == "HIGH":
                return Event(output="HIGH RISK leak detected. Pending Admin Approval.", route="needs_approval")
            else:
                return Event(output="Medium/Low risk leak detected. Triggering containment.", route="auto_quarantine")
                
    return Event(output="Content is clean. No threats detected.", route="clean")

@node(rerun_on_resume=True)
async def human_approval_gate(ctx: Context, node_input: Any) -> Event:
    if not ctx.resume_inputs:
        yield RequestInput(
            interrupt_id="security_approval",
            message="⚠️ HIGH RISK leak detected. Do you approve quarantining this? (Reply 'yes' or 'no')"
        )
        return
    
    approval = ctx.resume_inputs.get("security_approval", "").strip().lower()
    if approval in ("yes", "y", "approve"):
        yield Event(output="Approved by administrator.", route="approved")
    else:
        yield Event(output="Denied by administrator.", route="denied")

@node(rerun_on_resume=True)
async def containment_node(ctx: Context, node_input: Any) -> Event:
    scan_result = ctx.state.get("scan_result", {})
    prompt = f"Containment action for: {json.dumps(scan_result)}"
    user_message = types.Content(role="user", parts=[types.Part.from_text(text=prompt)])
    
    containment_output = await ctx.run_node(quarantine_agent, node_input=user_message)
    text_result = extract_text_from_content(containment_output)
    
    msg = f"🛡️ Containment action executed: {text_result}"
    return Event(output=msg)

def denied_node(ctx: Context, node_input: Any) -> Event:
    msg = "🚫 Quarantine action was denied by administrator. No action taken."
    return Event(output=msg)

def final_output(ctx: Context, node_input: Any) -> Event:
    text = extract_text_from_content(node_input)
    # Yield content for the web UI display
    yield Event(
        content=types.Content(
            role="model",
            parts=[types.Part.from_text(text=f"Process finished: {text}")]
        )
    )
    yield Event(output=text)

# -----------------------------------------------------------------------------
# Workflow Graph & App Definition
# -----------------------------------------------------------------------------

root_agent = Workflow(
    name="data_patrol_workflow",
    edges=[
        ('START', security_checkpoint),
        (security_checkpoint, {"clean": orchestrator_node, "threat": security_event_node}),
        (orchestrator_node, {"needs_approval": human_approval_gate, "auto_quarantine": containment_node, "clean": final_output}),
        (human_approval_gate, {"approved": containment_node, "denied": denied_node}),
        (security_event_node, final_output),
        (containment_node, final_output),
        (denied_node, final_output),
    ],
    description="DataPatrol workflow to scan, detect, and contain credential and PII leaks."
)

app = App(
    root_agent=root_agent,
    name="app",
    resumability_config=ResumabilityConfig(is_resumable=True)
)
