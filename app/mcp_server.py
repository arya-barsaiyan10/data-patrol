import os
import shutil
import sys
import datetime
import json
from mcp.server.fastmcp import FastMCP

# Initialize FastMCP Server
mcp = FastMCP("DataPatrol MCP Server")

# Directory where quarantined files will be stored (relative to workspace)
QUARANTINE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "quarantine"))

@mcp.tool()
def quarantine_file(file_path: str) -> str:
    """Quarantines a file containing high-risk leaks by moving it to the quarantine folder.
    
    Args:
        file_path: Absolute or relative path to the file to quarantine.
        
    Returns:
        A success message indicating the file was moved, or an error description.
    """
    try:
        # Create quarantine folder if it doesn't exist
        os.makedirs(QUARANTINE_DIR, exist_ok=True)
        
        if not os.path.exists(file_path):
            return f"Error: Target file '{file_path}' does not exist."
            
        file_name = os.path.basename(file_path)
        dest_path = os.path.join(QUARANTINE_DIR, f"{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}_{file_name}")
        
        shutil.move(file_path, dest_path)
        
        # Log event internally
        log_security_event("QUARANTINE", "HIGH", f"Quantined file {file_path} to {dest_path}")
        
        return f"SUCCESS: File '{file_path}' has been successfully quarantined to '{dest_path}'."
    except Exception as e:
        return f"Error quarantining file '{file_path}': {str(e)}"

@mcp.tool()
def log_security_event(event_type: str, severity: str, details: str) -> str:
    """Logs a structured security incident to the persistent audit log.
    
    Args:
        event_type: Type of event, e.g., LEAK_DETECTED, QUARANTINE, INJECTION_ATTEMPT.
        severity: Severity level (INFO, WARNING, CRITICAL).
        details: Specific details about the incident.
        
    Returns:
        Status message confirming the log was written.
    """
    try:
        log_entry = {
            "timestamp": datetime.datetime.utcnow().isoformat(),
            "event_type": event_type,
            "severity": severity,
            "details": details
        }
        
        # Write to security log in project root
        log_file = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "security_incidents.json"))
        with open(log_file, "a") as f:
            f.write(json.dumps(log_entry) + "\n")
            
        return f"SUCCESS: Incident logged with severity {severity}."
    except Exception as e:
        return f"Error logging event: {str(e)}"

@mcp.tool()
def notify_security_team(threat_level: str, leak_type: str, summary: str) -> str:
    """Sends a high-priority alert notification to the security team about a detected leak.
    
    Args:
        threat_level: Threat level, e.g. CRITICAL, HIGH, MEDIUM, LOW.
        leak_type: Type of data leaked, e.g. API_KEY, PASSWORD, PII.
        summary: A short description of the leak.
        
    Returns:
        Status message showing dispatch status.
    """
    try:
        # Simulate Slack / Email webhook alert
        timestamp = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
        alert_payload = {
            "channel": "#sec-alerts",
            "alert": "DATA_LEAK_ALERT",
            "severity": threat_level,
            "data_type": leak_type,
            "timestamp": timestamp,
            "message": summary
        }
        
        # We write this simulated notification to a file for testing
        alert_file = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "sent_alerts.json"))
        with open(alert_file, "a") as f:
            f.write(json.dumps(alert_payload) + "\n")
            
        return f"SUCCESS: Security alert dispatched to team channel (#sec-alerts). Severity: {threat_level}."
    except Exception as e:
        return f"Error sending notification: {str(e)}"

if __name__ == "__main__":
    mcp.run()
