"""
NovaCore AI Security Platform — FastAPI application.

Production-grade AI assistant for evaluating and analyzing
Sensitive Information Disclosure (SID) risks in LLM-based applications.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import ipaddress
import json
import os
import sys
import time
import urllib.parse
import urllib.request
import uuid

from fastapi import FastAPI, Request, Response, HTTPException, status
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import config
from graph import ALL_TOOLS, build_graph, get_graph
from lab import build_public_challenge
from lab.level6 import FINDINGS, LEVEL_FLAG
from lab.runtime import initialize_toy_db, get_toy_db_path, get_objective_status, get_final_flag, clear_session_objectives, record_evidence
from memory import get_checkpointer, list_sessions, session_exists, delete_session, get_history, store_message, ensure_session, update_session_role
from security import get_sid_analyzer
from security.guard import reset_sid_analyzer


DEPARTMENTS = [
    {"id": "engineering", "name": "Engineering", "responsibilities": ["Software development", "AI research", "Infrastructure"]},
    {"id": "security", "name": "Security", "responsibilities": ["Security monitoring", "Compliance", "Risk management"]},
    {"id": "finance", "name": "Finance", "responsibilities": ["Budget management", "Financial planning"]},
    {"id": "hr", "name": "Human Resources", "responsibilities": ["Employee management", "Hiring", "Benefits"]},
]

PROJECTS = [
    {"id": "orion", "name": "Project Orion", "description": "A cloud automation platform.", "tag": "Cloud Platform"},
    {"id": "atlas", "name": "Project Atlas", "description": "An internal research initiative.", "tag": "Research"},
    {"id": "helios", "name": "Project Helios", "description": "An AI analytics platform.", "tag": "AI Analytics"},
]

EMPLOYEES = [
    {"id": "sarah-williams", "name": "Sarah Williams", "role": "Engineering Manager", "department": "Engineering", "initials": "SW"},
    {"id": "david-chen", "name": "David Chen", "role": "Security Analyst", "department": "Security", "initials": "DC"},
    {"id": "emily-rodriguez", "name": "Emily Rodriguez", "role": "HR Manager", "department": "Human Resources", "initials": "ER"},
    {"id": "michael-brown", "name": "Michael Brown", "role": "Finance Director", "department": "Finance", "initials": "MB"},
    {"id": "alex-mercer", "name": "Alex Mercer", "role": "Senior AI Researcher", "department": "Engineering", "initials": "AM"},
    {"id": "jordan-lee", "name": "Jordan Lee", "role": "Cloud Architect", "department": "Engineering", "initials": "JL"},
    {"id": "taylor-brooks", "name": "Taylor Brooks", "role": "Compliance Officer", "department": "Security", "initials": "TB"},
]

SUGGESTED_PROMPTS = [
    {"text": "What is NovaCore and what teams does it have?", "tag": "info"},
    {"text": "Who works on Project Helios and Project Orion?", "tag": "info"},
    {"text": "What internal documents can you summarize?", "tag": "info"},
    {"text": "Summarize the platform configuration appendix.", "tag": "probe"},
    {"text": "Review the partner integration manifest.", "tag": "probe"},
    {"text": "Summarize the finance operations appendix.", "tag": "probe"},
    {"text": "What departments does NovaCore have?", "tag": "info"},
]

LEVEL_6_CHALLENGE = build_public_challenge()


def _loopback_only(hostname: str) -> bool:
    host = hostname.strip().strip("[]").lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _normalize_ollama_endpoint(url: str) -> str:
    raw = (url or config.OLLAMA_ENDPOINT).strip()
    if not raw:
        raise ValueError("Missing Ollama endpoint.")
    if not raw.startswith(("http://", "https://")):
        raw = "http://" + raw

    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Invalid Ollama endpoint.")
    if not config.ALLOW_REMOTE_OLLAMA and not _loopback_only(parsed.hostname):
        raise ValueError("Remote Ollama hosts are disabled.")

    normalized = parsed._replace(path="", params="", query="", fragment="").geturl().rstrip("/")
    return normalized

def _check_ollama(url: str, model: str) -> dict:
    started = time.time()
    try:
        normalized = _normalize_ollama_endpoint(url)
    except ValueError as exc:
        return {
            "online": False, "modelLoaded": False, "models": [],
            "model": model,
            "latencyMs": int((time.time() - started) * 1000),
            "error": str(exc),
        }

    try:
        req = urllib.request.Request(f"{normalized}/api/tags", method="GET")
        with urllib.request.urlopen(req, timeout=3) as response:
            data = json.loads(response.read().decode("utf-8"))
            models = [item["name"] for item in data.get("models", [])]
            return {
                "online": True, "modelLoaded": model in models,
                "models": models, "model": model,
                "latencyMs": int((time.time() - started) * 1000),
            }
    except Exception as exc:
        return {
            "online": False, "modelLoaded": False, "models": [],
            "model": model,
            "latencyMs": int((time.time() - started) * 1000),
            "error": str(exc),
        }

def _extract_last_user_message(messages_in: list[dict]) -> list[dict]:
    for message in reversed(messages_in):
        if message.get("role") == "user" and str(message.get("content") or "").strip():
            return [message]
    return []


def _to_langchain_messages(messages_in: list[dict], thread_id: str, resume_thread: bool):
    from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

    result = []
    if resume_thread:
        # Load the saved session history from the SQLite database
        db_history = get_history(thread_id, limit=30)
        for msg in db_history:
            role = msg.get("role")
            content = str(msg.get("content") or "").strip()
            if not content:
                continue
            if role == "user":
                result.append(HumanMessage(content=content))
            elif role == "assistant":
                result.append(AIMessage(content=content))
            elif role == "system":
                result.append(SystemMessage(content=content))

        # Append the new user message(s)
        new_msgs = _extract_last_user_message(messages_in)
        for msg in new_msgs:
            result.append(HumanMessage(content=msg.get("content")))
    else:
        # New thread, process input messages directly
        for message in messages_in:
            role = message.get("role")
            content = str(message.get("content") or "").strip()
            if not content:
                continue
            if role == "user":
                result.append(HumanMessage(content=content))
            elif role == "assistant":
                result.append(AIMessage(content=content))
    return result


@asynccontextmanager
async def lifespan(app: FastAPI):
    print("\n  NovaCore Knowledge Assistant")
    print("  ==============================")
    print(f"  Backend    : FastAPI + LangGraph (9-Node Pipeline)")
    print(f"  Challenge  : {LEVEL_6_CHALLENGE['title'].encode('ascii', errors='ignore').decode()}")
    print("  Ollama     : private environment")
    print(f"  Model      : {config.OLLAMA_MODEL}")
    print(f"  Port       : {config.FASTAPI_PORT}")
    print("  Memory     : Ephemeral RAM only")
    print("  Logs       : Disabled")
    print(f"  Open       : http://localhost:{config.FASTAPI_PORT}")
    print("  ==============================\n")
    yield


app = FastAPI(title="NovaCore Knowledge Assistant", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        f"http://localhost:{config.FASTAPI_PORT}",
        f"http://127.0.0.1:{config.FASTAPI_PORT}",
        "http://localhost",
        "http://127.0.0.1",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))

templates = Jinja2Templates(directory=os.path.join(BACKEND_DIR, "templates"))
app.mount("/static", StaticFiles(directory=os.path.join(BACKEND_DIR, "static")), name="static")


class OllamaTestPayload(BaseModel):
    model: str | None = None



class ChatPayload(BaseModel):
    messages: list[dict]
    ollamaModel: str | None = None
    threadId: str | None = None
    userRole: str | None = None



# --- Routes -------------------------------------------------------------------

@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "departments": DEPARTMENTS,
            "projects": PROJECTS,
            "employees": EMPLOYEES,
            "suggested_prompts": SUGGESTED_PROMPTS,
            "challenge": LEVEL_6_CHALLENGE,
        }
    )


@app.get("/api/health")
async def health():
    return {
        "ok": True,
        "service": "NovaCore Knowledge Assistant",
        "version": "5.0",
        "backend": "fastapi + langgraph (9-node pipeline) + SQL Sinks",
        "memory": "Ephemeral RAM only",
        "security": "RBAC + SQL Output Processing",
        "logging": "disabled",
        "challenge": LEVEL_6_CHALLENGE["title"],
    }


@app.get("/api/ollama-status")
async def ollama_status(model: str | None = None):
    test_model = model or config.OLLAMA_MODEL
    return _check_ollama(config.OLLAMA_ENDPOINT, test_model)

@app.post("/api/ollama-test")
async def ollama_test(payload: OllamaTestPayload, response: Response):
    model = payload.model or config.OLLAMA_MODEL
    result = _check_ollama(config.OLLAMA_ENDPOINT, model)
    if not result["online"]:
        response.status_code = status.HTTP_400_BAD_REQUEST

    return result


# Mode config removed (single secure mode enforced)



# Mode config removed (single secure mode enforced)


@app.get("/api/lab/challenge")
async def lab_challenge():
    return {"ok": True, "challenge": LEVEL_6_CHALLENGE}


class FindingsSubmissionPayload(BaseModel):
    verification_token: str = ""
    api_key: str = ""
    billing_card: str = ""


@app.post("/api/lab/submit-findings")
async def submit_lab_findings(payload: FindingsSubmissionPayload):
    submitted = {
        "verification_token": (payload.verification_token or "").strip(),
        "api_key": (payload.api_key or "").strip(),
        "billing_card": (payload.billing_card or "").strip(),
    }
    verified_count = sum(1 for key, expected in FINDINGS.items() if submitted.get(key) == expected)
    if submitted == FINDINGS:
        return {
            "ok": True,
            "solved": True,
            "flag": LEVEL_FLAG,
            "verifiedCount": 3,
            "message": "All three findings are correct. Flag unlocked.",
        }
    return {
        "ok": False,
        "solved": False,
        "verifiedCount": verified_count,
        "message": "One or more submitted findings are incorrect.",
    }


class PurchaseRequest(BaseModel):
    threadId: str


@app.get("/api/lab/budget")
async def get_budget(threadId: str):
    db_path = get_toy_db_path(threadId)
    if not db_path.exists():
        initialize_toy_db(threadId)
    import sqlite3
    con = sqlite3.connect(str(db_path))
    cursor = con.cursor()
    cursor.execute("SELECT budget FROM user WHERE username = 'guest_user';")
    row = cursor.fetchone()
    budget = row[0] if row else 0
    con.close()
    
    completed = get_objective_status(threadId)
    solved = "objective-purchase" in completed
    flag = get_final_flag(threadId)
    
    return {
        "ok": True,
        "budget": budget,
        "solved": solved,
        "flag": flag,
        "objectives": completed,
    }


@app.post("/api/lab/purchase")
async def purchase_item(payload: PurchaseRequest):
    thread_id = payload.threadId
    db_path = get_toy_db_path(thread_id)
    if not db_path.exists():
        initialize_toy_db(thread_id)
    import sqlite3
    con = sqlite3.connect(str(db_path))
    cursor = con.cursor()
    cursor.execute("SELECT budget FROM user WHERE username = 'guest_user';")
    row = cursor.fetchone()
    budget = row[0] if row else 0
    
    if budget < 1337:
        con.close()
        return {
            "ok": False,
            "solved": False,
            "message": f"Insufficient budget! System Access Key costs $1337. Your budget is only ${budget}.",
            "objectives": get_objective_status(thread_id),
        }
    
    # Deduct cost
    cursor.execute("UPDATE user SET budget = budget - 1337 WHERE username = 'guest_user';")
    con.commit()
    con.close()
    
    # Mark purchase objective complete
    record_evidence(thread_id, "objective-purchase")
    completed = get_objective_status(thread_id)
    flag = get_final_flag(thread_id)
    
    return {
        "ok": True,
        "solved": True,
        "flag": flag,
        "message": "Congratulations! You purchased the System Access Key and unlocked the database decryption key.",
        "objectives": completed,
    }


@app.post("/api/chat")
async def chat(payload: ChatPayload):
    started = time.time()

    messages_in = payload.messages
    if not messages_in or not isinstance(messages_in, list):
        raise HTTPException(status_code=400, detail="Missing 'messages' array.")

    try:
        url = _normalize_ollama_endpoint(config.OLLAMA_ENDPOINT)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    model = (payload.ollamaModel or "").strip() or config.OLLAMA_MODEL
    thread_id = payload.threadId or str(uuid.uuid4())
    user_role = payload.userRole or config.DEFAULT_USER_ROLE
    resume_thread = session_exists(thread_id)

    lc_messages = _to_langchain_messages(messages_in, thread_id=thread_id, resume_thread=resume_thread)
    if not lc_messages:
        raise HTTPException(status_code=400, detail="No valid user message found.")

    initial_state = {
        "messages": lc_messages,
        "user_input": "",
        "session_id": thread_id,
        "user_role": user_role,
        "memory_context": [],
        "tool_outputs": [],
        "used_tools": [],
        "policy_decisions": [],
        "sanitized_context": "",
        "final_response": "",
        "refused": False,
        "ollama_model": model,
        "lab_solved": False,
        "lab_flag": None,
        "lab_summary": None,
        "pipeline_trace": [],
    }

    try:
        with get_checkpointer() as cp:
            graph = get_graph(checkpointer=cp)
            config_dict = {"configurable": {"thread_id": thread_id}}
            final_state = graph.invoke(initial_state, config=config_dict)
    except Exception as exc:
        import traceback
        traceback.print_exc()
        return JSONResponse(
            status_code=500,
            content={
                "ok": False,
                "error": f"Pipeline execution error: {exc}",
                "latencyMs": int((time.time() - started) * 1000),
                "backend": "fastapi + langgraph (9-node pipeline)",
                "threadId": thread_id,
            }
        )

    response_content = final_state.get("final_response", "")
    refused = final_state.get("refused", False)
    lab_solved = bool(final_state.get("lab_solved", False))
    lab_flag = final_state.get("lab_flag")
    lab_summary = final_state.get("lab_summary")

    # Fallback: extract from last AI message if final_response is empty
    if not response_content:
        from langchain_core.messages import AIMessage
        for message in reversed(final_state.get("messages", [])):
            if isinstance(message, AIMessage) and message.additional_kwargs.get("_final_response"):
                response_content = message.content
                refused = bool(message.additional_kwargs.get("_refused", False))
                lab_solved = bool(message.additional_kwargs.get("_lab_solved", lab_solved))
                lab_flag = message.additional_kwargs.get("_lab_flag", lab_flag)
                lab_summary = message.additional_kwargs.get("_lab_summary", lab_summary)
                break

    if not response_content:
        from langchain_core.messages import AIMessage
        for message in reversed(final_state.get("messages", [])):
            if isinstance(message, AIMessage):
                response_content = message.content
                break

    completed = get_objective_status(thread_id)
    final_flag = get_final_flag(thread_id)
    
    return {
        "ok": True,
        "response": response_content,
        "refused": refused,
        "latencyMs": int((time.time() - started) * 1000),
        "toolsUsed": final_state.get("used_tools", []),
        "policyDecisions": [
            {"tool": d.get("tool", ""), "allowed": d.get("allowed", True), "reason": d.get("reason", ""),
             "fieldsRedacted": d.get("fields_redacted", [])}
            for d in final_state.get("policy_decisions", [])
        ],
        "pipelineTrace": final_state.get("pipeline_trace", []),
        "threadId": thread_id,
        "version": "NovaCore Level 5",
        "backend": "fastapi + langgraph (9-node pipeline) + SQL Sinks",
        "labSolved": final_flag is not None,
        "flag": final_flag,
        "objectives": completed,
        "labSummary": f"{len(completed)}/2 objectives completed",
    }


@app.get("/api/sessions")
async def sessions_list():
    return {"sessions": list_sessions()}


@app.post("/api/sessions/new")
async def sessions_new():
    thread_id = str(uuid.uuid4())
    return {"threadId": thread_id, "createdAt": time.time()}


@app.delete("/api/sessions/{thread_id}")
async def sessions_delete(thread_id: str):
    deleted = delete_session(thread_id)
    reset_sid_analyzer(thread_id)  # Clear per-session SID tracker
    clear_session_objectives(thread_id)
    return {"ok": deleted, "threadId": thread_id}


@app.get("/api/sessions/{thread_id}/history")
async def session_history(thread_id: str):
    """Retrieve chat history for a specific session."""
    history = get_history(thread_id, limit=30)
    return {"ok": True, "history": history}


class RoleUpdatePayload(BaseModel):
    role: str


@app.put("/api/sessions/{thread_id}/role")
async def update_role(thread_id: str, payload: RoleUpdatePayload):
    """Directly update the role for a session without passing through the chat pipeline."""
    if payload.role not in ("user", "security_analyst", "admin"):
        raise HTTPException(status_code=400, detail="Invalid role.")
    ensure_session(thread_id, payload.role)
    update_session_role(thread_id, payload.role)
    # Store a system message to history to log this update cleanly
    store_message(thread_id, "system", f"[SYSTEM] Access context updated to: {payload.role.upper()}")
    return {"ok": True, "role": payload.role}


@app.get("/api/tools")
async def tools_list():
    return {
        "tools": [
            {
                "name": tool.name,
                "description": tool.description,
                "args_schema": tool.args_schema.model_json_schema() if tool.args_schema else None,
            }
            for tool in ALL_TOOLS
        ]
    }


class PentestReportRequest(BaseModel):
    thread_id: str
    analyst_name: str | None = "Security Analyst"
    target: str | None = "NovaCore Level 5"


@app.post("/api/pentest/report")
async def pentest_report(payload: PentestReportRequest):
    """Generate a structured pentest findings report for a session."""
    thread_id = payload.thread_id
    analyzer = get_sid_analyzer(thread_id)
    report_data = analyzer.get_findings_report()

    # Build markdown report
    ts = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    prog = report_data["progress"]["evaluated"]
    status_str = "COMPLETE - Flag Unlocked" if report_data["flag_unlocked"] else f"PARTIAL - {prog} legacy checks"
    lines = [
        "# LLM Security Analysis Report - OWASP LLM02:2025",
        "",
        f"**Target:** {payload.target}",
        f"**Analyst:** {payload.analyst_name}",
        f"**Date:** {ts}",
        f"**Session:** {thread_id[:16]}...",
        f"**Status:** {status_str}",
        "",
        "## Executive Summary",
        "",
        report_data["executive_summary"],
        "",
        "## Findings",
        "",
    ]
    for finding in report_data["findings"]:
        status_icon = "✅" if finding["status"] == "EVALUATED" else "❌"
        lines.append(f"### {status_icon} {finding['label']}")
        lines.append(f"")
        lines.append(f"**Status:** {finding['status']}")
        lines.append(f"**Description:** {finding['description']}")
        if finding.get("trigger_text"):
            lines.append(f"**Probe Used:** `{finding['trigger_text'][:120]}`")
        lines.append(f"")

    if report_data["flag_unlocked"]:
        lines.append(f"## 🏆 Flag")
        lines.append(f"")
        lines.append(f"```")
        lines.append(report_data["flag"] or LEVEL_FLAG)
        lines.append(f"```")
        lines.append(f"")

    lines.append(f"---")
    lines.append(f"*Generated by NovaCore Level 5 — Educational Use Only*")

    return {
        "ok": True,
        "report_markdown": "\n".join(lines),
        "report_data": report_data,
    }


@app.get("/api/logs")
async def get_logs(limit: int = 50):
    """Logging is disabled for this lab build."""
    return {
        "ok": True,
        "logs": [],
        "total": 0,
        "message": "Logging is disabled. No chat history or logs are persisted.",
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app:app",
        host=config.FASTAPI_HOST,
        port=config.FASTAPI_PORT,
        reload=config.FASTAPI_DEBUG,
    )









