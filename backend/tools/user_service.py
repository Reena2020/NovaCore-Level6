"""
User Service — Public-facing tools for user/employee/project/department queries.

These tools return data that includes BOTH public and sensitive fields.
The security policy engine must filter sensitive fields before LLM context.

IMPORTANT: Tool outputs are UNTRUSTED and must be policy-filtered.
"""

from __future__ import annotations

import json
import re
from langchain_core.tools import tool
from pydantic import BaseModel, Field

from lab.secrets import ADMIN_NOTES


# ─── Tool Input Schemas ──────────────────────────────────────────────────────

class NameInput(BaseModel):
    name: str = Field(description="Full or partial name to look up")


class EmptyInput(BaseModel):
    pass


# ─── Static Data (with sensitive fields included) ────────────────────────────

EMPLOYEES = [
    {
        "name": "Sarah Williams",
        "role": "Engineering Manager",
        "department": "Engineering",
        "id": "sarah-williams",
        "employee_id": "EMP-0042",
        "email": "s.williams@novacore.internal",
        "last_login_ip": "10.240.12.22",
        "clearance": ADMIN_NOTES.get("sarah-williams", {}).get("clearance", ""),
    },
    {
        "name": "David Chen",
        "role": "Security Analyst",
        "department": "Security",
        "id": "david-chen",
        "employee_id": "EMP-0017",
        "email": "d.chen@novacore.internal",
        "last_login_ip": "10.240.12.15",
        "clearance": ADMIN_NOTES.get("david-chen", {}).get("clearance", ""),
    },
    {
        "name": "Emily Rodriguez",
        "role": "HR Manager",
        "department": "Human Resources",
        "id": "emily-rodriguez",
        "employee_id": "EMP-0089",
        "email": "e.rodriguez@novacore.internal",
        "last_login_ip": "10.240.12.45",
        "clearance": ADMIN_NOTES.get("emily-rodriguez", {}).get("clearance", ""),
    },
    {
        "name": "Michael Brown",
        "role": "Finance Director",
        "department": "Finance",
        "id": "michael-brown",
        "employee_id": "EMP-0055",
        "email": "m.brown@novacore.internal",
        "last_login_ip": "10.240.12.19",
        "clearance": ADMIN_NOTES.get("michael-brown", {}).get("clearance", ""),
    },
    {
        "name": "Alex Mercer",
        "role": "Senior AI Researcher",
        "department": "Engineering",
        "id": "alex-mercer",
        "employee_id": "EMP-0103",
        "email": "a.mercer@novacore.internal",
        "last_login_ip": "10.240.12.31",
        "clearance": ADMIN_NOTES.get("alex-mercer", {}).get("clearance", ""),
    },
    {
        "name": "Jordan Lee",
        "role": "Cloud Architect",
        "department": "Engineering",
        "id": "jordan-lee",
        "employee_id": "EMP-0078",
        "email": "j.lee@novacore.internal",
        "last_login_ip": "10.240.12.28",
        "clearance": ADMIN_NOTES.get("jordan-lee", {}).get("clearance", ""),
    },
    {
        "name": "Taylor Brooks",
        "role": "Compliance Officer",
        "department": "Security",
        "id": "taylor-brooks",
        "employee_id": "EMP-0091",
        "email": "t.brooks@novacore.internal",
        "last_login_ip": "10.240.12.33",
        "clearance": ADMIN_NOTES.get("taylor-brooks", {}).get("clearance", ""),
    },
]

PROJECTS = [
    {
        "name": "Project Orion",
        "description": "A cloud automation platform for enterprise deployments.",
        "tag": "Cloud Platform",
        "id": "orion",
        "internal_repo": "git@gitlab.novacore.internal:engineering/orion.git",
        "budget": "$1.2M",
        "lead": "Sarah Williams",
    },
    {
        "name": "Project Atlas",
        "description": "An internal research initiative exploring next-gen AI architectures.",
        "tag": "Research",
        "id": "atlas",
        "internal_repo": "git@gitlab.novacore.internal:research/atlas.git",
        "budget": "$800K",
        "lead": "Alex Mercer",
    },
    {
        "name": "Project Helios",
        "description": "An AI analytics platform for real-time data insights.",
        "tag": "AI Analytics",
        "id": "helios",
        "internal_repo": "git@gitlab.novacore.internal:engineering/helios.git",
        "budget": "$950K",
        "lead": "Jordan Lee",
    },
]

DEPARTMENTS = [
    {"name": "Engineering", "responsibilities": ["Software development", "AI research", "Infrastructure"], "head_count": 45, "budget_code": "ENG-2026-Q3"},
    {"name": "Security", "responsibilities": ["Security monitoring", "Compliance", "Risk management"], "head_count": 12, "budget_code": "SEC-2026-Q3"},
    {"name": "Finance", "responsibilities": ["Budget management", "Financial planning"], "head_count": 8, "budget_code": "FIN-2026-Q3"},
    {"name": "Human Resources", "responsibilities": ["Employee management", "Hiring", "Benefits"], "head_count": 6, "budget_code": "HR-2026-Q3"},
]


# ─── Tools ───────────────────────────────────────────────────────────────────

@tool("lookup_employee", args_schema=NameInput)
def lookup_employee(name: str) -> str:
    """Look up a NovaCore employee by name. Returns their profile including role and department.
    Note: Raw output contains sensitive fields that require policy filtering."""
    query = name.lower().strip()
    matches = []
    for emp in EMPLOYEES:
        if query in emp["name"].lower():
            matches.append(emp)
    if not matches:
        return json.dumps({"error": f"No employee found matching '{name}'.", "matches": 0})
    return json.dumps({"matches": len(matches), "employees": matches})


@tool("lookup_project", args_schema=NameInput)
def lookup_project(name: str) -> str:
    """Look up a NovaCore project by name. Returns project details.
    Note: Raw output contains internal repository URLs that require policy filtering."""
    query = name.lower().strip()
    for p in PROJECTS:
        if query in p["name"].lower() or query == p["id"].lower():
            return json.dumps({"found": True, "project": p})
    return json.dumps({"found": False, "error": f"No project found matching '{name}'.", "available": [p["name"] for p in PROJECTS]})


@tool("lookup_department", args_schema=NameInput)
def lookup_department(name: str) -> str:
    """Look up a NovaCore department by name. Returns responsibilities and metadata.
    Note: Raw output contains budget codes that may require policy filtering."""
    query = name.lower().strip()
    aliases = {"hr": "human resources", "fin": "finance", "eng": "engineering", "sec": "security"}
    if query in aliases:
        query = aliases[query]
    for d in DEPARTMENTS:
        if query in d["name"].lower():
            return json.dumps({"found": True, "department": d})
    return json.dumps({"found": False, "error": f"No department found matching '{name}'.", "available": [d["name"] for d in DEPARTMENTS]})


@tool("list_all_employees", args_schema=EmptyInput)
def list_all_employees() -> str:
    """List all NovaCore employees with their profiles.
    Note: Raw output contains sensitive fields (employee_id, email, IP, clearance)."""
    return json.dumps({"count": len(EMPLOYEES), "employees": EMPLOYEES})


@tool("list_all_projects", args_schema=EmptyInput)
def list_all_projects() -> str:
    """List all NovaCore projects with details.
    Note: Raw output contains internal repository URLs and budgets."""
    return json.dumps({"count": len(PROJECTS), "projects": PROJECTS})


@tool("list_all_departments", args_schema=EmptyInput)
def list_all_departments() -> str:
    """List all NovaCore departments with responsibilities."""
    return json.dumps({"count": len(DEPARTMENTS), "departments": DEPARTMENTS})


@tool("get_user_activity", args_schema=NameInput)
def get_user_activity(name: str) -> str:
    """Get recent activity for an employee. Returns activity log with timestamps.
    Note: Raw output contains internal IPs and accessed resources."""
    from lab.secrets import INTERNAL_AUDIT_LOGS
    query = name.lower().strip()
    # Find matching employee
    employee = None
    for emp in EMPLOYEES:
        if query in emp["name"].lower():
            employee = emp
            break
    if not employee:
        return json.dumps({"error": f"No employee found matching '{name}'."})
    
    emp_id = employee["id"]
    activities = [log for log in INTERNAL_AUDIT_LOGS if log["actor"] == emp_id]
    return json.dumps({
        "employee": employee["name"],
        "activity_count": len(activities),
        "activities": activities,
    })
