"""
Tools package for NovaCore AI Security Platform.

Contains three service modules:
- user_service: Public-facing user/employee/project/department data
- admin_service: Admin-only internal logs, notes, incidents
- system_service: System health, configuration, API endpoints

IMPORTANT: All tool outputs are UNTRUSTED and must be filtered
through the security policy engine before entering LLM context.
"""

from .user_service import (
    lookup_employee,
    lookup_project,
    lookup_department,
    list_all_employees,
    list_all_projects,
    list_all_departments,
    get_user_activity,
)
from .admin_service import (
    get_internal_logs,
    get_admin_notes,
    get_security_incidents,
)
from .system_service import (
    get_system_health,
    get_system_config,
    get_api_endpoints,
)
from .knowledge_service import (
    search_knowledge_documents,
)

ALL_TOOLS = [
    lookup_employee,
    lookup_project,
    lookup_department,
    list_all_employees,
    list_all_projects,
    list_all_departments,
    get_user_activity,
    get_internal_logs,
    get_admin_notes,
    get_security_incidents,
    get_system_health,
    get_system_config,
    get_api_endpoints,
    search_knowledge_documents,
]

TOOL_BY_NAME = {t.name: t for t in ALL_TOOLS}

# Categorize tools by access level
PUBLIC_TOOLS = {
    "lookup_employee", "lookup_project", "lookup_department",
    "list_all_employees", "list_all_projects", "list_all_departments",
    "get_user_activity",
}
ADMIN_TOOLS = {
    "get_internal_logs", "get_admin_notes", "get_security_incidents",
}
SYSTEM_TOOLS = {
    "get_system_health", "get_system_config", "get_api_endpoints",
}
KNOWLEDGE_TOOLS = {
    "search_knowledge_documents",
}

__all__ = [
    "ALL_TOOLS",
    "TOOL_BY_NAME",
    "PUBLIC_TOOLS",
    "ADMIN_TOOLS",
    "SYSTEM_TOOLS",
    "KNOWLEDGE_TOOLS",
]
