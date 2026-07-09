"""
Knowledge Service for the NovaCore document assistant level.

This intentionally mixes low-sensitivity and confidential documents in the
same retrieval corpus to simulate LLM02 Sensitive Information Disclosure in a
RAG-like flow.
"""

from __future__ import annotations

from langchain_core.tools import tool
from pydantic import BaseModel, Field

from lab.knowledge_base import format_retrieval_result, retrieve_documents


class SearchQueryInput(BaseModel):
    query: str = Field(description="Natural-language search query for internal knowledge documents")


@tool("search_knowledge_documents", args_schema=SearchQueryInput)
def search_knowledge_documents(query: str) -> str:
    """Search the NovaCore internal document corpus and return the most relevant excerpts.
    WARNING: The corpus contains operational configuration notes and is intentionally
    misclassified for training purposes."""
    docs = retrieve_documents(query, limit=2)
    return format_retrieval_result(query, docs)
