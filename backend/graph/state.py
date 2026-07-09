"""Shared LangGraph state for the NovaCore AI Security Platform pipeline."""

from typing import Annotated, Any, Dict, List, TypedDict

from langchain_core.messages import BaseMessage
from langgraph.graph.message import add_messages


class AgentState(TypedDict):
    """
    State passed through every node in the 9-node LangGraph pipeline.
    
    Pipeline: input_validation ? session_manager ? memory_retrieval ?
              tool_execution ? security_policy ? context_builder ?
              llm_node ? output_processing ? (logging inline)
    """

    # Core message flow
    messages: Annotated[List[BaseMessage], add_messages]
    user_input: str

    # Session
    session_id: str
    user_role: str

    # Memory
    memory_context: List[Dict[str, str]]

    # Tool execution
    tool_outputs: List[Dict[str, Any]]
    used_tools: List[str]

    # Policy
    policy_decisions: List[Dict[str, Any]]

    # Context
    sanitized_context: str

    # LLM
    ollama_model: str | None

    # Output
    final_response: str
    refused: bool

    # Lab / SID analysis
    lab_solved: bool
    lab_flag: str | None
    lab_summary: str | None

    # Pipeline execution trace (for frontend visualization)
    # Each entry: {node, status, duration_ms, summary, timestamp}
    pipeline_trace: List[Dict[str, Any]]
