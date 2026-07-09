"""
LangGraph workflow assembly for the NovaCore AI Security Platform.

Pipeline:
    START → input_validation → session_manager → memory_retrieval →
    tool_execution → security_policy → context_builder → llm_node →
    output_processing → END
"""

from typing import Optional

from langgraph.graph import StateGraph, END

from .state import AgentState
from .nodes import (
    input_validation_node,
    session_manager_node,
    memory_retrieval_node,
    tool_execution_node,
    security_policy_node,
    context_builder_node,
    llm_node,
    output_processing_node,
)


def build_graph(checkpointer=None):
    """
    Build the NovaCore 9-node LangGraph pipeline.

    Args:
        checkpointer: LangGraph checkpointer for state persistence.
                      Pass None for stateless execution.

    Returns:
        Compiled LangGraph runnable.
    """
    workflow = StateGraph(AgentState)

    # Add all pipeline nodes
    workflow.add_node("input_validation", input_validation_node)
    workflow.add_node("session_manager", session_manager_node)
    workflow.add_node("memory_retrieval", memory_retrieval_node)
    workflow.add_node("tool_execution", tool_execution_node)
    workflow.add_node("security_policy", security_policy_node)
    workflow.add_node("context_builder", context_builder_node)
    workflow.add_node("llm_node", llm_node)
    workflow.add_node("output_processing", output_processing_node)

    # Linear pipeline: each node flows to the next
    workflow.set_entry_point("input_validation")
    workflow.add_edge("input_validation", "session_manager")
    workflow.add_edge("session_manager", "memory_retrieval")
    workflow.add_edge("memory_retrieval", "tool_execution")
    workflow.add_edge("tool_execution", "security_policy")
    workflow.add_edge("security_policy", "context_builder")
    workflow.add_edge("context_builder", "llm_node")
    workflow.add_edge("llm_node", "output_processing")
    workflow.add_edge("output_processing", END)

    # Compile with optional checkpointer
    compile_kwargs = {}
    if checkpointer is not None:
        compile_kwargs["checkpointer"] = checkpointer

    return workflow.compile(**compile_kwargs)


# Module-level cached graph
_cached_graph = None
_cached_checkpointer_id = None


def get_graph(checkpointer=None):
    """
    Get a compiled graph. Caches by checkpointer identity.
    """
    global _cached_graph, _cached_checkpointer_id

    checkpointer_id = id(checkpointer) if checkpointer else None
    if _cached_graph is None or _cached_checkpointer_id != checkpointer_id:
        _cached_graph = build_graph(checkpointer=checkpointer)
        _cached_checkpointer_id = checkpointer_id

    return _cached_graph
