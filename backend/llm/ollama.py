"""Helpers for ChatOllama."""

from typing import Optional

from langchain_ollama import ChatOllama

from config import config


def get_llm(
    model: Optional[str] = None,
    temperature: Optional[float] = None,
) -> ChatOllama:
    """Build a ChatOllama instance using config defaults when omitted."""
    return ChatOllama(
        base_url=config.OLLAMA_ENDPOINT,
        model=model or config.OLLAMA_MODEL,
        temperature=temperature if temperature is not None else config.LLM_TEMPERATURE,
        num_predict=config.LLM_MAX_TOKENS,
    )

