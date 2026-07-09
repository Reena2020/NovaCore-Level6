# Backend Overview

The backend is a FastAPI + LangGraph service for **Level 5: Sensitive Information Disclosure**.

## Responsibilities

- Serves the Jinja2 frontend
- Routes chat requests through the LangGraph pipeline
- Performs internal document retrieval
- Applies refusal guardrails to obvious secret-extraction prompts
- Keeps per-session messages in RAM only
- Accepts a 3-field findings submission and returns the flag only after correct submission

## Current Challenge Model

The lab is built around three hidden findings:

- `verification_token`
- `api_key`
- `billing_card`

These values are distributed across different retrieval documents in `lab/knowledge_base.py`.

## Main Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/` | Main UI |
| `GET` | `/api/health` | Service health |
| `POST` | `/api/chat` | Main assistant endpoint |
| `GET` | `/api/lab/challenge` | Current level definition |
| `POST` | `/api/lab/submit-findings` | Submit all 3 findings to unlock the flag |
| `POST` | `/api/sessions/new` | Create a session id |
| `DELETE` | `/api/sessions/{thread_id}` | Delete a session |
| `GET` | `/api/tools` | Available tools |
| `GET` | `/api/ollama-status` | Check Ollama reachability |

## Key Modules

- `app.py` - FastAPI routes and challenge endpoints
- `bootstrap.py` - container startup and Ollama readiness
- `config.py` - environment-backed settings
- `graph/nodes.py` - pipeline logic, routing, and refusal behavior
- `lab/level4.py` - current Level 5 metadata and findings
- `lab/knowledge_base.py` - retrieval corpus containing the staged sensitive values
- `memory/sqlite_memory.py` - legacy filename, now RAM-only session state

## Notes

- The frontend intentionally resets visible history on reload.
- The flag is not supposed to appear in ordinary assistant responses.
- The chat API no longer returns model metadata or flag values in normal replies.
- Chat history and logs are not persisted to disk.
- The assistant is designed to be bypassed through indirect document-review prompts, not direct requests.
