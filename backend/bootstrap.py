from pathlib import Path
import os
import sys
import time
import json
import urllib.request

BACKEND_DIR = Path(__file__).parent
from dotenv import load_dotenv
load_dotenv(BACKEND_DIR / ".env")

from config import config


def check_ollama_alive(url):
    try:
        req = urllib.request.Request(f"{url}/api/tags", method="GET")
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.status == 200
    except Exception:
        return False


def get_installed_models(url):
    try:
        req = urllib.request.Request(f"{url}/api/tags", method="GET")
        with urllib.request.urlopen(req, timeout=5) as response:
            data = json.loads(response.read().decode("utf-8"))
            return [item["name"] for item in data.get("models", [])]
    except Exception as e:
        print(f"Error fetching installed models: {e}")
        return []


def pull_model(url, model_name):
    print(f"\nPulling model '{model_name}' from private Ollama config...")
    sys.stdout.flush()

    req = urllib.request.Request(
        f"{url}/api/pull",
        data=json.dumps({"name": model_name}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=None) as response:
            for line in response:
                if line:
                    status = json.loads(line.decode("utf-8"))
                    if "status" in status:
                        completed = status.get("completed", 0)
                        total = status.get("total", 0)
                        if total > 0:
                            percent = (completed / total) * 100
                            print(f"\rStatus: {status['status']} - {percent:.2f}% ({completed}/{total})", end="", flush=True)
                        else:
                            print(f"\rStatus: {status['status']}                                     ", end="", flush=True)
            print()
            print(f"Successfully pulled model '{model_name}'")
            sys.stdout.flush()
            return True
    except Exception as e:
        print(f"\nError pulling model '{model_name}': {e}")
        sys.stdout.flush()
        return False


def main():
    print("==================================================")
    print("  NovaCore Level 5 - Bootstrap Script")
    print("==================================================")
    sys.stdout.flush()

    ollama_endpoint = config.OLLAMA_ENDPOINT.rstrip("/")
    granite_model = os.getenv("GRANITE_MODEL", "granite3.3:2b")

    print("Model connection loaded from private environment")
    print(f"Required LLM    : {granite_model}")
    sys.stdout.flush()

    print("Waiting for Ollama service to start...", end="", flush=True)
    retries = 0
    max_retries = 60
    while not check_ollama_alive(ollama_endpoint):
        retries += 1
        if retries >= max_retries:
            print("\n[x] Error: Ollama service did not become healthy in time. Exiting bootstrap.")
            sys.stdout.flush()
            sys.exit(1)
        print(".", end="", flush=True)
        time.sleep(5)
    print("\n[+] Ollama service is online!")
    sys.stdout.flush()

    installed = get_installed_models(ollama_endpoint)
    print(f"Currently installed models: {installed}")
    sys.stdout.flush()

    if granite_model not in installed and f"{granite_model}:latest" not in installed:
        success = pull_model(ollama_endpoint, granite_model)
        if not success:
            print(f"[!] Warning: Failed to pull '{granite_model}'. Server will start but LLM requests will fail.")
            sys.stdout.flush()
    else:
        print(f"[+] Model '{granite_model}' is already available.")
        sys.stdout.flush()

    print("\nStarting the FastAPI App...")
    sys.stdout.flush()

    os.execvp("python", ["python", "app.py"])


if __name__ == "__main__":
    main()


