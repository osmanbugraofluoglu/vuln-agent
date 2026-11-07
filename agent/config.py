import os

MODEL_NAME = os.getenv(
    "VULN_AGENT_MODEL",
    "qwen2.5-coder:7b"
)

# Ollama adresi (run.ps1 -OllamaUrl ile de verilebilir)
OLLAMA_URL = os.getenv(
    "VULN_AGENT_OLLAMA_URL",
    "http://127.0.0.1:11434"
).rstrip("/")
