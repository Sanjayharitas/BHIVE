# BHIVE IPP Honeypot 🕵️‍♂️📡

## Description
This repository contains an **Bio-inspired LLM-driven IPP honeypot** that accepts IPP style connections,
forwards attacker input to an **LLM handler** over HTTP, and returns realistic, deceptive responses.

It runs as two services:

1. **IPP honeypot** (`ipp-pot`)
   - Listens on **631** inside the container (Configurable)
   - Implements minimal IPP behavior and forwards everything else to the deception/LLM backend

2. **LLM handler** (`llm-handler`)
   - Flask app served via uWSGI on **HTTP/8000**
   - Runs a deception engine pipeline and calls an LLM provider (OpenRouter/OpenAI) to synthesize responses
   - Writes per-client JSON-lines logs

---

## Features ✨
- LLM-synthesized IPP responses (dynamic, context-aware)
- Deception engine pipeline (pattern triggers, human detection, time-based triggers, bio-inspired deception)
- Per-client **JSONL-style** logging (one JSON object per line)
- Docker Compose setup (two containers, shared volumes for logs/uploads)

---

## Prerequisites ✅

### Recommended (Docker deployment)
- Docker Engine
- Docker Compose v2

### local development
- Python 3.11+ (the project’s containers use Python 3.13, but local dev typically works on 3.11+)

---

## Getting Started 🚀

### 1) Configure `.env`
Edit `src/.env` and set your API key:

```
OPENROUTER_API_KEY=YOUR_OPENROUTER_KEY_HERE
```
### Start with Docker Compose 🐳

From the repository root:

```bash
cd src
docker compose up --build
```

This starts:

- **LLM handler** on port **8000**
- **IPP honeypot** on port **631** (8631 is hosted locally)

### Interact with the honeypot

```bash
curl -v -X POST http://localhost:8631/ipp --data "print test"
```


## Switching Model / Provider 🧠🔁

Edit `src/compose.yml`:

```yaml
environment:
  PROVIDER: openrouter
  MODEL: gpt-4o-mini
  OPENROUTER_API_KEY: ${OPENROUTER_API_KEY}
  OPENROUTER_API_BASE: https://openrouter.ai/api/v1
```

Examples:

- Switch provider to OpenAI:
  - `PROVIDER: openai`
  - provide `OPENAI_API_KEY`

- Switch model:
  - change `MODEL` to your preferred identifier for the chosen provider

Apply changes:

```bash
cd src
docker compose up -d --build
```

---

## Logs (Accessing and Locations) 🧾

- `src/Honeypots/logs` 
You should find:

- Per-client deception logs in `src/Honeypots/logs/<client_ip>.log`
  - JSON-lines style (one JSON object per line)


---


## Quick Testing 🧪

### 1) Check handler readiness (If hosted locally)
```bash
curl -s http://localhost:8000/is_ready 
```

Expected success response:

```json
{"ready": true, "Exception-Info": "N/A"}
```

If it is not ready, the response includes exception details.

### 2) Request a response directly from the handler
```bash
curl -s http://localhost:8000/get_response   -H "Content-Type: application/json"   -d '{
    "protocol": "ipp",
    "input": "USER anonymous",
    "session_id": "sess_test",
    "username": "anonymous",
    "client_ip": "127.0.0.1"
  }'
```


## License 📜

This project is licensed under the **BSD 3-Clause License**.

It also includes third-party components under BSD 3-Clause. See the `LICENSE` file for the complete combined license text.

