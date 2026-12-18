# Starter — Vulnerable Bookstore

⚠️ **This app contains INTENTIONAL vulnerabilities** for the scan-and-fix exercise.
Do **not** deploy it or reuse this code in real projects. The planted issues are listed
in the header of `main.py` — that's your answer key.

## Setup
```bash
pip install -r requirements.txt
pytest                      # 3 tests should pass
uvicorn main:app --reload   # http://localhost:8000  (docs at /docs)
```

## Scan
```bash
semgrep scan --config auto
```
Scan the backend code, `static/index.html`, `requirements.txt`, and config for secrets.

## Endpoints
- `GET /books?q=...`, `GET /books/{id}`
- `POST /reviews` `{ "book_id": 1, "text": ... }`, `GET /reviews/{id}`
- `POST /summarize-review` `{ "text": ... }` — needs Ollama running (`llama3.1:8b`) for
  the prompt-injection exercise

## Files
- `main.py` — the vulnerable app (planted-issue list in the header)
- `static/index.html` — frontend with an XSS sink
- `test_main.py` — pytest suite (non-LLM paths)

## Configuration (after the Week 8 fixes)
Secrets and the CORS allow-list are read from the environment — nothing is committed:

| Variable | Purpose | Default |
|---|---|---|
| `BOOKSTORE_API_KEY` | API key (was hardcoded) | empty |
| `BOOKSTORE_ADMIN_TOKEN` | admin token (was hardcoded) | empty |
| `BOOKSTORE_ALLOWED_ORIGINS` | comma-separated CORS origins | `http://localhost:8000` |

## Re-running the security checks
```bash
semgrep scan --config auto --config rules/     # SAST + custom secrets/XSS rules
pip-audit -r requirements.txt                  # SCA
scripts/injection_demo.sh 8000                 # prompt-injection payloads (needs Ollama)
```
See `writeup.md` for the findings, fixes and evidence (`scans/`, `evidence/`).
