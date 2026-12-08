# API Guard

Lightweight Python utility to scan configuration and source files for potentially exposed API keys/tokens and verify endpoint or webhook reachability.

## Key Features
- **Secret & Token Pattern Scanning:** Detects common API key, bearer token, and credential patterns across project files.
- **Endpoint & Webhook Health Check:** Sends lightweight HTTP requests to verify status codes and response latency.
- **Zero Heavy Dependencies:** Built around standard Python tooling so it runs smoothly on desktops, servers, and mobile Linux/Termux environments.

## Quick Usage
```bash
python3 guard.py scan ./project_dir
python3 guard.py check [https://example.com/webhook](https://example.com/webhook)
