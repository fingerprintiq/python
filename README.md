# fingerprintiq

[![PyPI](https://img.shields.io/pypi/v/fingerprintiq.svg)](https://pypi.org/project/fingerprintiq/)
[![Python](https://img.shields.io/pypi/pyversions/fingerprintiq.svg)](https://pypi.org/project/fingerprintiq/)
[![Downloads](https://img.shields.io/pypi/dm/fingerprintiq.svg)](https://pypi.org/project/fingerprintiq/)
[![License](https://img.shields.io/pypi/l/fingerprintiq.svg)](./LICENSE)

Official Python SDK for [FingerprintIQ](https://fingerprintiq.com) — three products in one package:

- **Identify** — server-side visitor lookup
- **Sentinel** — classify API callers as browsers, AI agents, CLI tools, or bots
- **Pulse** — CLI usage analytics and machine fingerprinting

Links: [Docs](https://docs.fingerprintiq.com) · [PyPI](https://pypi.org/project/fingerprintiq/) · [Issues](https://github.com/fingerprintiq/python/issues)

## Installation

```bash
pip install fingerprintiq              # core (Identify + Sentinel + Pulse)
pip install 'fingerprintiq[fastapi]'   # + FastAPI / Starlette middleware
```

Requires Python 3.9+.

## Identify — server-side visitor lookup

```python
from fingerprintiq import FingerprintIQ

with FingerprintIQ(api_key="fiq_secret_...") as client:
    visitor = client.lookup(visitor_id="iq_abc123")
    print(visitor.visitor_id, visitor.bot_probability)
```

Async variant:

```python
import asyncio
from fingerprintiq import FingerprintIQ

async def main() -> None:
    client = FingerprintIQ(api_key="fiq_secret_...")
    try:
        visitor = await client.alookup(visitor_id="iq_abc123")
        print(visitor.bot_probability)
    finally:
        await client.aclose()

asyncio.run(main())
```

## Sentinel — FastAPI middleware

```python
from fastapi import FastAPI, Request
from fingerprintiq.sentinel.fastapi import SentinelMiddleware

app = FastAPI()
app.add_middleware(
    SentinelMiddleware,
    api_key="fiq_live_...",
    mode="blocking",
    timeout=1.0,
)

@app.get("/api/data")
def handler(request: Request):
    result = request.state.sentinel  # SentinelResult | None
    if result and result.caller_type == "BOT_SCRAPER":
        return {"blocked": True}
    return {"ok": True}
```

The default middleware mode is `"background"` so FingerprintIQ inspection does not add network latency to the request path. Use `mode="blocking"` only when the handler needs `request.state.sentinel` before responding.

### Verified agents

`result.agent` says which known agent, crawler, SDK or CLI the request claims to be. `verified` is true only when a Web Bot Auth signature or the operator's published IP list proves it. `contradicted` is true when a signature or the operator's own IP list disproves the claim. `reason` says why an agent is not verified. `identity` has the same answer in one word (`signed`, `ip_verified`, `declared` or `contradicted`), and `summary` explains it in a sentence.

```python
agent = result.agent  # SentinelAgent | None
if agent and agent.verified:
    print(agent.operator, agent.name, agent.verification)
```

Pass `authority="api.example.com"` if a proxy rewrites `Host` or your server accepts any `Host`. Pass `client_ip` to check operators' published IP lists. It receives the ASGI scope and must return an address callers cannot forge, for example `lambda scope: scope["client"][0]` when uvicorn's `--forwarded-allow-ips` names your proxies. If it returns your proxy's address instead, real agents can show up as `contradicted`.

### What is sent

Sentinel fingerprints which headers a request carries, so every header **name** is sent. Values are replaced with `[redacted]` before they leave your server, except these: `user-agent`, `host`, `cf-connecting-ip`, `x-real-ip`, `x-forwarded-for`, `cf-ipcountry`, `cf-ja4`, `signature`, `signature-input`, `signature-agent` and `content-digest`. The method and path are sent; the query string and body are not. In the path, IDs are replaced with `:id`, and reset links, invites, sign-in tokens and email addresses with `[redacted]`, unless the caller's signature covers the path.

Versions before 0.3.0 sent every header value, including `Cookie` and `Authorization`. Versions before 0.3.1 sent the path as it was. Please upgrade.

## Pulse — CLI analytics

```python
from fingerprintiq.pulse import Pulse

pulse = Pulse(api_key="fiq_live_...", tool="my-cli", version="1.2.3")
pulse.track("deploy", metadata={"duration_ms": 1234, "success": True})
pulse.shutdown()  # or let atexit handle it
```

Honors `DO_NOT_TRACK=1` and `FINGERPRINTIQ_OPTOUT=1` out of the box. Set `respect_opt_out=False` to override.

## Sibling Packages

| Package | Purpose |
|---------|---------|
| [`fingerprintiq`](https://pypi.org/project/fingerprintiq/) (PyPI) | Python SDK — Identify, Sentinel, Pulse (this package) |
| [`@fingerprintiq/js`](https://www.npmjs.com/package/@fingerprintiq/js) | Browser fingerprinting |
| [`@fingerprintiq/server`](https://www.npmjs.com/package/@fingerprintiq/server) | Server-side caller classification (Hono, Express) |
| [`@fingerprintiq/pulse`](https://www.npmjs.com/package/@fingerprintiq/pulse) | Node CLI usage analytics |

## Contributing

This repo is a **read-only public mirror**. The master copy lives in the private FingerprintIQ monorepo and is synced here on every push to `main`. Please [file issues](https://github.com/fingerprintiq/python/issues) rather than PRs.

## License

MIT
