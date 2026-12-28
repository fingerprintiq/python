# fingerprintiq

[![PyPI](https://img.shields.io/pypi/v/fingerprintiq.svg)](https://pypi.org/project/fingerprintiq/)
[![Python](https://img.shields.io/pypi/pyversions/fingerprintiq.svg)](https://pypi.org/project/fingerprintiq/)
[![Downloads](https://img.shields.io/pypi/dm/fingerprintiq.svg)](https://pypi.org/project/fingerprintiq/)
[![License](https://img.shields.io/pypi/l/fingerprintiq.svg)](./LICENSE)

Official Python SDK for [FingerprintIQ](https://fingerprintiq.com) — three products in one package:

- **Identify** — check a visit from your page, look up a visitor
- **Sentinel** — classify API callers as browsers, AI agents, CLI tools, or bots
- **Pulse** — CLI usage analytics and machine fingerprinting

Links: [Docs](https://docs.fingerprintiq.com) · [PyPI](https://pypi.org/project/fingerprintiq/) · [Issues](https://github.com/fingerprintiq/python/issues)

## Installation

```bash
pip install fingerprintiq              # core (Identify + Sentinel + Pulse)
pip install 'fingerprintiq[fastapi]'   # + FastAPI / Starlette middleware
```

Requires Python 3.9+.

## Identify — check a visit

The page sends the `requestId` that `identify()` gave it. Before you act on it, ask us what it was:

```python
import os
from fingerprintiq import FingerprintIQ

fiq = FingerprintIQ(api_key=os.environ["FINGERPRINTIQ_SECRET_KEY"])  # fiq_secret_...

check = fiq.check_visit(body.get("requestId"), use="signup")
if check.is_blocked:
    return {"error": "We could not create this account."}, 403

account = create_account(body["email"], must_confirm_email=check.needs_proof)
```

- `is_blocked`: it is a bot, or one of your rules says block. It stays `True` when the same visit is sent again.
- `needs_proof`: a rule says challenge, or there is no visit to look at. `problem` says why: `missing`, `unknown`, `used`, `too_old` or `unavailable`.
- `visit`: [every field we have](https://docs.fingerprintiq.com/api/events), such as `check.visit["visitorId"]`. `None` when there is a `problem`. `check.visit["agent"]` is an AI agent or crawler: its `verified` is true only with proof.

A `requestId` is good for one signup, for 5 minutes (`max_age=300`, in seconds). `check_visit` tries again when the visit is not saved yet, never raises, and never blocks anybody because we could not be reached. It waits at most 2 seconds for each of 3 tries (`timeout=2`). A wrong key goes to the `fingerprintiq` logger, or to `on_error` if you pass a function.

In async code: `await fiq.acheck_visit(...)`, with the same arguments.

No account yet? Use `fiq_test_person` in the page and `fiq_secret_test` here.

## Identify — look up a visitor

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
from fastapi.responses import JSONResponse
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
    # An agent that is not who it says, or a script that pretends to be a browser.
    is_fake = result and result.agent and result.agent.contradicted
    if result and (is_fake or result.caller_type == "BROWSER_AUTOMATED"):
        return JSONResponse({"error": "Not allowed"}, status_code=403)
    return {"ok": True}
```

Do not refuse every `BOT_SCRAPER`: Google and the preview of a shared link are in it.

The default middleware mode is `"background"` so FingerprintIQ inspection does not add network latency to the request path. Use `mode="blocking"` only when the handler needs `request.state.sentinel` before responding.

### Which requests we look at

```python
import re

app.add_middleware(
    SentinelMiddleware,
    api_key="fiq_live_...",
    ignore_paths=["/internal", re.compile(r"^/v\d+/ping$")],
    aggregate_only_paths=["/api/status"],
    raw_sample_rate=0.25,
)
```

- `ignore_paths`: never sent to us, so `request.state.sentinel` is `None`. Images, scripts, styles, fonts, `/assets/`, `/static/`, `/favicon.ico` and `/robots.txt` are always skipped.
- `aggregate_only_paths`: counted in the totals, but not listed one by one. `/health`, `/api/health`, `/v1/health`, `/api/auth/ok`, `/api/auth/get-session`, `/api/openapi.json` and `/v1/openapi.json` always are.
- `sample_rate`: the share of the other requests that we get, from 0 to 1. The default is 1.
- `raw_sample_rate`: the share of requests that we list one by one, from 0 to 1. The totals count all of them. The default is 1.

A path is a string, which also covers what is below it (`"/internal"` covers `"/internal/jobs"`), a compiled pattern, or a function that gets the path and the ASGI scope and returns `True` or `False`. Your paths are added to ours.

`Sentinel(...).inspect_raw()` looks at every request you give it. It takes `aggregate_only=True` for one request, and `Sentinel` takes `raw_sample_rate`.

The key must have **Sentinel** ticked under API Keys in the dashboard. When our API refuses the key, your requests go on and one warning in the `fingerprintiq` logger says why.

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

`track()` only puts the command in a queue. A background thread reads the machine and sends the commands, after 30 seconds or 25 commands. `shutdown()` sends what is waiting and returns when we have it. When we do not answer, it gives up after about 1 second for one request and 2 seconds in all, and your tool goes on.

When we cannot be reached, the last 500 commands wait in memory for the next try. Commands after `shutdown()` are not recorded. Only the process that made the `Pulse` sends: after a fork, such as in a `multiprocessing` worker on Linux, call `track()` in the parent or make a new `Pulse`.

Check that it works:

```bash
FINGERPRINTIQ_DEBUG=1 my-cli deploy
# [fingerprintiq] Pulse sent 1 event for my-cli 1.2.3.
```

With `FINGERPRINTIQ_DEBUG=1`, Pulse also prints what went wrong, such as a key without the product Pulse. Without it, Pulse prints nothing, so your users never see this. It all goes to stderr.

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
