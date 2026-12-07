# blockbots

Server-side bot protection for Python — the counterpart to the PHP and Node clients.
WSGI, ASGI and Django middleware, one dependency, Python 3.9+.

```bash
pip install blockbots
```

## Response modes

Pass `mode="block_page"` (default) or `mode="api"` when
constructing `Blockbots` or configuring middleware. In Django set `"mode"` in
`settings.BLOCKBOTS`.

* **block_page** uses the existing HTML verification and block pages.
* **api** passes every decision to your handler. Inspect `request.blockbots`
  in Django, `request.scope["blockbots.decision"]` in FastAPI, or
  `environ["blockbots.decision"]` in WSGI. Direct callers get the same
  `Decision` from `client.check(request)`.

For `api`, install the campaign tracking tag once on the browser-facing
site (shared template or GTM) with the same campaign key. Unknown visitors are
allowed unless server checks identify a reason to block. The campaign policy
determines the action: Monitor can return `verdict="bot"` with `action="allow"`.

## Flask, Bottle, Pyramid — any WSGI app

Wrap the app, and the check runs before it. A check that runs *after* your view has
already answered protects nothing.

```python
from flask import Flask
from blockbots.wsgi import BlockbotsMiddleware

app = Flask(__name__)
app.wsgi_app = BlockbotsMiddleware(
    app.wsgi_app,
    api_key="YOUR_API_KEY",
    exclude=["/healthz", "/api"],
)

@app.get("/")
def index():
    return "hello"
```

## FastAPI, Starlette, Litestar — any ASGI app

```python
from fastapi import FastAPI
from blockbots.asgi import BlockbotsMiddleware

app = FastAPI()
app.add_middleware(BlockbotsMiddleware, api_key="YOUR_API_KEY")
```

The verify-bot call is blocking, so it runs in a worker thread — the event loop is
never held for the duration of an HTTP round trip.

## Django

```python
# settings.py
MIDDLEWARE = [
    "blockbots.django_middleware.BlockbotsMiddleware",   # first
    "django.middleware.security.SecurityMiddleware",
    ...
]

BLOCKBOTS = {
    "api_key": os.environ["BLOCKBOTS_API_KEY"],
    "exclude": ["/admin", "/healthz"],
}
```

Put it first. Django runs middleware top-down on the way in, so anything above it
answers before the check does.

That is the whole installation. Behind it: a visitor with a valid `__bbjwt` cookie
goes straight through, a verified crawler goes through, an unmasked fake crawler gets
403, and anything else navigating to a page gets the verification interstitial, which
reloads once the browser SDK has passed.

## Making the decision yourself

`check()` reads a request and returns a verdict without touching the response — for
anything the adapters do not cover, or when you want to log or rate-limit rather than
let the library answer.

```python
from blockbots import Blockbots, Request

bb = Blockbots(api_key=os.environ["BLOCKBOTS_API_KEY"])

decision = bb.check(Request(
    method="GET",
    path="/pricing?x=1",
    headers={"host": "example.com", "user-agent": ua, "accept": "text/html"},
    remote_addr="203.0.113.9",
    secure=True,
))

# Decision(action='challenge', allow=False, reason='unverified',
#          ip='203.0.113.9', user_agent='…', response=Response(...))

if not decision.allow:
    return HttpResponse(
        decision.response.body,
        status=decision.response.status,
        headers=decision.response.headers,
    )
```

Build the `Request` from what you already have:

```python
from blockbots.wsgi import request_from_environ          # a WSGI environ
from blockbots.asgi import request_from_scope            # an ASGI scope
from blockbots.django_middleware import request_from_django   # a Django HttpRequest
from blockbots import build_request_from_url             # a URL plus headers
```

Each adapter also leaves the decision where a view can read it without redoing the
work: `environ["blockbots.decision"]`, `scope["blockbots.decision"]`,
`request.blockbots`.

## Options

| Option | Default | |
|---|---|---|
| `api_key` | `$BLOCKBOTS_API_KEY` | required; raises `ValueError` without one |
| `api_url` | `https://api.blockbots.org/v1/verify-bot` | `$BLOCKBOTS_API_URL` |
| `sdk_url` | jsDelivr `@latest` | the browser SDK the pages import |
| `enabled` | `True` | `False` stands aside entirely |
| `debug` | `False` | `True` skips the token's IP binding. Development only |
| `retries`, `delay` | `1`, `1000` | passed to the browser SDK |
| `timeout` | `1.5` | seconds, for the verify-bot call |
| `cache_ttl` | `3600` | seconds a verdict is remembered |
| `cache_max` | `10000` | in-process entries before the oldest is dropped |
| `key_check_ttl` | `None` | Set a duration in seconds to opt into the legacy pre-challenge API check. |
| `challenge_status` | `200` | `200` or `503`; anything else becomes `200` |
| `cookie_name` | `__bbjwt` | |
| `trusted_proxies` | — | extra ranges, `"10.0.0.5,192.0.2.0/24"` or a list |
| `client_ip` | — | header name or `callable`, for hosts with no socket |
| `exclude` | `()` | `str` prefix, compiled regex, or `callable` |
| `selftest` | — | long secret; enables `?bb-selftest=`. `$BLOCKBOTS_SELFTEST` |
| `store` | in-process | object with `get(key)` / `set(key, value, ttl)` |

### Sharing verdicts between workers

The default cache lives in the process, and Python servers usually run several —
gunicorn and uvicorn fork workers, and each gets its own copy. A verdict is then
learned once per worker instead of once per site, which costs a few extra API calls
and nothing else.

To share them, hand over a store. Two methods is the whole interface:

```python
import redis
from blockbots import Blockbots

client = redis.Redis(decode_responses=True)

class RedisStore:
    def get(self, key):
        return client.get(key)

    def set(self, key, value, ttl):
        client.set(key, value, ex=ttl)

bb = Blockbots(api_key=..., store=RedisStore())
```

A store that raises is logged and treated as a miss: a Redis outage costs API calls,
not requests. Keys (`bb2_bot_<fnv1a64>`) are shared with the PHP and Node clients, so
one Redis can serve a mixed estate.

## Running behind a proxy

On an ordinary server the client address comes from the socket — `REMOTE_ADDR` under
WSGI, `scope["client"]` under ASGI — and it is preferred over any header wherever it
exists. Forwarding headers (`CF-Connecting-IP`, `True-Client-IP`, `X-Real-IP`,
`X-Forwarded-For`) are honoured only when the request arrives from a private address,
from Cloudflare (ranges built in), or from a range listed in `trusted_proxies`.
Trusting them unconditionally lets anyone pick their own IP with one curl flag, which
defeats the verdict cache and the token's IP binding at once. `X-Forwarded-For` is
read right to left.

nginx, Docker and a LAN load balancer need no configuration — they are private
addresses. Behind any other public CDN, list its ranges in `trusted_proxies`:
otherwise every visitor collapses onto the CDN's address and none of them can pass
verification.

Note that Django's `SECURE_PROXY_SSL_HEADER` and `USE_X_FORWARDED_HOST` are Django's
own settings and do not feed this library — `trusted_proxies` is the knob here.

## Serverless

Vercel, Netlify and Deno Deploy are recognised from their own environment, and only
the header that platform overwrites on every request is read.

**AWS Lambda behind API Gateway and Google Cloud Run are deliberately not
auto-detected**: both *append* to `X-Forwarded-For` rather than replacing it, so
there is no unspoofable end of the chain to read. Say where the address comes from:

```python
Blockbots(api_key=..., client_ip="x-real-ip")                  # a header name
Blockbots(api_key=..., client_ip=lambda env: env["REMOTE_ADDR"])  # or a callable
```

Mangum, Zappa and the Serverless framework all populate `REMOTE_ADDR` from the Lambda
event, so the socket path usually works there without any of this.

**If the address cannot be resolved, protection switches off for that request** and
logs why. That is deliberate: the API binds every token to the address it saw, so with
no address the token is refused, the visitor is sent back to the verification page,
and the site loops forever. A looping site is down, which is worse than an unprotected
one. The self-test shows it on one line:

```text
  resolved client ip     unknown
  ip came from           unresolved
```

## Diagnosing an installation

Every failure mode is invisible from outside: an unlisted proxy, middleware in the
wrong order, a dead key — each leaves a site that looks protected and is not.

Set `selftest` to a long secret and request any page with `?bb-selftest=<secret>`:

```text
environment    python, platform, cryptography, whether the library is active
this request   socket address, trusted-proxy status, resolved client IP and where it
               came from, browser?, navigation?, host, excluded?, forwarding headers
token          cookie present, accepted or not, verdict, aud / ip / seconds left
cache          store, entries, ttl
api            url, live round trip in ms, reachable, what it answered
```

It prints no secrets — not the API key, not the token. Leave the option unset and the
endpoint does not exist. The comparison is `hmac.compare_digest`.

The report is also available as data: `bb.selftest(request)` returns a `Response`
whether or not the secret is configured.

## How it decides

1. `?bb-selftest=<secret>` → print the report and stop. Checked first, because it has
   to answer "why is nothing happening" even when the library is standing aside.
2. Disabled, no `cryptography`, excluded path, or the API refused the key recently →
   allow.
3. A signed `__bbjwt` for this host and IP supplies the verdict and action locally. Monitor can allow a bot. Active Block can return a block. Older human tokens remain valid until expiry.
4. Not recognisably a browser and the User-Agent is not empty → ask the API, cache the
   verdict, 403 on a negative one.
5. Non-GET, or a fetch/XHR rather than a navigation → allow untouched.
6. In `block_page`, an unverified browser navigation opens the verification page. Its JavaScript handles any captcha issued by Active Block. In `api`, an unverified browser reaches the application with an unknown verdict.

**Bot detection is inverted on purpose.** There is no crawler pattern list; the
question asked is "does this look like a browser", because browsers are few and
slow-moving while crawlers are unbounded. Anything that fails is merely *routed* to
the API — not a verdict, so a miss costs one API call and nothing else.

**It fails open throughout.** An unreachable API, a cache error, a rejected key, a
raising `client_ip` callable, even a bug inside the middleware: the request is allowed
and the event logged to the `blockbots` logger. Bot protection must not be an outage
for the site it protects.

**Key checks.** By default, browser verification runs on the verification page.
A rejected key on a server-side crawler check disables protection for five minutes.
Until such a rejection is observed, a browser with a dead key can encounter a
verification page it cannot complete. Set `key_check_ttl` explicitly to retain the
legacy policy lookup before serving a browser verification page.

**Tokens fail closed.** The `alg` claim must say `EdDSA`, the signature must verify
against the API's Ed25519 key, `aud` must match this host, `exp` must be in the
future, and `ip` must match the resolved client address. One keypair signs for every
customer, so the `aud` check is what stops a token minted on one domain being
replayed on another. Without `cryptography` installed the library disables itself
rather than skipping verification.

## Logging

Everything goes to the `blockbots` logger. Nothing is printed and nothing is raised:

```python
import logging
logging.getLogger("blockbots").setLevel(logging.INFO)
```

## Testing

```bash
python -m unittest discover -s tests
```

70 tests, no test dependencies — standard-library `unittest`: the browser heuristic
against 27 User-Agent strings, IP resolution behind Cloudflare / Docker / a spoofing
client, token validation (including alg confusion and a payload swapped after
signing), the cache key, each decision branch, the WSGI and ASGI adapters, and ten
end-to-end tests over real HTTP against a stand that mimics `/v1/verify-bot`.

Mint test tokens with a long `exp`: the production lifetime is 240 seconds, and
short-lived fixtures expire between runs and read as regressions.

## Differences from the PHP and Node clients

Same decisions, same invariants; what the runtime changes:

- **One dependency.** PHP has ext-sodium and Node has built-in crypto; Python's
  standard library cannot verify Ed25519, so `cryptography` is required. The HTTP call
  is `urllib`, so neither `requests` nor `httpx` is dragged in.
- **Cache.** One in-process dict instead of APCu → Redis → Memcached → files, but
  unlike Node it is per *worker*, not per server — see above.
- **Three adapters instead of one.** Python splits WSGI from ASGI, and Django has its
  own middleware convention, so there are three thin wrappers over one `check()`.
- **`exclude`.** No equivalent in the PHP client, where it is a known gap.

## Known gaps

- The SDK is pulled from jsDelivr at `@latest` with no `integrity`: any publish runs
  on every site immediately, and a swapped file is undetectable. Pin it with `sdk_url`
  if that matters to you.
- `aud` and the request body's `ua` field are what this client depends on from the
  API. A mismatch shows up as every visitor stuck in a verification loop, not as an
  error.
