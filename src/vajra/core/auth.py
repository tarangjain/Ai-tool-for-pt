"""Authenticated scanning — test the app as a logged-in user.

Two ways to supply auth, both producing an :class:`AuthContext` (headers + cookies)
that the executor injects into every tool request and the validator injects into every
probe:

  * **Static** — paste a session token or cookie (``--auth-header`` on the CLI). Common
    in practice: the tester logs in by hand and hands Vajra the bearer/cookie.
  * **Login flow** — :func:`login` POSTs credentials via sandboxed curl and extracts a
    bearer token (from a JSON field) and/or session cookie (from Set-Cookie).

Auth material is injected only into the *executed* request, never into the audited
proposal, so tokens don't land in the audit log.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from vajra.core.validation import HttpResponse, parse_curl
from vajra.models.schemas import Scope
from vajra.safety.scope import is_in_scope
from vajra.safety.ssrf import Resolver, evaluate_ssrf
from vajra.sandbox.docker_exec import Runner, SandboxLimits, run_sandboxed


@dataclass
class AuthContext:
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)

    def is_empty(self) -> bool:
        return not self.headers and not self.cookies

    def effective_headers(self) -> dict[str, str]:
        """Headers to attach to a request, folding cookies into a Cookie header."""
        out = dict(self.headers)
        if self.cookies:
            jar = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            out["Cookie"] = f"{out['Cookie']}; {jar}" if out.get("Cookie") else jar
        return out


def parse_header_arg(raw: str) -> tuple[str, str]:
    """Parse a ``Name: value`` (or ``Name=value``) CLI header argument."""
    sep = ":" if ":" in raw else "="
    key, _, value = raw.partition(sep)
    return key.strip(), value.strip()


def auth_from_headers(raw_headers: list[str]) -> AuthContext:
    return AuthContext(headers=dict(parse_header_arg(h) for h in raw_headers if h.strip()))


def _dig(body: Any, dotted: str) -> Any:
    cur = body
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _parse_set_cookies(header_value: str, wanted: list[str] | None) -> dict[str, str]:
    cookies: dict[str, str] = {}
    # curl folds multiple Set-Cookie into a comma-joined value; split conservatively.
    for chunk in header_value.split(","):
        pair = chunk.split(";", 1)[0].strip()
        if "=" in pair:
            name, _, val = pair.partition("=")
            name = name.strip()
            if not wanted or name in wanted:
                cookies[name] = val.strip()
    return cookies


def login(
    scope: Scope,
    login_url: str,
    *,
    method: str = "POST",
    form: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
    token_json_field: str | None = None,
    token_header: str = "Authorization",
    token_prefix: str = "Bearer ",
    cookie_names: list[str] | None = None,
    allow_private: bool = False,
    runner: Runner | None = None,
    resolver: Resolver | None = None,
    limits: SandboxLimits | None = None,
) -> AuthContext:
    """Authenticate against ``login_url`` (scope + SSRF checked) and build an AuthContext."""
    sd = is_in_scope(login_url, scope)
    if not sd.allowed:
        raise ValueError(f"login url out of scope: {sd.reason}")
    ss = evaluate_ssrf(login_url, allow_private=allow_private, resolver=resolver)
    if not ss.allowed:
        raise ValueError(f"login url blocked by SSRF guard: {ss.reason}")

    args = ["-s", "-S", "-i", "--max-time", "20", "-X", method]
    for key, value in (extra_headers or {}).items():
        args += ["-H", f"{key}: {value}"]
    if json_body is not None:
        args += ["-H", "Content-Type: application/json", "--data", json.dumps(json_body)]
    elif form is not None:
        body = "&".join(f"{k}={v}" for k, v in form.items())
        args += ["-H", "Content-Type: application/x-www-form-urlencoded", "--data", body]
    args.append(login_url)

    result = run_sandboxed("curlimages/curl:latest", args, limits or SandboxLimits(), runner=runner)
    resp: HttpResponse = parse_curl(result.stdout)

    auth = AuthContext()
    if token_json_field:
        try:
            token = _dig(json.loads(resp.body), token_json_field)
        except json.JSONDecodeError:
            token = None
        if token:
            auth.headers[token_header] = f"{token_prefix}{token}"
    set_cookie = resp.headers.get("set-cookie")
    if set_cookie:
        auth.cookies.update(_parse_set_cookies(set_cookie, cookie_names))
    return auth
