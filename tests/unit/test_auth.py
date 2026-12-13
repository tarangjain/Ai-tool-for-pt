"""Tests for authenticated scanning: AuthContext, login, and header injection."""

from vajra.core.auth import AuthContext, auth_from_headers, login, parse_header_arg
from vajra.core.executor import ToolExecutor
from vajra.core.validation import make_sandboxed_fetch
from vajra.models.schemas import Scope
from vajra.safety.policy import ApprovalPolicy
from vajra.tools.registry import get_tool


def _public(_host):
    return ["93.184.216.34"]


# --- AuthContext ---------------------------------------------------------------

def test_effective_headers_folds_cookies():
    ctx = AuthContext(headers={"X-A": "1"}, cookies={"session": "abc", "csrf": "z"})
    h = ctx.effective_headers()
    assert h["X-A"] == "1"
    assert h["Cookie"] == "session=abc; csrf=z"


def test_parse_and_build_from_headers():
    assert parse_header_arg("Authorization: Bearer xyz") == ("Authorization", "Bearer xyz")
    ctx = auth_from_headers(["Authorization: Bearer xyz", "X-Env=staging"])
    assert ctx.headers["Authorization"] == "Bearer xyz"
    assert ctx.headers["X-Env"] == "staging"


# --- login flow ----------------------------------------------------------------

def test_login_extracts_bearer_and_cookie():
    curl_out = (
        "HTTP/1.1 200 OK\r\n"
        "Set-Cookie: session=abc123; Path=/; HttpOnly\r\n"
        "Content-Type: application/json\r\n\r\n"
        '{"authentication":{"token":"JWT.T.OKEN"}}'
    )

    def fake_runner(argv, timeout):
        # sanity: the login body was sent
        assert "--data" in argv
        return 0, curl_out, "", False

    scope = Scope(in_scope=["localhost"], allow_private_ranges=True)
    auth = login(
        scope, "http://localhost:3000/rest/user/login",
        json_body={"email": "a@b.c", "password": "x"},
        token_json_field="authentication.token",
        cookie_names=["session"],
        allow_private=True, runner=fake_runner, resolver=_public,
    )
    assert auth.headers["Authorization"] == "Bearer JWT.T.OKEN"
    assert auth.cookies["session"] == "abc123"


def test_login_rejects_out_of_scope():
    scope = Scope(in_scope=["example.com"])
    try:
        login(scope, "http://evil.test/login", runner=lambda a, t: (0, "", "", False))
    except ValueError as exc:
        assert "scope" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected out-of-scope login to raise")


# --- header injection into tools & fetch --------------------------------------

def test_executor_injects_auth_headers_without_leaking_to_audit():
    seen = {}

    def spy_runner(argv, timeout):
        seen["argv"] = argv
        return 0, '{"url":"http://localhost:3000","status_code":200,"title":"X"}\n', "", False

    scope = Scope(in_scope=["localhost"], allow_private_ranges=True)
    ex = ToolExecutor(
        scope, policy=ApprovalPolicy(yolo=True), runner=spy_runner, resolver=_public,
        auth=AuthContext(headers={"Authorization": "Bearer SECRET"}),
    )
    outcome = ex.run("httpx", "http://localhost:3000")
    assert outcome.completed
    # the auth header reached the container command line
    argv = seen["argv"]
    assert "-H" in argv
    assert "Authorization: Bearer SECRET" in argv
    # but it did NOT leak into the audited invocation arguments
    assert "headers" not in outcome.invocation.arguments


def test_httpx_build_args_include_injected_headers():
    spec = get_tool("httpx")
    args = spec.build_args("http://localhost:3000", {"headers": {"Cookie": "s=1"}})
    assert "-H" in args
    assert "Cookie: s=1" in args


def test_sandboxed_fetch_sends_auth_headers():
    seen = {}

    def spy_runner(argv, timeout):
        seen["argv"] = argv
        return 0, "HTTP/1.1 200 OK\r\n\r\nok", "", False

    scope = Scope(in_scope=["localhost"], allow_private_ranges=True)
    fetch = make_sandboxed_fetch(
        scope, allow_private=True, headers={"Authorization": "Bearer T"},
        runner=spy_runner, resolver=_public,
    )
    fetch("http://localhost:3000/")
    assert "Authorization: Bearer T" in seen["argv"]
