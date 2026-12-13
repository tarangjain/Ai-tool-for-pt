"""Tests for the validation/PoC phase."""

from vajra.core.blackboard import Blackboard
from vajra.core.validation import (
    HttpResponse,
    OpenRedirectValidator,
    PathTraversalValidator,
    ReflectedXSSValidator,
    SQLiValidator,
    SSRFValidator,
    ValidationContext,
    ValidationEngine,
    parse_curl,
)
from vajra.models.schemas import Finding, FindingStatus, Severity


def candidate(title, cwe=None, target="http://app/x"):
    return Finding(title=title, severity=Severity.HIGH, status=FindingStatus.CANDIDATE,
                   target=target, cwe=cwe)


# --- individual validators -----------------------------------------------------

def test_xss_confirms_on_reflected_payload():
    # fetch echoes whatever it is given (reflects the query) → payload appears unescaped
    def fetch(url):
        # simulate reflection: body contains the raw payload from the query string
        payload = url.split("vajra_probe=", 1)[1]
        from urllib.parse import unquote
        return HttpResponse(200, {}, f"<html>search: {unquote(payload)}</html>")

    v = ReflectedXSSValidator()
    f = candidate("Reflected XSS", cwe="CWE-79")
    ctx = ValidationContext(fetch=fetch)
    out = v.validate(f, ctx)
    assert out.confirmed is True
    assert out.evidence is not None


def test_xss_not_confirmed_when_escaped():
    def fetch(url):
        return HttpResponse(200, {}, "<html>search: &lt;svg&gt; (escaped)</html>")

    out = ReflectedXSSValidator().validate(candidate("XSS", cwe="CWE-79"),
                                           ValidationContext(fetch=fetch))
    assert out.confirmed is False


def test_path_traversal_confirms_on_passwd_signature():
    def fetch(url):
        return HttpResponse(200, {}, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:")

    out = PathTraversalValidator().validate(candidate("Path Traversal", cwe="CWE-22"),
                                            ValidationContext(fetch=fetch))
    assert out.confirmed is True
    assert "etc/passwd" in out.reproduction


def test_path_traversal_not_confirmed_without_signature():
    def fetch(url):
        return HttpResponse(404, {}, "Not Found")

    out = PathTraversalValidator().validate(candidate("Path Traversal", cwe="CWE-22"),
                                            ValidationContext(fetch=fetch))
    assert out.confirmed is False


# --- SQLi ----------------------------------------------------------------------

def test_sqli_confirms_on_error_differential():
    def fetch(url):
        if "vajra_sqli=" in url:
            return HttpResponse(500, {}, "Error: you have an error in your SQL syntax near ''")
        return HttpResponse(200, {}, "normal page")

    out = SQLiValidator().validate(candidate("SQL Injection", cwe="CWE-89"),
                                   ValidationContext(fetch=fetch))
    assert out.confirmed is True


def test_sqli_not_confirmed_when_baseline_also_errors():
    # If the baseline already shows the 'error', there's no differential → not confirmed.
    def fetch(url):
        return HttpResponse(200, {}, "you have an error in your SQL syntax")

    out = SQLiValidator().validate(candidate("SQLi", cwe="CWE-89"),
                                   ValidationContext(fetch=fetch))
    assert out.confirmed is False


# --- open redirect -------------------------------------------------------------

def test_open_redirect_confirms_on_offsite_location():
    def fetch_raw(url):
        # simulate a vulnerable endpoint that 302s to whatever the param points at
        location = url.split("=", 1)[-1]  # the injected canary (URL-encoded)
        return HttpResponse(302, {"location": location}, "")

    v = OpenRedirectValidator()
    ctx = ValidationContext(fetch=lambda u: HttpResponse(200, {}, ""), fetch_raw=fetch_raw)
    out = v.validate(candidate("Open Redirect", cwe="CWE-601"), ctx)
    assert out.confirmed is True
    assert out.evidence is not None


def test_open_redirect_inconclusive_without_raw_fetch():
    out = OpenRedirectValidator().validate(
        candidate("Open Redirect", cwe="CWE-601"),
        ValidationContext(fetch=lambda u: HttpResponse(200, {}, "")),
    )
    assert out.confirmed is False
    assert "non-redirect" in out.reason


# --- SSRF (out-of-band) --------------------------------------------------------

def test_ssrf_inconclusive_without_collaborator():
    out = SSRFValidator().validate(
        candidate("SSRF", cwe="CWE-918"),
        ValidationContext(fetch=lambda u: HttpResponse(200, {}, "")),
    )
    assert out.confirmed is False
    assert "collaborator" in out.reason


def test_ssrf_confirms_when_collaborator_sees_hit():
    hits = {}

    def fetch(url):
        # pretend the target fetched our canary, recording its token
        if ".oob.example" in url:
            token = url.split("http://", 1)[1].split(".oob.example", 1)[0]
            # token appears twice (scheme-encoded); take the marker
            hits["seen"] = True
        return HttpResponse(200, {}, "")

    out = SSRFValidator().validate(
        candidate("SSRF", cwe="CWE-918"),
        ValidationContext(fetch=fetch, collaborator=lambda token: hits.get("seen", False)),
    )
    assert out.confirmed is True


# --- engine --------------------------------------------------------------------

def test_engine_promotes_only_confirmed():
    bb = Blackboard(target="http://app")
    bb.findings.append(candidate("Path Traversal", cwe="CWE-22"))
    bb.findings.append(candidate("Reflected XSS", cwe="CWE-79"))
    bb.findings.append(candidate("Some info leak", cwe="CWE-200"))  # no validator applies

    def fetch(url):
        # only the traversal probe returns the passwd signature
        if "etc/passwd" in url:
            return HttpResponse(200, {}, "root:x:0:0:root:/root:/bin/bash")
        return HttpResponse(200, {}, "nothing reflected here")

    events = []
    n = ValidationEngine().validate_all(
        bb, ValidationContext(fetch=fetch), on_event=lambda k, p: events.append((k, p))
    )
    assert n == 1
    confirmed = bb.confirmed_findings()
    assert len(confirmed) == 1
    assert confirmed[0].title == "Path Traversal"
    assert confirmed[0].is_reportable is True          # has evidence + CONFIRMED
    # the unconfirmed ones remain candidates (never auto-marked false positive)
    assert len(bb.candidate_findings()) == 2
    assert bb.reportable_findings() == confirmed


def test_engine_never_demotes_to_false_positive():
    bb = Blackboard(target="http://app")
    bb.findings.append(candidate("Reflected XSS", cwe="CWE-79"))
    ValidationEngine().validate_all(
        bb, ValidationContext(fetch=lambda u: HttpResponse(200, {}, "safe"))
    )
    assert bb.findings[0].status == FindingStatus.CANDIDATE


# --- curl parsing --------------------------------------------------------------

def test_parse_curl_single_response():
    raw = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>hi</html>"
    r = parse_curl(raw)
    assert r.status == 200
    assert r.headers["content-type"] == "text/html"
    assert r.body == "<html>hi</html>"


def test_parse_curl_follows_redirect_to_last_block():
    raw = ("HTTP/1.1 301 Moved\r\nLocation: /next\r\n\r\n"
           "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nfinal body")
    r = parse_curl(raw)
    assert r.status == 200
    assert r.body == "final body"


def test_parse_curl_empty():
    assert parse_curl("").status == 0
