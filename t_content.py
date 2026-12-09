"""Unit tests for the content/parameter-discovery batch (offline, no network).

Run:  python t_content.py
Covers: content.discover classification + soft-404 + secret redaction,
active._extract_forms, params.inventory, and checklist mapping (#47-50, #54).
"""
import json
import re

from recon import content, params, checklist
from recon import active


class FakeResp:
    def __init__(self, status=200, text="", ctype="text/html"):
        self.status_code = status
        self.text = text
        self.content = text.encode("utf-8", "ignore")
        self.headers = {"Content-Type": ctype, "Content-Length": str(len(self.content))}
        self.url = ""


# path -> (status, body, content-type)
ROUTES = {
    "/": (200, "<html>home</html>", "text/html"),
    "/.git/HEAD": (200, "ref: refs/heads/main\n", "text/plain"),
    "/.git/config": (200, "[core]\n\trepositoryformatversion = 0\n", "text/plain"),
    "/.env": (200, "API_KEY=SUPERSECRETVALUE\nDB_HOST=db\n", "text/plain"),
    "/swagger.json": (200, '{"swagger":"2.0","paths":{}}', "application/json"),
    "/server-status": (200, "<html>home</html>", "text/html"),  # html => should be rejected (no marker)
    "/backup.zip": (200, "PK\x03\x04blahblahblah" + "x" * 400, "application/zip"),
    "/app.js.map": (200, '{"version":3,"sources":["a.ts"],"sourcesContent":["x"],"mappings":"AAAA"}', "application/json"),
}


class FakeSession:
    def get(self, url, **kw):
        path = re.sub(r"^https?://[^/]+", "", url)
        # soft-404 baseline: random .html probe
        if re.match(r"^/[0-9a-f]{12,}\.html$", path):
            return FakeResp(404, "not found", "text/html")
        if path in ROUTES:
            s, b, c = ROUTES[path]
            return FakeResp(s, b, c)
        return FakeResp(404, "<html>soft 404</html>", "text/html")


def test_content():
    out = content.discover("example.test", js_files=["https://example.test/app.js"],
                           session=FakeSession(), workers=4)
    cats = {f["category"]: f for f in out["findings"]}
    assert "VCS exposure" in cats, "git/.config not detected"
    assert cats["VCS exposure"]["severity"] == "high"
    assert "Environment file" in cats, ".env not detected"
    assert cats["Environment file"]["severity"] == "critical"
    assert "API documentation" in cats, "swagger not detected"
    assert "Backup archive" in cats, "backup.zip not detected"
    # server-status returned HTML without its marker -> must NOT be a finding
    assert "Info disclosure" not in cats, "html soft-200 wrongly flagged"
    # source map
    assert len(out["source_maps"]) == 1, "source map not detected"
    # CRITICAL: the .env secret value must never appear anywhere in the output
    blob = json.dumps(out)
    assert "SUPERSECRETVALUE" not in blob, "SECRET VALUE LEAKED INTO content output!"
    print(f"  content: {len(out['findings'])} findings, {len(out['source_maps'])} source map(s), no secret value leaked")
    return out


def test_forms():
    body = """
    <form action="/login" method="POST">
      <input name="username"><input type="password" name="password">
      <input type="hidden" name="csrf">
    </form>
    <form action="search">
      <input name="q"><select name="cat"></select>
    </form>
    """
    forms = active._extract_forms(body, "https://example.test/page")
    assert len(forms) == 2, f"expected 2 forms, got {len(forms)}"
    login = [f for f in forms if f["action"].endswith("/login")][0]
    assert login["method"] == "POST"
    assert set(login["params"]) == {"username", "password", "csrf"}
    search = [f for f in forms if f["action"].endswith("/search")][0]
    assert set(search["params"]) == {"q", "cat"}
    print(f"  forms: parsed {len(forms)} forms with field names")
    return forms


def test_params():
    results = {
        "http": [{"forms": [{"action": "https://example.test/login", "method": "POST",
                             "params": ["username", "password"]}]}],
        "url_intel": {"categories": {"sqli": [{"url": "https://example.test/item?id=1&cat=2"}]}},
        "jsanalyze": {"endpoints": ["https://example.test/api?token=x"]},
    }
    inv = params.inventory(results)
    assert inv["counts"]["endpoints"] == 3, inv["counts"]
    names = set(inv["param_names"])
    assert {"username", "password", "id", "cat", "token"} <= names, names
    print(f"  params: {inv['counts']['endpoints']} endpoints, {inv['counts']['unique_params']} unique params")
    return inv


def test_checklist(content_out, params_inv):
    results = {"content": content_out, "params": params_inv}
    cov = checklist.coverage(results)
    by_id = {i["id"]: i for i in cov["items"]}
    for cid in (45, 47, 48, 49, 50):
        assert by_id[cid]["status"] == "covered", f"#{cid} not covered: {by_id[cid]}"
    assert by_id[54]["status"] == "covered", f"#54 not covered: {by_id[54]}"
    assert cov["total"] == 94, cov["total"]
    print(f"  checklist: {cov['counts']['covered']} covered / {cov['total']}; #45,47-50,54 all covered")


if __name__ == "__main__":
    print("content/param discovery tests:")
    c = test_content()
    test_forms()
    p = test_params()
    test_checklist(c, p)
    print("ALL PASSED")
