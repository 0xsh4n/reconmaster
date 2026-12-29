"""Self-test for the master spider (recon.spider).

Offline/deterministic — a FakeSession serves a canned site (no network). Covers
the pure helpers (path_template, parse_sitemap, extract_json_urls, parse_openapi,
parse_robots) and an end-to-end crawl exercising sitemap seeding, common-path
probing, OpenAPI ingestion, JSON URL mining, robots + scope + crawl-trap gating.

    python -m eval._spider_selftest
"""

from __future__ import annotations

import sys
from urllib.parse import urlsplit

sys.path.insert(0, r"C:\Users\sajmal\Downloads\Hunting\reconmaster")

from recon import spider as sp  # noqa: E402

CHECKS = 0


def check(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


# ════════════════════════════════════════════ pure helpers
check(sp.path_template("http://h/user/42/x?b=1&a=2") == "h/user/{id}/x?a&b", "path_template collapses id + sorts query keys")
check(sp.path_template("http://h/user/42") != sp.path_template("http://h/user/profile"), "non-id segment kept distinct")

locs = sp.parse_sitemap("<urlset><url><loc>http://h/a</loc></url><url><loc>http://h/b?x=1</loc></url></urlset>")
check(locs == ["http://h/a", "http://h/b?x=1"], f"parse_sitemap locs: {locs}")

ju = sp.extract_json_urls('{"a":"/x","b":"http://h/y","c":["/z",{"d":"/w"}]}', "http://h")
check("http://h/x" in ju and "http://h/y" in ju and "http://h/z" in ju and "http://h/w" in ju, f"extract_json_urls: {ju}")

doc = {"openapi": "3.0.0", "servers": [{"url": "http://h/api"}],
       "paths": {"/users": {"get": {"parameters": [{"name": "limit"}]}, "post": {}},
                 "/orders/{id}": {"get": {}}}}
eps = sp.parse_openapi(doc, "http://h/swagger.json")
by_url = {e["url"]: e for e in eps}
check("http://h/api/users" in by_url and "GET" in by_url["http://h/api/users"]["methods"]
      and "POST" in by_url["http://h/api/users"]["methods"], f"parse_openapi methods: {by_url}")
check("limit" in by_url["http://h/api/users"]["params"], "parse_openapi params")

rob = sp.parse_robots("User-agent: *\nDisallow: /private\nSitemap: http://h/s.xml")
check(rob["disallow"] == ["/private"] and rob["sitemaps"] == ["http://h/s.xml"], f"parse_robots: {rob}")


# ════════════════════════════════════════════ end-to-end crawl with a fake site
class FakeResp:
    def __init__(self, url, status=200, ctype="text/html", body=""):
        self.url = url
        self.status_code = status
        self.headers = {"Content-Type": ctype}
        self.encoding = "utf-8"
        self.text = body
        self._b = body.encode("utf-8")

    def iter_content(self, n):
        for i in range(0, len(self._b), n):
            yield self._b[i:i + n]

    def close(self):
        pass


HOME = """<html><head><title>Home</title></head><body>
<a href="/about">about</a> <a href="/api">api</a> <a href="/private">secret</a>
<a href="/app.js">js</a> <a href="http://evil.test/x">evil</a>
<a href="/item/1">1</a><a href="/item/2">2</a><a href="/item/3">3</a>
<a href="/item/4">4</a><a href="/item/5">5</a>
<form action="/search" method="get"><input name="q"></form>
</body></html>"""

ROUTES = {
    "/": ("text/html", 200, HOME),
    "/about": ("text/html", 200, "<title>About</title><a href='/'>home</a>"),
    "/private": ("text/html", 200, "secret"),
    "/api": ("application/json", 200, '{"links":["/api/v1/users","/api/v1/orders"],"next":"http://site.test/api/v2/"}'),
    "/api/v1/users": ("application/json", 200, "{}"),
    "/api/v1/orders": ("application/json", 200, "{}"),
    "/item/1": ("text/html", 200, "<a href='/'>h</a>"),
    "/item/2": ("text/html", 200, "<a href='/'>h</a>"),
    "/item/3": ("text/html", 200, "<a href='/'>h</a>"),
    "/item/4": ("text/html", 200, "<a href='/'>h</a>"),
    "/item/5": ("text/html", 200, "<a href='/'>h</a>"),
    "/robots.txt": ("text/plain", 200, "User-agent: *\nDisallow: /private\nSitemap: http://site.test/sitemap.xml"),
    "/sitemap.xml": ("application/xml", 200,
                     "<urlset><url><loc>http://site.test/sm-only-page</loc></url>"
                     "<url><loc>http://site.test/nested-sitemap.xml</loc></url></urlset>"),
    "/nested-sitemap.xml": ("application/xml", 200,
                            "<urlset><url><loc>http://site.test/deep-page</loc></url></urlset>"),
    "/sm-only-page": ("text/html", 200, "<title>sm</title>"),
    "/deep-page": ("text/html", 200, "<title>deep</title>"),
    "/swagger.json": ("application/json", 200,
                      '{"openapi":"3.0.0","paths":{"/api/users":{"get":{}},"/api/orders":{"post":{}}}}'),
    "/.git/HEAD": ("text/plain", 200, "ref: refs/heads/main"),
}


class FakeSession:
    def __init__(self):
        self.headers = {}
        self.hits = []

    def get(self, url, **kw):
        self.hits.append(url)
        path = urlsplit(url).path or "/"
        if path in ROUTES:
            ctype, status, body = ROUTES[path]
            return FakeResp(url, status, ctype, body)
        return FakeResp(url, 404, "text/html", "not found")


class Scope:
    def is_in_scope(self, url):
        host = urlsplit(url).netloc.lower()
        ok = host in ("site.test", "")
        return ok, "" if ok else "out-of-scope host"


res = sp.run(["http://site.test/"], scope=Scope(), session=FakeSession(),
             probe_common=True, max_per_template=2, max_pages=100, max_depth=3,
             rate_limit=50.0, respect_robots=True)

urls = set(res["urls"])
check("http://site.test/about" in urls, "followed an in-page link")
check("http://site.test/sm-only-page" in urls and "http://site.test/deep-page" in urls,
      "sitemap + nested sitemap URLs discovered")
check("http://site.test/api/v1/users" in urls, "URLs mined from a JSON API response")
api_urls = {e["url"] for e in res["api_endpoints"]}
check("http://site.test/api/users" in api_urls and "http://site.test/api/orders" in api_urls,
      f"OpenAPI endpoints ingested from probed swagger.json: {api_urls}")
interesting = {i["url"] for i in res["interesting"]}
check(any("/.git/" in u for u in interesting), "exposed .git flagged as interesting")
check(any("swagger" in u for u in interesting), "swagger.json flagged as interesting")
check(any("evil.test" in d["url"] for d in res["scope_dropped"]), "out-of-scope link dropped")
check(any("/private" in s["url"] for s in res["skipped"]), "robots-disallowed path skipped")
# Crawl-trap: all 5 /item/N URLs are RECORDED, but at most max_per_template are FETCHED.
item_urls = [u for u in res["urls"] if "/item/" in u]
item_fetched = [p for p in res["pages"] if "/item/" in p["url"]]
check(len(item_urls) == 5, f"all 5 id URLs recorded: {len(item_urls)}")
check(len(item_fetched) <= 2, f"crawl-trap cap honored (fetched {len(item_fetched)} <= 2)")
check(any("q" in f.get("params", []) for f in res["forms"]), "form input name captured into forms")
check(res["sitemaps"] and "sitemap.xml" in res["sitemaps"][0], "sitemap recorded")
check(res["stats"]["api_endpoints"] == len(res["api_endpoints"]), "stats count matches")

print(f"spider self-test PASS ({CHECKS} asserts)")
