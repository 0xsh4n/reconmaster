"""Google-dork generator.

Builds categorised, ready-to-click Google search URLs scoped to the target.
Dorking is passive OSINT against the search index — it does not touch the
target — but only pivot on results for assets you are authorized to test.
"""

from __future__ import annotations

from urllib.parse import quote_plus

# Each template uses {d} for the domain/site scope.
DORK_CATALOG = {
    "Exposed files & directories": [
        ('intitle:"index of" site:{d}', "Open directory listings"),
        ('intitle:"index of" (backup OR bak OR old) site:{d}', "Directory listings with backups"),
        ('site:{d} ext:log OR ext:txt OR ext:conf OR ext:cnf', "Logs / config text files"),
        ('site:{d} ext:bak OR ext:old OR ext:backup OR ext:swp', "Backup & temp files"),
        ('site:{d} ext:sql OR ext:dbf OR ext:mdb', "Database dumps"),
    ],
    "Credentials & secrets": [
        ('site:{d} ext:env OR filename:.env', "Exposed .env files"),
        ('site:{d} intext:"API_KEY" OR intext:"api_key" OR intext:"apikey"', "Leaked API keys"),
        ('site:{d} intext:"password" filetype:log', "Passwords in logs"),
        ('site:{d} ext:json intext:"client_secret"', "OAuth / client secrets"),
        ('site:{d} "BEGIN RSA PRIVATE KEY"', "Private keys"),
    ],
    "Config & infrastructure": [
        ('site:{d} ext:xml OR ext:conf OR ext:cnf OR ext:ini', "Config files"),
        ('site:{d} ext:yml OR ext:yaml (docker OR kubernetes OR config)', "IaC / container config"),
        ('site:{d} inurl:wp-config OR inurl:configuration.php', "CMS config"),
        ('site:{d} inurl:phpinfo OR intitle:"phpinfo()"', "phpinfo() pages"),
    ],
    "Login & admin panels": [
        ('site:{d} inurl:admin OR inurl:login OR inurl:signin', "Admin / login portals"),
        ('site:{d} intitle:"login" OR intitle:"admin panel"', "Login pages"),
        ('site:{d} inurl:wp-admin OR inurl:wp-login', "WordPress admin"),
        ('site:{d} inurl:dashboard OR inurl:portal', "Dashboards / portals"),
    ],
    "Sensitive documents": [
        ('site:{d} ext:pdf (confidential OR internal OR "not for distribution")', "Confidential PDFs"),
        ('site:{d} ext:xls OR ext:xlsx OR ext:csv', "Spreadsheets"),
        ('site:{d} ext:doc OR ext:docx OR ext:ppt OR ext:pptx', "Office documents"),
    ],
    "Errors & debug": [
        ('site:{d} intext:"sql syntax near" OR intext:"syntax error has occurred"', "SQL errors"),
        ('site:{d} intext:"Warning: mysql_connect()" OR intext:"Fatal error"', "PHP errors"),
        ('site:{d} intitle:"exception" OR intext:"stack trace"', "Stack traces"),
        ('site:{d} inurl:"error" OR intitle:"error occurred"', "Error pages"),
    ],
    "Attack surface & subdomains": [
        ('site:*.{d} -www', "Subdomains in the index"),
        ('site:{d} inurl:api OR inurl:/v1/ OR inurl:/v2/', "API endpoints"),
        ('site:{d} inurl:test OR inurl:dev OR inurl:staging OR inurl:uat', "Non-prod environments"),
        ('site:{d} inurl:redirect OR inurl:url= OR inurl:return=', "Open-redirect candidates"),
        ('site:{d} inurl:"?id=" OR inurl:"&id="', "Parameterised endpoints"),
    ],
    "Cloud storage & third-party": [
        ('site:s3.amazonaws.com {d}', "S3 buckets referencing the target"),
        ('site:blob.core.windows.net {d}', "Azure blob storage"),
        ('site:storage.googleapis.com {d}', "Google Cloud Storage"),
        ('site:trello.com OR site:pastebin.com OR site:github.com "{d}"', "Leaks on paste/code/board sites"),
    ],
    "Version control & dev": [
        ('site:{d} inurl:.git OR intitle:"index of" ".git"', "Exposed .git"),
        ('site:{d} inurl:/.svn OR inurl:/.hg', "Other VCS metadata"),
        ('site:{d} inurl:swagger OR inurl:api-docs OR intitle:"Swagger UI"', "API docs / Swagger"),
        ('site:github.com "{d}" (password OR secret OR api_key)', "Secrets in public GitHub"),
    ],
}


def generate(domain_or_ip: str, is_ip: bool = False) -> list[dict]:
    """Return the full dork catalogue scoped to the target.

    For an IP there is no useful ``site:`` scope, so we fall back to a small
    set of IP-oriented searches instead of the domain catalogue.
    """
    if is_ip:
        return _ip_dorks(domain_or_ip)

    out = []
    for category, items in DORK_CATALOG.items():
        rows = []
        for template, label in items:
            query = template.format(d=domain_or_ip)
            rows.append({
                "label": label,
                "query": query,
                "url": "https://www.google.com/search?q=" + quote_plus(query),
            })
        out.append({"category": category, "dorks": rows})
    return out


def _ip_dorks(ip: str) -> list[dict]:
    templates = [
        (f'"{ip}"', "Mentions of this IP"),
        (f'intext:"{ip}" (admin OR login OR config)', "IP in sensitive context"),
        (f'site:shodan.io "{ip}"', "Shodan references"),
        (f'site:censys.io "{ip}"', "Censys references"),
    ]
    rows = [
        {
            "label": label,
            "query": q,
            "url": "https://www.google.com/search?q=" + quote_plus(q),
        }
        for q, label in templates
    ]
    return [{"category": "IP-oriented searches", "dorks": rows}]
