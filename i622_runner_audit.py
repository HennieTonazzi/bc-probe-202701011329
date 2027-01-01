#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""i622 GA 侧：抓取全部 /_nuxt chunk → 立刻在 runner 内做离线审计 → 输出紧凑结果文件。"""
import concurrent.futures
import hashlib
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/152.0.0.0 Safari/537.36")
BASE = "https://bitcastle.io"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

RE_PATH = re.compile(r'["\'`](/(?:[A-Za-z0-9_\-%\.\$\{\}/:]){4,160})["\'`]')
RE_URL = re.compile(r'(?:https?|wss?)://[A-Za-z0-9\.\-]+(?::\d+)?[A-Za-z0-9_\-%\.\$\{\}/:]*')
RE_HOST = re.compile(r'(?:https?|wss?)://([A-Za-z0-9\.\-]+)')
RE_SECRET = re.compile(
    r'(api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|'
    r'private[_-]?key|passphrase|balance[_-]?token|api[_-]?token|password|'
    r'AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]+|AIza[0-9A-Za-z_\-]{35}|'
    r'BEGIN [A-Z ]*PRIVATE KEY)["\'`]?\s*[:=]\s*["\'`]([^"\'`\s]{8,140})["\'`]', re.I)
RE_KW = re.compile(
    r'(quant|robot|arbitrage|hedge|grid[_-]?trad|martingale|ai[_-]?trade|aitrade|'
    r'copytrader|signal[_-]?provider|backtest|internal_transfer|payout|'
    r'api[_-]?trader|auto[_-]?trade|trading[_-]?bot|/bot)', re.I)
RE_EMAIL = re.compile(r'[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}')
RE_IP = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
RE_FLAG = re.compile(r'(feature[_-]?flag|is[_-]?enable|enable[_-]?[a-z]+|ENABLE_[A-Z_]+|'
                     r'FLAG_[A-Z_]+|NUXT_ENV_[A-Z_]+|VUE_APP_[A-Z_]+|process\.env\.[A-Za-z_]+)', re.I)
RE_WS = re.compile(r'["\'`]((?:ws|wss)://[^"\'`\s]+)["\'`]')
RE_INT_HOST = re.compile(r'[A-Za-z0-9\-]+\.(?:internal|cluster\.local|bce|local)\b')
RE_JWT = re.compile(r'\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}')

HOST_SKIP = ("w3.org", "github.com", "googleapis.com", "gstatic.com", "googletagmanager.com",
             "facebook.net", "facebook.com", "twitter.com", "svgjs.com", "tailwindcss.com",
             "mozilla.org", "cloudflare.com", "jsdelivr.net", "unpkg.com", "coingecko.com",
             "coinmarketcap.com", "recaptcha.net", "sentry.io", "zdassets.com", "telegram.org",
             "youtube.com", "tiktok.com", "apple.com", "schema.org", "mercuryo.io", "transak.com",
             "google.com", "google-analytics.com", "doubleclick.net", "bing.com", "criteo.com",
             "clarity.ms", "hotjar.com", "zendesk.com", "cloudfront.net", "amazonaws.com",
             "bunny.net", "cloudinary.com", "algolia.net", "sentry-cdn.com")

API_SEG = ("auth", "balance", "wallet", "exchange", "futures", "highlow", "high-low", "bo",
           "mt5-backend", "mt5-ib", "copy-trading", "payment-gateway", "launchpad", "earn",
           "api-management", "ypartner", "dividend", "pnl", "tp", "setting", "converter",
           "customer", "notification", "swap", "security", "voucher", "bonus", "margin",
           "payment", "fido", "sumsub", "user", "public", "grid", "bot", "robot", "quant",
           "bo-api", "admin", "backoffice", "cpl", "internal", "report", "bank", "fiat",
           "referral", "affiliate", "mission", "reward", "campaign", "trade", "order",
           "market", "quote", "kyc", "profile", "device", "otp", "sso", "oauth2", "config")
RE_LOCALE = re.compile(r'^/(?:ar|en|ja|vi|zh|ko|th|id|es|pt|fr|de|ru|tr|hi|ms|zh-cn|zh-tw)(?:/|$)')


def opener():
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX))


def flat(p):
    q = p[len("/_nuxt/"):] if p.startswith("/_nuxt/") else p.lstrip("/")
    return q.replace("/", "__")


def fetch(p, op):
    url = BASE + p
    last = 0
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": UA, "Accept": "*/*", "Accept-Encoding": "identity",
                "Referer": "https://bitcastle.io/en"})
            r = op.open(req, timeout=30)
            raw = r.read()
            if r.status == 200 and len(raw) > 100:
                return p, 200, raw
            last = r.status
        except urllib.error.HTTPError as e:
            last = e.code
            if last in (403, 404):
                return p, last, b""
        except Exception:
            last = 0
        time.sleep(1.5 + attempt * 3)
    return p, last, b""


def is_api(p):
    if RE_LOCALE.match(p):
        return False
    seg = p.strip("/").split("/")[0]
    if seg in API_SEG:
        return True
    return bool(re.search(r'/v[0-9]+(\.[0-9]+)?/', p)) or bool(re.match(r'^/v[0-9]+(\.[0-9]+)?/', p))


def load_baseline():
    ks = set()
    for f in ("i622_base_i037.txt", "i622_base_i011.txt", "i622_base_i111.txt",
              "i622_base_i552.txt", "i622_base_app.txt"):
        if os.path.exists(f):
            for l in open(f, errors="ignore"):
                l = l.strip()
                if l:
                    ks.add(l if l.startswith("/") else "/" + l)
    # 已知已审 chunk（i087/i253/i216 等）的路径集，用于 soft 差集
    soft = set(ks)
    for f in ("i622_base_soft.txt",):
        if os.path.exists(f):
            for l in open(f, errors="ignore"):
                l = l.strip()
                if l:
                    soft.add(l if l.startswith("/") else "/" + l)
    return ks, soft


def main():
    paths = [l.strip() for l in open("i622_chunks.txt") if l.strip()]
    print("targets", len(paths), flush=True)
    bodies = {}

    def work(p):
        return fetch(p, opener())

    t0 = time.time()
    ok = 0
    cat = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        for i, (p, st, raw) in enumerate(ex.map(work, paths)):
            if st == 200 and raw:
                ok += 1
                txt = raw.decode("utf-8", "replace")
                bodies[p] = txt
                cat.append({"path": p, "status": 200, "size": len(raw),
                            "sha256": hashlib.sha256(raw).hexdigest()[:16]})
            else:
                cat.append({"path": p, "status": st, "size": 0})
            if (i + 1) % 200 == 0:
                print("progress %d/%d ok=%d %.0fs" % (i + 1, len(paths), ok, time.time() - t0),
                      flush=True)
    print("fetched ok=%d %ds" % (ok, time.time() - t0), flush=True)

    known, soft = load_baseline()
    api = {}
    hosts = {}
    secrets = {}
    kws = {}
    flags = {}
    ws = {}
    ints = {}
    emails = set()
    ips = set()
    jwts = set()
    shas = {}
    sz = 0
    for p, t in bodies.items():
        bn = os.path.basename(p)
        sz += len(t)
        shas.setdefault(hashlib.sha256(t.encode("utf-8", "ignore")).hexdigest()[:16], []).append(bn)
        for m in RE_PATH.finditer(t):
            cand = m.group(1)
            if len(cand) > 3:
                if cand not in api:
                    api[cand] = []
                if len(api[cand]) < 4:
                    ctx = t[max(0, m.start() - 110):m.end() + 110].replace("\n", " ")
                    api[cand].append({"f": bn, "off": m.start(), "ctx": ctx})
        for u in set(RE_URL.findall(t)):
            m = RE_HOST.match(u)
            if not m:
                continue
            h = m.group(1)
            if any(s in h for s in HOST_SKIP):
                continue
            hosts.setdefault(h, set()).add(bn)
        for a, b in RE_SECRET.findall(t):
            secrets.setdefault((a.lower(), b), set()).add(bn)
        for m in RE_KW.finditer(t):
            kws.setdefault(m.group(0).lower(), set()).add(bn)
        for m in RE_FLAG.finditer(t):
            flags.setdefault(m.group(0), set()).add(bn)
        for m in RE_WS.findall(t):
            ws.setdefault(m, set()).add(bn)
        for m in RE_INT_HOST.findall(t):
            ints.setdefault(m, set()).add(bn)
        emails |= set(RE_EMAIL.findall(t))
        ips |= set(RE_IP.findall(t))
        jwts |= set(RE_JWT.findall(t))

    new_api = {k: v for k, v in api.items() if is_api(k) and k not in known}
    new_api_soft = {k: v for k, v in api.items() if is_api(k) and k not in soft}
    all_api = {k: v for k, v in api.items() if is_api(k)}
    dup = {k: v for k, v in shas.items() if len(v) > 1}
    res = {
        "fetched_files": len(bodies),
        "fetched_bytes": sz,
        "unique_sha": len(shas),
        "dup_groups": len(dup),
        "failed": [c for c in cat if c["status"] != 200],
        "new_api_count": len(new_api),
        "new_api": new_api,
        "new_api_soft_count": len(new_api_soft),
        "new_api_soft": new_api_soft,
        "all_api_count": len(all_api),
        "all_api_keys": sorted(all_api.keys()),
        "hosts": {k: sorted(v) for k, v in sorted(hosts.items())},
        "secrets": [{"k": a, "v": b, "files": sorted(v)[:4]} for (a, b), v in sorted(secrets.items())],
        "kws": {k: sorted(v)[:6] for k, v in sorted(kws.items())},
        "flags": {k: sorted(v)[:4] for k, v in sorted(flags.items())},
        "ws": {k: sorted(v) for k, v in sorted(ws.items())},
        "internal_hosts": {k: sorted(v) for k, v in sorted(ints.items())},
        "emails": sorted(emails),
        "ips": sorted(ips),
        "jwts": sorted(jwts)[:40],
    }
    with open("i622_audit_result.json", "w") as f:
        json.dump(res, f, ensure_ascii=False)
    with open("i622_chunk_catalog.json", "w") as f:
        json.dump(cat, f, ensure_ascii=False)
    with open("i622_new_endpoints.tsv", "w") as f:
        f.write("path\tsrc_file\tbyte_offset\tctx\n")
        for p_, locs in sorted(new_api.items()):
            for L in locs:
                f.write("%s\t%s\t%d\t%s\n" % (p_, L["f"], L["off"], L["ctx"].replace("\t", " ")))
    print("AUDIT DONE new_api=%d soft=%d all=%d hosts=%d secrets=%d" % (
        len(new_api), len(new_api_soft), len(all_api), len(hosts), len(secrets)), flush=True)


main()
