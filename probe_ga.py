#!/usr/bin/env python3
"""在 GitHub Actions runner 上执行的出口探针（纯标准库）。
结果写 out.txt（同目录），由 workflow 提交回仓库。"""
import base64, json, socket, ssl, time, urllib.request, urllib.error

DEV = base64.b64encode(json.dumps({
    "visitorId": "e3e4c0da6b902f33f3ccab6d2fd9e831",
    "platform": {"value": "Linux", "duration": 0},
    "timezone": {"value": "Asia/Shanghai", "duration": 31},
    "screenResolution": {"value": [720, 1280], "duration": 0},
    "audio": {"value": 124.04347776696522, "duration": 40},
    "browserName": "Chrome", "browserVersion": "152.0.0.0"},
    separators=(",", ":")).encode()).decode()

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/152.0.0.0 Safari/537.36")

COMMON = {
    "User-Agent": UA,
    "Device": DEV,
    "Cookie": "__device=" + DEV,
    "Origin": "https://bitcastle.io",
    "Referer": "https://bitcastle.io/",
    "Accept": "*/*",
}


def call(method, url, body=None, extra=None, timeout=20):
    hdr = dict(COMMON)
    if extra:
        hdr.update(extra)
    data = None
    if body is not None:
        hdr["Content-Type"] = "application/json"
        data = json.dumps(body, separators=(",", ":")).encode()
    req = urllib.request.Request(url, data=data, headers=hdr, method=method)
    t0 = time.time()
    try:
        r = urllib.request.urlopen(req, timeout=timeout)
        b = r.read().decode("utf-8", "replace")
        return {"status": r.status, "len": len(b), "body": b[:300], "sec": round(time.time() - t0, 2)}
    except urllib.error.HTTPError as e:
        b = e.read().decode("utf-8", "replace")
        return {"status": e.code, "len": len(b), "body": b[:300], "sec": round(time.time() - t0, 2)}
    except Exception as e:
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:120]), "sec": round(time.time() - t0, 2)}


CASES = [
    ("api_check_email", "POST", "https://api.bitcastle.io/auth/v1.1/user/check-email-exist",
     {"email": "support@bitcastle.io"}, None),
    ("api_user_me", "GET", "https://api.bitcastle.io/auth/v1.1/user/me", None, None),
    ("api_root", "GET", "https://api.bitcastle.io/", None, None),
    ("macs_version", "GET", "https://macs.bitcastle.io/api/.version", None,
     {"User-Agent": UA}),
    ("macs_public_servers", "GET", "https://macs.bitcastle.io/api/public/tradeservers", None,
     {"User-Agent": UA}),
    ("career_rest", "GET", "https://career.bitcastle.io/?rest_route=/", None, {"User-Agent": UA}),
    ("main_site", "GET", "https://bitcastle.io/", None, {"User-Agent": UA}),
    ("support_hc", "GET",
     "https://support.bitcastle.io/api/v2/help_center/en-us/articles.json?per_page=1", None,
     {"User-Agent": UA}),
    ("fxpartner", "GET", "https://fxpartner.bitcastle.io/", None, {"User-Agent": UA}),
]

out = {"ts": int(time.time()), "argv_egress_ip_note": "github-actions-runner"}
res = {}
for name, m, u, b, ex in CASES:
    try:
        host = u.split("/")[2]
        try:
            out.setdefault("dns", {})[host] = socket.gethostbyname(host)
        except Exception as e:
            out.setdefault("dns", {})[host] = "ERR " + str(e)[:60]
    except Exception:
        pass
    res[name] = call(m, u, b, ex)
    res[name]["url"] = u
    time.sleep(1)

out["results"] = res
with open("out.txt", "w") as f:
    json.dump(out, f, ensure_ascii=False, indent=1)
print(json.dumps(out, ensure_ascii=False, indent=1))
