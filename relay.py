#!/usr/bin/env python3
"""GitHub Actions 出口中继（在 runner 上执行）。
读 reqs.json -> 顺序执行 HTTP 请求 -> 写 resp.json。
reqs.json 结构: {"nonce": "...", "tasks": [{"name","method","url","headers","body","binary","timeout"}]}
"""
import base64, json, ssl, time, urllib.error, urllib.request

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

DEFAULT_HEADERS = {
    "User-Agent": UA,
    "Device": DEV,
    "Cookie": "__device=" + DEV,
    "Origin": "https://bitcastle.io",
    "Referer": "https://bitcastle.io/",
    "Accept": "*/*",
}

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def one(t):
    url = t["url"]
    method = t.get("method", "GET").upper()
    hdr = dict(DEFAULT_HEADERS) if t.get("defaults", True) else {}
    hdr = {"User-Agent": UA} if not hdr else hdr
    hdr.update(t.get("headers") or {})
    body = t.get("body")
    data = None
    if body is not None:
        if isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            hdr.setdefault("Content-Type", "application/json")
    timeout = t.get("timeout", 25)
    t0 = time.time()
    rec = {"name": t.get("name", url), "method": method, "url": url,
           "req_headers": {k: (v[:60] if isinstance(v, str) else v) for k, v in hdr.items()}}
    try:
        req = urllib.request.Request(url, data=data, headers=hdr, method=method)
        r = urllib.request.urlopen(req, timeout=timeout)   # no redirect follow for 30x? urllib follows; ok
        raw = r.read()
        rec["status"] = r.status
        rec["resp_headers"] = dict(r.headers)
    except urllib.error.HTTPError as e:
        raw = e.read()
        rec["status"] = e.code
        rec["resp_headers"] = dict(e.headers)
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:160])
        rec["sec"] = round(time.time() - t0, 2)
        return rec
    rec["sec"] = round(time.time() - t0, 2)
    rec["size"] = len(raw)
    if t.get("binary"):
        rec["body_b64"] = base64.b64encode(raw[:t.get("max_bytes", 200000)]).decode()
    else:
        rec["body"] = raw[:t.get("max_bytes", 60000)].decode("utf-8", "replace")
    return rec


def main():
    with open("reqs.json") as f:
        spec = json.load(f)
    out = {"nonce": spec.get("nonce"), "ts": int(time.time()), "results": []}
    for t in spec.get("tasks", []):
        out["results"].append(one(t))
        time.sleep(float(t.get("sleep", 0.4)))
    with open("resp.json", "w") as f:
        json.dump(out, f, ensure_ascii=False)
    print("done", len(out["results"]))


main()
