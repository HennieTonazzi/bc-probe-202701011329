#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""i548 独立 relay（GitHub Actions runner 侧）：读 reqs548.json，顺序执行任务，写 i548resp.json。"""
import json
import ssl
import time
import urllib.error
import urllib.request

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/152.0.0.0 Safari/537.36")
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX))


def one(t):
    url = t["url"]
    method = t.get("method", "GET").upper()
    hdr = {"User-Agent": UA}
    hdr.update(t.get("headers") or {})
    body = t.get("body")
    data = None
    if body is not None:
        if isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            hdr.setdefault("Content-Type", "application/json")
    timeout = float(t.get("timeout", 20))
    t0 = time.time()
    rec = {"name": t.get("name", url), "method": method, "url": url}
    try:
        req = urllib.request.Request(url, data=data, headers=hdr, method=method)
        r = OPENER.open(req, timeout=timeout)
        raw = r.read()
        rec["status"] = r.status
        rec["hdrs"] = {k: v for k, v in r.headers.items()
                       if k.lower() in ("content-type", "server", "www-authenticate")}
    except urllib.error.HTTPError as e:
        raw = e.read()
        rec["status"] = e.code
        rec["hdrs"] = {k: v for k, v in e.headers.items()
                       if k.lower() in ("content-type", "server", "www-authenticate")}
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:160])
        rec["sec"] = round(time.time() - t0, 2)
        return rec
    rec["sec"] = round(time.time() - t0, 2)
    rec["size"] = len(raw)
    rec["body"] = raw[:t.get("max_bytes", 2000)].decode("utf-8", "replace")
    return rec


def main():
    with open("reqs548.json") as f:
        spec = json.load(f)
    res = []
    for t in spec.get("tasks", []):
        res.append(one(t))
        time.sleep(float(t.get("sleep", 0.1)))
    with open("i548resp.json", "w") as f:
        json.dump({"nonce": spec.get("nonce"), "ts": int(time.time()),
                   "results": res}, f, ensure_ascii=False)
    print("done tasks=", len(res))


main()
