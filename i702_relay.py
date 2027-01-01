#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""i702 独立 GA 中继（runner 侧）：读 reqs702.json -> 顺序执行 -> 写 i702resp.json"""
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
    for k, v in (t.get("headers") or {}).items():
        hdr[k] = str(v)
    body = t.get("body")
    data = None
    if isinstance(body, str):
        data = body.encode("utf-8")
        hdr.setdefault("Content-Type", "application/json")
    elif body is not None:
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        hdr.setdefault("Content-Type", "application/json")
    timeout = float(t.get("timeout", 20))
    t0 = time.time()
    rec = {"name": t.get("name"), "method": method, "url": url,
           "status": 0, "sec": 0, "body": ""}
    try:
        req = urllib.request.Request(url, data=data, headers=hdr, method=method)
        r = OPENER.open(req, timeout=timeout)
        raw = r.read()
        rec["status"] = r.status
    except urllib.error.HTTPError as e:
        raw = e.read()
        rec["status"] = e.code
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:160])
        rec["sec"] = round(time.time() - t0, 2)
        return rec
    rec["sec"] = round(time.time() - t0, 2)
    rec["size"] = len(raw)
    rec["body"] = raw[:t.get("max_bytes", 2000)].decode("utf-8", "replace")
    return rec


def main():
    with open("reqs702.json") as f:
        spec = json.load(f)
    res = []
    for t in spec.get("tasks", []):
        res.append(one(t))
        time.sleep(float(t.get("sleep", 1.0)))
    with open("i702resp.json", "w") as f:
        json.dump({"nonce": spec.get("nonce"), "ts": int(time.time()),
                   "results": res}, f, ensure_ascii=False)
    print("done tasks=", len(res))


main()
