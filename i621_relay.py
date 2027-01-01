#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""i621 独立 relay（GA runner 侧）：读 reqs621.json，执行任务，写 i621resp.json。"""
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
    rec["body"] = raw[:t.get("max_bytes", 2000)].decode("utf-8", "replace")
    return rec


def main():
    with open("reqs621.json") as f:
        spec = json.load(f)
    tasks = spec.get("tasks", [])
    cool_every = int(spec.get("cool_every") or 80)
    cool_sec = float(spec.get("cool_sec") or 60)
    res = []
    for i, t in enumerate(tasks):
        r = one(t)
        res.append(r)
        time.sleep(float(t.get("sleep", 0.1)))
        if r.get("status") == 429:
            time.sleep(30.0)
        if cool_every and (i + 1) % cool_every == 0 and (i + 1) < len(tasks):
            time.sleep(cool_sec)
    with open("i621resp.json", "w") as f:
        json.dump({"nonce": spec.get("nonce"), "ts": int(time.time()), "results": res},
                  f, ensure_ascii=False)
    print("done tasks=", len(res))


main()
