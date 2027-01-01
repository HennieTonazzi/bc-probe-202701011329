#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""i698 独立 relay（GA runner 侧）：支持 {{AT:<taskname>}} 从前面任务响应里取 access_token。"""
import json
import re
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


def one(t, saved):
    url = t["url"]
    method = t.get("method", "GET").upper()
    hdr = {"User-Agent": UA}
    for k, v in (t.get("headers") or {}).items():
        if isinstance(v, str):
            for name, at in saved.items():
                v = v.replace("{{AT:%s}}" % name, at)
        hdr[k] = v
    body = t.get("body")
    if isinstance(body, str):
        for name, at in saved.items():
            body = body.replace("{{AT:%s}}" % name, at)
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
    except urllib.error.HTTPError as e:
        raw = e.read()
        rec["status"] = e.code
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:160])
        rec["sec"] = round(time.time() - t0, 2)
        return rec
    rec["sec"] = round(time.time() - t0, 2)
    rec["size"] = len(raw)
    txt = raw.decode("utf-8", "replace")
    mb = t.get("max_bytes", 2000)
    rec["body"] = txt[:mb]
    m = re.search(r'"access_token"\s*:\s*"([^"]+)"', txt)
    if m and rec.get("status") == 200:
        saved[rec["name"]] = m.group(1)
    return rec


def main():
    with open("reqs698.json") as f:
        spec = json.load(f)
    res = []
    saved = {}
    for t in spec.get("tasks", []):
        res.append(one(t, saved))
        time.sleep(float(t.get("sleep", 0.3)))
    with open("i698resp.json", "w") as f:
        json.dump({"nonce": spec.get("nonce"), "results": res}, f, ensure_ascii=False)
    print("done", len(res), "saved", list(saved))


if __name__ == "__main__":
    main()
