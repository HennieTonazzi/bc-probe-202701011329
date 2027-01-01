#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""i641 relay（GitHub Actions runner 侧）：读 reqs641.json -> 顺序执行 -> 写 i641resp.json。
1.2s 间隔防 429；命中 429 退避 30s 重试一次。"""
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


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX), NoRedirect())


def one(t):
    url = t["url"]
    method = t.get("method", "GET").upper()
    hdr = {"User-Agent": UA}
    hdr.update(t.get("headers") or {})
    body = t.get("body")
    data = None
    if body is not None:
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        hdr.setdefault("Content-Type", "application/json")
    timeout = float(t.get("timeout", 25))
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
    rec["body"] = raw[:t.get("max_bytes", 800)].decode("utf-8", "replace")
    return rec


def main():
    with open("reqs641.json") as f:
        spec = json.load(f)
    res = []
    for t in spec.get("tasks", []):
        rec = one(t)
        if rec.get("status") == 429:
            time.sleep(30)
            rec2 = one(t)
            if rec2.get("status") == 200:
                rec = rec2
        res.append(rec)
        time.sleep(float(t.get("sleep", 1.2)))
    with open("i641resp.json", "w") as f:
        json.dump({"nonce": spec.get("nonce"), "ts": int(time.time()), "results": res},
                  f, ensure_ascii=False)
    print("done tasks=", len(res))


main()
