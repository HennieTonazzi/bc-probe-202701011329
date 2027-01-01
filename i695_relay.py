#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""i695 独立 GA 中继（runner 侧）：读 reqs695.json -> 顺序执行 -> 写 i695resp.json。

spec = {
  "nonce": "...",
  "pre": [{"name":"388384","rt":"<refresh_token>","device":"<b64 device hdr>"}],
  "tasks": [{"name","url","method","headers":{},"body":...,"sleep":1.2,"max_bytes":2000}]
}
pre 通过 runner 出口 POST /auth/v1.1/token 现场换短票，占位符 {TOK} / {TOK:<name>} 会被替换。
"""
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


def _sub(v, toks):
    if not isinstance(v, str):
        return v
    if "{TOK}" in v and "_def" in toks:
        v = v.replace("{TOK}", toks["_def"])
    for k, t in toks.items():
        if k == "_def":
            continue
        v = v.replace("{TOK:%s}" % k, t)
    return v


def one(t, toks):
    url = _sub(t["url"], toks)
    method = t.get("method", "GET").upper()
    hdr = {"User-Agent": UA}
    for k, v in (t.get("headers") or {}).items():
        hdr[k] = _sub(str(v), toks)
    body = t.get("body")
    data = None
    if isinstance(body, str):
        data = _sub(body, toks).encode("utf-8")
        hdr.setdefault("Content-Type", "application/json")
    elif body is not None:
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        hdr.setdefault("Content-Type", "application/json")
    timeout = float(t.get("timeout", 25))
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
    with open("reqs695.json") as f:
        spec = json.load(f)
    toks = {}
    pre = []
    for p in spec.get("pre") or []:
        r = one({"name": "refresh_" + str(p.get("name")), "method": "POST",
                 "url": "https://api.bitcastle.io/auth/v1.1/token",
                 "headers": dict(p.get("headers") or {}),
                 "body": {"refresh_token": p["rt"]}, "max_bytes": 4000}, toks)
        j = {}
        try:
            j = json.loads(r.get("body") or "{}")
        except Exception:
            j = {}
        at = j.get("access_token")
        if at:
            toks[str(p.get("name"))] = at
            toks.setdefault("_def", at)
        pre.append({"name": p.get("name"), "status": r.get("status"),
                    "has_token": bool(at), "body": (r.get("body") or "")[:300]})
    res = []
    for t in spec.get("tasks", []):
        res.append(one(t, toks))
        time.sleep(float(t.get("sleep", 1.0)))
    with open("i695resp.json", "w") as f:
        json.dump({"nonce": spec.get("nonce"), "ts": int(time.time()),
                   "pre": pre, "results": res}, f, ensure_ascii=False)
    print("done tasks=", len(res))


main()
