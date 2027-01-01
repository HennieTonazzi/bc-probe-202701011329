#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""i694 独立 relay（GitHub Actions runner 侧）：读 reqs694.json -> 顺序执行 -> 写 i694resp.json。
   能力：
     - spec["pre"]: [{"name":"388384","rt":"<refresh_token>","url":"可选换票地址"}] 先用 runner 出口
       POST /auth/v1.1/token 换短票，之后任务 header/body/url 里的 "{TOK}" / "{TOK:388384}" 会被替换。
     - task.headers        普通 dict 头
     - task.headers_multi  [[k,v],...] 逐条 http.client putheader
     - task.sleep          该任务后休眠秒数（限速 1req/s）
"""
import http.client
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


class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX))
OPENER_NR = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX), NoRedir())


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
    elif body is not None:
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        hdr.setdefault("Content-Type", "application/json")
    timeout = float(t.get("timeout", 20))
    t0 = time.time()
    rec = {"name": t.get("name", url), "method": method, "url": url,
           "inj_headers": t.get("headers") or {}, "multi": t.get("headers_multi")}
    if t.get("headers_multi"):
        from urllib.parse import urlsplit
        u = urlsplit(url)
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443,
                                           context=CTX, timeout=timeout)
        try:
            path = (u.path or "/") + (("?" + u.query) if u.query else "")
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", u.hostname)
            conn.putheader("User-Agent", UA)
            conn.putheader("Accept", "*/*")
            conn.putheader("Connection", "close")
            for k, v in t["headers_multi"]:
                conn.putheader(k, _sub(str(v), toks))
            if data:
                conn.putheader("Content-Length", str(len(data)))
            if data and not any(k.lower() == "content-type"
                                for k, _ in t["headers_multi"]):
                conn.putheader("Content-Type", "application/json")
            conn.endheaders()
            if data:
                conn.send(data)
            r = conn.getresponse()
            raw = r.read()
            rec["status"] = r.status
            rec["resp_headers"] = dict(r.getheaders())
        except Exception as e:
            rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:160])
            rec["sec"] = round(time.time() - t0, 2)
            return rec
        finally:
            try:
                conn.close()
            except Exception:
                pass
        rec["sec"] = round(time.time() - t0, 2)
        rec["size"] = len(raw)
        rec["body"] = raw[:t.get("max_bytes", 900)].decode("utf-8", "replace")
        return rec
    op = OPENER_NR if t.get("no_redirect") else OPENER
    try:
        req = urllib.request.Request(url, data=data, headers=hdr, method=method)
        r = op.open(req, timeout=timeout)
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
    rec["body"] = raw[:t.get("max_bytes", 900)].decode("utf-8", "replace")
    return rec


def main():
    with open("reqs694.json") as f:
        spec = json.load(f)
    toks = {}
    pre = []
    for p in spec.get("pre") or []:
        r = one({"name": "refresh_" + str(p.get("name")), "method": "POST",
                 "url": p.get("url") or "https://api.bitcastle.io/auth/v1.1/token",
                 "headers": dict(p.get("headers") or {}),
                 "body": {"refresh_token": p["rt"]}, "max_bytes": 6000}, toks)
        try:
            j = json.loads(r.get("body") or "{}")
        except Exception:
            j = {}
        at = j.get("access_token")
        if at:
            toks[str(p.get("name"))] = at
            toks.setdefault("_def", at)
        pre.append({"name": p.get("name"), "status": r.get("status"),
                    "error": r.get("error"),
                    "has_token": bool(at), "body": (r.get("body") or "")[:200]})
    res = []
    for t in spec.get("tasks", []):
        res.append(one(t, toks))
        time.sleep(float(t.get("sleep", 0.1)))
    with open("i694resp.json", "w") as f:
        json.dump({"nonce": spec.get("nonce"), "ts": int(time.time()),
                   "pre": pre, "results": res}, f, ensure_ascii=False)
    print("done tasks=", len(res))


main()
