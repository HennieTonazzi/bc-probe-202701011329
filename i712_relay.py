#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""i712 独立 relay（GA runner 侧）：读 reqs712.json，执行任务，写 i712resp.json。
   在 i697 relay 基础上新增：http_proxy 字段支持（用第三方代理做出口探测）。"""
import base64
import json
import ssl
import time
import urllib.error
import urllib.request
import uuid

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


def make_opener(px, no_redir=False):
    hs = [urllib.request.HTTPSHandler(context=CTX)]
    if px:
        hs.append(urllib.request.ProxyHandler({"http": px, "https": px}))
    if no_redir:
        hs.append(NoRedir())
    return urllib.request.build_opener(*hs)


def build_multipart(mp):
    bnd = "----i712bnd" + uuid.uuid4().hex
    out = []
    for k, v in (mp.get("fields") or {}).items():
        out.append(("--" + bnd + "\r\n").encode())
        out.append(('Content-Disposition: form-data; name="%s"\r\n\r\n' % k).encode())
        out.append((str(v) + "\r\n").encode())
    for f in (mp.get("files") or []):
        out.append(("--" + bnd + "\r\n").encode())
        out.append(('Content-Disposition: form-data; name="%s"; filename="%s"\r\n'
                    % (f.get("name", "file[]"), f.get("filename", "a.txt"))).encode())
        out.append(("Content-Type: %s\r\n\r\n" % f.get("ctype", "application/octet-stream")).encode())
        out.append(base64.b64decode(f.get("content_b64", "")))
        out.append(b"\r\n")
    out.append(("--" + bnd + "--\r\n").encode())
    return b"".join(out), "multipart/form-data; boundary=" + bnd


def one(t):
    url = t["url"]
    method = t.get("method", "GET").upper()
    hdr = {"User-Agent": UA}
    hdr.update(t.get("headers") or {})
    body = t.get("body")
    data = None
    if t.get("multipart"):
        data, ctype = build_multipart(t["multipart"])
        hdr["Content-Type"] = ctype
    elif body is not None:
        if isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            hdr.setdefault("Content-Type", "application/json")
    timeout = float(t.get("timeout", 20))
    px = t.get("http_proxy")
    op = make_opener(px, no_redir=t.get("no_redirect"))
    t0 = time.time()
    rec = {"name": t.get("name", url), "method": method, "url": url}
    if px:
        rec["http_proxy"] = px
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
    rec["body"] = raw[:t.get("max_bytes", 1200)].decode("utf-8", "replace")
    return rec


def main():
    with open("reqs712.json") as f:
        spec = json.load(f)
    res = []
    for t in spec.get("tasks", []):
        res.append(one(t))
        time.sleep(float(t.get("sleep", 0.1)))
    with open("i712resp.json", "w") as f:
        json.dump({"nonce": spec.get("nonce"), "ts": int(time.time()), "results": res},
                  f, ensure_ascii=False)
    print("done tasks=", len(res))


main()
