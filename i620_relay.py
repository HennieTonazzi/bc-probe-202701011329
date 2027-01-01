#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""i620 GA runner 侧中继 v2：支持 urllib 常规模式 + raw socket 模式（完全控制 Host/SNI）。

raw 任务字段:
  {"name":..,"raw":{"ip":"13.213.242.107","port":80,"tls":false,"sni":null,
                    "host":"pm.bitcastle.io","method":"GET","path":"/point",
                    "headers":{"apikey":"admin-api-key"},"body":null},
   "max_bytes":2000,"timeout":12}
"""
import base64
import json
import socket
import ssl
import time
import urllib.error
import urllib.request

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/152.0.0.0 Safari/537.36")
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
CTX.set_ciphers("DEFAULT@SECLEVEL=1")
OPENER = urllib.request.build_opener(
    urllib.request.HTTPSHandler(context=CTX),
    urllib.request.HTTPHandler(),
)


def raw_req(t, max_bytes=2000):
    r = t["raw"]
    ip = r["ip"]
    port = int(r.get("port", 80))
    tls = bool(r.get("tls"))
    sni = r.get("sni")
    host = r.get("host") or ip
    method = r.get("method", "GET").upper()
    path = r.get("path", "/")
    body = r.get("body")
    hdr = {"User-Agent": UA, "Accept": "*/*", "Connection": "close",
           "Host": host if (r.get("port") in (None, 80, 443)) else "%s:%d" % (host, port)}
    hdr.update(r.get("headers") or {})
    data = b""
    if body is not None:
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        hdr.setdefault("Content-Type", "application/json")
        hdr["Content-Length"] = str(len(data))
    reqline = "%s %s HTTP/1.1\r\n" % (method, path)
    blob = (reqline + "".join("%s: %s\r\n" % (k, v) for k, v in hdr.items())
            + "\r\n").encode() + data
    t0 = time.time()
    rec = {"name": t.get("name"), "method": method, "path": path, "host": host,
           "ip": ip, "port": port, "tls": tls, "sni": sni}
    s = None
    try:
        s = socket.create_connection((ip, port), timeout=float(r.get("timeout", 12)))
        if tls:
            sctx = CTX
            if sni:
                s = sctx.wrap_socket(s, server_hostname=sni)
            else:
                s = sctx.wrap_socket(s)
        s.sendall(blob)
        chunks = []
        got = 0
        while got < max_bytes + 4096:
            d = s.recv(4096)
            if not d:
                break
            chunks.append(d)
            got += len(d)
        resp = b"".join(chunks)
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:160])
        rec["sec"] = round(time.time() - t0, 2)
        return rec
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass
    rec["sec"] = round(time.time() - t0, 2)
    rec["size"] = len(resp)
    head, _, bodyb = resp.partition(b"\r\n\r\n")
    rec["resp_headers"] = head.decode("utf-8", "replace")[:1500]
    try:
        rec["status"] = int(head.split(b" ")[1])
    except Exception:
        rec["status"] = 0
    rec["body"] = bodyb[:max_bytes].decode("utf-8", "replace")
    return rec


def one(t):
    if "raw" in t:
        return raw_req(t, max_bytes=t.get("max_bytes", 2000))
    url = t["url"]
    method = t.get("method", "GET").upper()
    hdr = {"User-Agent": UA, "Accept": "*/*"}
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
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
        rec["sec"] = round(time.time() - t0, 2)
        return rec
    rec["sec"] = round(time.time() - t0, 2)
    rec["size"] = len(raw)
    if t.get("binary"):
        rec["body_b64"] = base64.b64encode(raw[:t.get("max_bytes", 200000)]).decode()
    else:
        rec["body"] = raw[:t.get("max_bytes", 4000)].decode("utf-8", "replace")
    return rec


def main():
    with open("reqs620.json") as f:
        spec = json.load(f)
    out = {"nonce": spec.get("nonce"), "ts": int(time.time()), "results": []}
    for t in spec.get("tasks", []):
        out["results"].append(one(t))
        time.sleep(float(t.get("sleep", 0.4)))
    with open("i620resp.json", "w") as f:
        json.dump(out, f, ensure_ascii=False)
    print("done", len(out["results"]))


main()
