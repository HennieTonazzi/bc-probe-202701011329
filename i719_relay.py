#!/usr/bin/env python3
"""i719 relay (GitHub Actions runner 侧): 读 reqs719.json -> 顺序执行 -> 写 i719resp.json
支持 http/https、GET/POST、自定义头、不跟随重定向、raw socket 端口探活(op)。"""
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


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX), NoRedirect())


def tcp_probe(host, port, timeout=6):
    t0 = time.time()
    try:
        s = socket.create_connection((host, int(port)), timeout=timeout)
        s.close()
        return {"name": "tcp:%s:%s" % (host, port), "method": "TCP", "host": host,
                "port": int(port), "tcp": "open", "sec": round(time.time() - t0, 2)}
    except Exception as e:
        return {"name": "tcp:%s:%s" % (host, port), "method": "TCP", "host": host,
                "port": int(port), "tcp": "err", "error": "%s: %s" % (type(e).__name__, str(e)[:120]),
                "sec": round(time.time() - t0, 2)}


def one(t):
    if t.get("op") == "tcp":
        return tcp_probe(t["host"], t["port"], float(t.get("timeout", 6)))
    url = t["url"]
    method = t.get("method", "GET").upper()
    hdr = {"User-Agent": UA}
    hdr.update(t.get("headers") or {})
    body = t.get("body")
    data = None
    if body is not None:
        if isinstance(body, str):
            data = body.encode("utf-8", "surrogateescape")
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
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
        rec["sec"] = round(time.time() - t0, 2)
        return rec
    rec["sec"] = round(time.time() - t0, 2)
    rec["size"] = len(raw)
    rec["body"] = raw[:t.get("max_bytes", 2000)].decode("utf-8", "replace")
    return rec


def main():
    with open("reqs719.json") as f:
        spec = json.load(f)
    out = {"nonce": spec.get("nonce"), "tag": spec.get("tag"), "ts": int(time.time()),
           "start_ts": int(time.time()), "results": []}
    res = []
    for t in spec.get("tasks", []):
        res.append(one(t))
        time.sleep(float(t.get("sleep", 0.5)))
    out["results"] = res
    out["end_ts"] = int(time.time())
    with open("i719resp.json", "w") as f:
        json.dump(out, f, ensure_ascii=False)
    print("done tasks=", len(res))


main()
