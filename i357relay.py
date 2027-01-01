#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""i357 专用中继：支持普通 urllib 请求 + rawsock（无 SNI TLS / 明文）原始请求。
读 reqs357.json -> 写 resp357.json。
task 格式：
  {"name","method","url","headers","body"}            # 普通
  {"name","raw":{"host","port","tls":bool,"sni":str|null,"method","path","headers":{},"body":str}}  # 原始 socket
"""
import base64, json, socket, ssl, time, urllib.error, urllib.request

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/152.0.0.0 Safari/537.36")
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX))


def raw_req(cfg, timeout=20):
    host = cfg["host"]
    port = int(cfg.get("port", 443))
    use_tls = cfg.get("tls", True)
    sni = cfg.get("sni", None)
    method = cfg.get("method", "GET").upper()
    path = cfg.get("path", "/")
    hdr = dict(cfg.get("headers") or {})
    body = cfg.get("body")
    data = b""
    if body is not None:
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        hdr.setdefault("Content-Type", "application/json")
    t0 = time.time()
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        if use_tls:
            s = CTX.wrap_socket(s, server_hostname=sni)
        lines = [f"{method} {path} HTTP/1.1"]
        if "Host" not in hdr:
            lines.append(f"Host: {host}")
        lines += [f"User-Agent: {UA}", "Accept: */*", "Connection: close"]
        for k, v in hdr.items():
            lines.append(f"{k}: {v}")
        if data:
            lines.append(f"Content-Length: {len(data)}")
        s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + data)
        buf = b""
        while True:
            try:
                b = s.recv(65536)
            except Exception:
                break
            if not b:
                break
            buf += b
        try:
            s.close()
        except Exception:
            pass
        hd, _, bd = buf.partition(b"\r\n\r\n")
        hl = hd.decode("latin1", "replace").splitlines()
        code = 0
        if hl and len(hl[0].split()) > 1:
            code = int(hl[0].split()[1])
        rec = {"status": code, "sec": round(time.time() - t0, 2),
               "resp_headers": {}, "size": len(bd),
               "body": bd[:60000].decode("utf-8", "replace"),
               "raw_head": hd[:800].decode("latin1", "replace")}
        return rec
    except Exception as e:
        return {"status": 0, "error": "%s: %s" % (type(e).__name__, str(e)[:200]),
                "sec": round(time.time() - t0, 2)}


def one(t):
    if "raw" in t:
        rec = raw_req(t["raw"], timeout=t.get("timeout", 20))
        rec["name"] = t.get("name", t["raw"].get("host", "raw") + ":" + str(t["raw"].get("port")))
        rec["url"] = "raw://%s:%s%s" % (t["raw"].get("host"), t["raw"].get("port"), t["raw"].get("path", "/"))
        return rec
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
    timeout = t.get("timeout", 25)
    t0 = time.time()
    rec = {"name": t.get("name", url), "method": method, "url": url,
           "req_headers": {k: (v[:60] if isinstance(v, str) else v) for k, v in hdr.items()}}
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
    rec["body"] = raw[:t.get("max_bytes", 60000)].decode("utf-8", "replace")
    return rec


def main():
    with open("reqs357.json") as f:
        spec = json.load(f)
    out = {"nonce": spec.get("nonce"), "ts": int(time.time()), "results": []}
    for t in spec.get("tasks", []):
        out["results"].append(one(t))
        with open("resp357.json", "w") as f:
            json.dump(out, f, ensure_ascii=False)
        time.sleep(float(t.get("sleep", 0.4)))
    print("done", len(out["results"]))


main()
