#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""i394 relay: 读 reqs394.json -> 顺序执行 http/tcp 任务 -> 写 i394resp.json"""
import base64
import binascii
import json
import socket
import ssl
import time

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/152.0.0.0 Safari/537.36")


def parse_url(u):
    if u.startswith("http://"):
        scheme, rest = "http", u[7:]
    elif u.startswith("https://"):
        scheme, rest = "https", u[8:]
    else:
        scheme, rest = "http", u
    hostport, _, path = rest.partition("/")
    path = "/" + path
    if ":" in hostport:
        host, _, port = hostport.rpartition(":")
        port = int(port)
    else:
        host, port = hostport, (443 if scheme == "https" else 80)
    return scheme, host, port, path


def tcp_probe(t):
    host = t["host"]
    port = int(t["port"])
    timeout = float(t.get("timeout", 6))
    t0 = time.time()
    rec = {"name": t.get("name", "%s:%s" % (host, port)), "kind": "tcp",
           "host": host, "port": port}
    try:
        sock = socket.create_connection((host, port), timeout)
    except socket.timeout:
        rec["error"] = "timeout"
        rec["sec"] = round(time.time() - t0, 2)
        return rec
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:160])
        rec["sec"] = round(time.time() - t0, 2)
        return rec
    rec["connected"] = True
    rec["sec"] = round(time.time() - t0, 2)
    try:
        if t.get("tls"):
            sock = CTX.wrap_socket(sock, server_hostname=t.get("sni") or host)
            rec["tls"] = True
        payload = t.get("send_b64")
        if payload:
            sock.sendall(base64.b64decode(payload))
        elif t.get("http_probe"):
            hp = ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
                  "Connection: close\r\n\r\n") % (t.get("path", "/"),
                                                  t.get("host_header", host), UA)
            sock.sendall(hp.encode())
        sock.settimeout(float(t.get("read_timeout", 4)))
        try:
            data = sock.recv(int(t.get("recv", 600)))
        except socket.timeout:
            data = b""
        rec["recv_len"] = len(data)
        rec["recv_ascii"] = data[:600].decode("utf-8", "replace")
        rec["recv_hex"] = binascii.hexlify(data[:120]).decode()
    except Exception as e:
        rec["error2"] = "%s: %s" % (type(e).__name__, str(e)[:160])
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return rec


def http_one(t):
    url = t["url"]
    method = t.get("method", "GET").upper()
    timeout = float(t.get("timeout", 20))
    t0 = time.time()
    rec = {"name": t.get("name", url), "kind": "http", "method": method, "url": url}
    try:
        scheme, host, port, path = parse_url(url)
    except Exception as e:
        rec["error"] = "parse: %s" % e
        return rec
    hdr = {"User-Agent": UA, "Accept": "*/*", "Connection": "close"}
    hdr.update(t.get("headers") or {})
    if "Host" not in hdr and "host" not in hdr:
        hdr["Host"] = host if (scheme == "http" and port == 80) or \
            (scheme == "https" and port == 443) else "%s:%d" % (host, port)
    body = t.get("body")
    if isinstance(body, dict) and t.get("raw_b64"):
        data = base64.b64decode(body["b64"])
    elif isinstance(body, str):
        data = body.encode("utf-8")
    elif body is not None:
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        hdr.setdefault("Content-Type", "application/json")
    else:
        data = b""
    if data:
        hdr.setdefault("Content-Length", str(len(data)))
    try:
        sock = socket.create_connection((host, port), timeout)
    except Exception as e:
        rec["error"] = "conn: %s: %s" % (type(e).__name__, str(e)[:160])
        rec["sec"] = round(time.time() - t0, 2)
        return rec
    try:
        if scheme == "https":
            sni = t.get("sni") or host
            sock = CTX.wrap_socket(sock, server_hostname=sni)
        lines = ["%s %s HTTP/1.1" % (method, path)]
        for k, v in hdr.items():
            lines.append("%s: %s" % (k, v))
        req = ("\r\n".join(lines) + "\r\n\r\n").encode() + data
        sock.sendall(req)
        sock.settimeout(timeout)
        chunks = []
        total = 0
        limit = int(t.get("max_bytes", 6000)) * 4 + 65536
        while total < limit:
            try:
                b = sock.recv(65536)
            except socket.timeout:
                break
            if not b:
                break
            chunks.append(b)
            total += len(b)
        raw = b"".join(chunks)
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:160])
        rec["sec"] = round(time.time() - t0, 2)
        try:
            sock.close()
        except Exception:
            pass
        return rec
    rec["sec"] = round(time.time() - t0, 2)
    head, _, payload = raw.partition(b"\r\n\r\n")
    hl = head.decode("utf-8", "replace").split("\r\n")
    rec["raw_status"] = hl[0] if hl else ""
    try:
        rec["status"] = int(hl[0].split(" ")[1])
    except Exception:
        rec["status"] = None
    hh = {}
    for line in hl[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            hh[k.strip()] = v.strip()
    rec["resp_headers"] = hh
    rec["size"] = len(payload)
    mb = int(t.get("max_bytes", 6000))
    rec["body"] = payload[:mb].decode("utf-8", "replace")
    try:
        sock.close()
    except Exception:
        pass
    return rec


def one(t):
    if t.get("kind") == "tcp":
        return tcp_probe(t)
    return http_one(t)


def main():
    with open("reqs394.json") as f:
        spec = json.load(f)
    out = {"nonce": spec.get("nonce"), "ts": int(time.time()), "results": []}
    for t in spec.get("tasks", []):
        try:
            out["results"].append(one(t))
        except Exception as e:
            out["results"].append({"name": t.get("name", "?"),
                                   "error": "fatal: %s" % str(e)[:200]})
        time.sleep(float(t.get("sleep", 0.15)))
    with open("i394resp.json", "w") as f:
        json.dump(out, f, ensure_ascii=False)
    print("done", len(out["results"]))


main()
