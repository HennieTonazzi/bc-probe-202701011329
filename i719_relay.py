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


def _enc_len(n):
    out = b""
    while True:
        d = n % 128
        n //= 128
        if n:
            d |= 0x80
        out += bytes([d])
        if not n:
            break
    return out


def _s(x):
    if isinstance(x, str):
        x = x.encode()
    return len(x).to_bytes(2, "big") + x


def _tunnel(pxhost, pxport, dsthost, dstport, timeout=10):
    s = socket.create_connection((pxhost, int(pxport)), timeout=timeout)
    s.settimeout(timeout)
    req = ("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n"
           "Proxy-Connection: keep-alive\r\n\r\n" % (dsthost, dstport, dsthost, dstport))
    s.sendall(req.encode())
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 4096:
        d = s.recv(1024)
        if not d:
            break
        buf += d
    return s, buf


def _mqtt_conn(s, cid="i719", user="388332", pw="x", ka=60):
    flags = 0x02 | 0x80 | 0x40
    vh = b"\x00\x04MQTT" + bytes([4, flags]) + ka.to_bytes(2, "big")
    body = vh + _s(cid) + _s(user) + _s(pw)
    s.sendall(b"\x10" + _enc_len(len(body)) + body)
    return _read_pkt(s, 3)


def _read_pkt(s, timeout=3):
    s.settimeout(timeout)
    h = s.recv(1)
    if not h:
        return None, b""
    n = 0
    mult = 1
    for _ in range(4):
        d = s.recv(1)
        if not d:
            break
        n += (d[0] & 0x7F) * mult
        if not (d[0] & 0x80):
            break
        mult *= 128
    buf = b""
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d:
            break
        buf += d
    return h[0], buf


def op_mqttpub(t):
    """经 HTTP CONNECT 代理隧道连 MQTT，CONNECT + SUBSCRIBE + PUBLISH，看是否自投递。"""
    rec = {"name": t.get("name", "mqttpub"), "proxy": t.get("proxy"),
           "host": t.get("host"), "port": t.get("port"), "topic": t.get("topic")}
    t0 = time.time()
    s = None
    try:
        pxh, pxp = t["proxy"].rsplit(":", 1)
        s, hdr = _tunnel(pxh, pxp, t["host"], int(t.get("port", 1883)),
                         float(t.get("timeout", 12)))
        rec["proxy_resp"] = hdr[:120].decode("utf-8", "replace")
        if b" 200" not in hdr.split(b"\r\n")[0]:
            rec["err"] = "proxy connect failed"
            return rec
        fl, body = _mqtt_conn(s, cid=t.get("cid", "i719p"), user=t.get("user", "388332"),
                              pw=t.get("pw", "x"), ka=60)
        rec["connack"] = None if fl is None else [fl, body.hex()]
        topic = t["topic"]
        sub = bytes([0x82]) + _enc_len(len(_s(topic) + b"\x00" + b"\x01")) + \
            _s(topic) + b"\x00" + b"\x01"
        # 用 pid=1 的 SUBSCRIBE
        sb = _s(topic) + b"\x00" + b"\x01"
        sub = b"\x82" + _enc_len(2 + len(sb)) + b"\x00\x01" + sb
        s.sendall(sub)
        rec["suback"] = [None, b""]
        f2, b2 = _read_pkt(s, 4)
        rec["suback"] = [f2, b2.hex()]
        payload = t.get("payload", "{}").encode()
        pb = _s(topic) + b"\x00\x07" + payload
        s.sendall(b"\x32" + _enc_len(len(pb)) + pb)
        rec["puback"] = []
        rec["self_delivery"] = False
        t1 = time.time()
        while time.time() - t1 < float(t.get("window", 6)):
            f3, b3 = _read_pkt(s, 2)
            if f3 is None:
                rec["eof"] = True
                break
            if f3 == 0x40:
                rec["puback"].append(b3.hex())
            elif (f3 & 0xF0) == 0x30:
                rec["self_delivery"] = True
                rec["delivered"] = b3[:200].decode("utf-8", "replace")
            else:
                rec.setdefault("other", []).append([f3, b3.hex()[:60]])
    except Exception as e:
        rec["err"] = "%s: %s" % (type(e).__name__, str(e)[:150])
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass
    rec["sec"] = round(time.time() - t0, 2)
    return rec


def op_rawssl(t):
    """TLS 连接后发送原始 HTTP 文本，回传证书 SNI/主题与响应首段。"""
    rec = {"name": t.get("name", "rawssl"), "host": t["host"], "port": t["port"]}
    t0 = time.time()
    s = None
    try:
        raw = socket.create_connection((t["host"], int(t["port"])),
                                      timeout=float(t.get("timeout", 10)))
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(raw, server_hostname=t.get("sni") or t["host"])
        try:
            rec["cert"] = {k: v for k, v in (s.getpeercert() or {}).items()
                           if k in ("subject", "subjectAltName", "issuer")}
        except Exception:
            pass
        s.sendall(t.get("send", "GET / HTTP/1.0\r\nHost: %s\r\n\r\n" % t["host"]).encode())
        s.settimeout(float(t.get("timeout", 10)))
        buf = b""
        while len(buf) < int(t.get("read_bytes", 800)):
            try:
                d = s.recv(2048)
            except Exception:
                break
            if not d:
                break
            buf += d
        rec["status"] = buf.split(b"\r\n", 1)[0][:80].decode("utf-8", "replace")
        rec["body"] = buf[:int(t.get("max_bytes", 500))].decode("utf-8", "replace")
    except Exception as e:
        rec["err"] = "%s: %s" % (type(e).__name__, str(e)[:150])
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass
    rec["sec"] = round(time.time() - t0, 2)
    return rec


def one(t):
    if t.get("op") == "tcp":
        return tcp_probe(t["host"], t["port"], float(t.get("timeout", 6)))
    if t.get("op") == "rawssl":
        return op_rawssl(t)
    if t.get("op") == "mqttpub":
        return op_mqttpub(t)
    if t.get("op") == "tunnel":
        r = {"name": t.get("name", "tunnel"), "proxy": t.get("proxy")}
        t0 = time.time()
        try:
            s, hdr = _tunnel(t["proxy"].rsplit(":", 1)[0], t["proxy"].rsplit(":", 1)[1],
                             t["host"], int(t["port"]), float(t.get("timeout", 10)))
            r["resp"] = hdr[:200].decode("utf-8", "replace")
            s.close()
        except Exception as e:
            r["err"] = "%s: %s" % (type(e).__name__, str(e)[:150])
        r["sec"] = round(time.time() - t0, 2)
        return r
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
    op_use = OPENER
    if t.get("proxy"):
        rec["proxy"] = t["proxy"]
        op_use = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": t["proxy"], "https": t["proxy"]}),
            urllib.request.HTTPSHandler(context=CTX), NoRedirect())
    try:
        req = urllib.request.Request(url, data=data, headers=hdr, method=method)
        r = op_use.open(req, timeout=timeout)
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
