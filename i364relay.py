#!/usr/bin/env python3
"""i364 runner 端中继：读 reqs364.json -> 顺序执行请求 -> 写 resp364.json。
task: {name,method,url,headers,body,binary,max_bytes,timeout,sleep,defaults,ip,no_sni}
ip = 强制连接的 IP（跳过 DNS）；no_sni = TLS 不带 SNI（server_hostname=None）
"""
import base64, json, socket, ssl, time, http.client
from urllib.parse import urlparse

DEV = base64.b64encode(json.dumps({
    "visitorId": "e3e4c0da6b902f33f3ccab6d2fd9e831",
    "platform": {"value": "Linux", "duration": 0},
    "timezone": {"value": "Asia/Shanghai", "duration": 31},
    "screenResolution": {"value": [720, 1280], "duration": 0},
    "audio": {"value": 124.04347776696522, "duration": 40},
    "browserName": "Chrome", "browserVersion": "152.0.0.0"},
    separators=(",", ":")).encode()).decode()

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/152.0.0.0 Safari/537.36")

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def one(t):
    url = t["url"]
    u = urlparse(url)
    host = u.hostname
    tls = u.scheme == "https"
    port = u.port or (443 if tls else 80)
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    method = t.get("method", "GET").upper()
    hdr = {"User-Agent": UA, "Accept": "*/*"} if t.get("defaults", True) else {"User-Agent": UA}
    if t.get("defaults", True) and host and "bitcastle" in host:
        hdr.update({"Device": DEV, "Cookie": "__device=" + DEV,
                    "Origin": "https://bitcastle.io", "Referer": "https://bitcastle.io/"})
    hdr.update(t.get("headers") or {})
    body = t.get("body")
    data = None
    if body is not None:
        if isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            hdr.setdefault("Content-Type", "application/json")
    timeout = t.get("timeout", 20)
    t0 = time.time()
    rec = {"name": t.get("name", url), "method": method, "url": url}
    try:
        raw_sock = socket.create_connection((t.get("ip") or host, port), timeout=timeout)
        if tls:
            sni = None if t.get("no_sni") else host
            sock = CTX.wrap_socket(raw_sock, server_hostname=sni)
        else:
            sock = raw_sock
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.sock = sock
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        if not any(k.lower() == "host" for k in hdr):
            conn.putheader("Host", host)
        for k, v in hdr.items():
            conn.putheader(k, v)
        if data is not None:
            conn.putheader("Content-Length", str(len(data)))
        conn.putheader("Connection", "close")
        conn.endheaders(message_body=data)
        r = conn.getresponse()
        raw = r.read()
        rec["status"] = r.status
        rec["resp_headers"] = dict(r.getheaders())
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
        rec["sec"] = round(time.time() - t0, 2)
        return rec
    rec["sec"] = round(time.time() - t0, 2)
    rec["size"] = len(raw)
    if t.get("binary"):
        rec["body_b64"] = base64.b64encode(raw[:t.get("max_bytes", 200000)]).decode()
    else:
        rec["body"] = raw[:t.get("max_bytes", 60000)].decode("utf-8", "replace")
    return rec


def main():
    spec = json.load(open("reqs364.json"))
    out = {"nonce": spec.get("nonce"), "ts": int(time.time()), "results": []}
    for t in spec.get("tasks", []):
        out["results"].append(one(t))
        time.sleep(float(t.get("sleep", 0.4)))
    json.dump(out, open("resp364.json", "w"), ensure_ascii=False)
    print("done", len(out["results"]))


main()
