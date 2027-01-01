#!/usr/bin/env python3
"""i427 relay：读 reqs343.json -> 顺序执行请求（带 cookie jar）-> 写 i343resp.json"""
import base64, json, os, ssl, time, urllib.error, urllib.request

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/152.0.0.0 Safari/537.36")
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX), NoRedirect())
JAR = {}


def host_of(url):
    return url.split("/")[2].split(":")[0].lower()


def jar_get(host):
    out = {}
    for k, v in JAR.items():
        if host == k or host.endswith("." + k) or k.endswith("." + host):
            out.update(v)
    return out


def jar_store(host, headers):
    vals = []
    try:
        vals = headers.get_all("Set-Cookie") or []
    except Exception:
        sc = headers.get("Set-Cookie")
        if sc:
            vals = [sc]
    if not vals:
        return
    d = JAR.setdefault(host, {})
    for sc in vals:
        first = sc.split(";")[0]
        if "=" in first:
            n, v = first.split("=", 1)
            d[n.strip()] = v.strip()


def one(t):
    url = t["url"]
    host = host_of(url)
    method = t.get("method", "GET").upper()
    hdr = {"User-Agent": UA}
    hdr.update(t.get("headers") or {})
    if t.get("jar"):
        ck = jar_get(host)
        if ck:
            old = hdr.get("Cookie", "")
            joiner = "; " if old else ""
            hdr["Cookie"] = old + joiner + "; ".join("%s=%s" % kv for kv in ck.items())
    body = t.get("body")
    data = None
    if body is not None:
        if isinstance(body, str):
            data = body.encode("utf-8", "surrogateescape")
        elif isinstance(body, dict) and t.get("raw_b64"):
            data = base64.b64decode(body["b64"])
        else:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            hdr.setdefault("Content-Type", "application/json")
    timeout = float(t.get("timeout", 25))
    t0 = time.time()
    rec = {"name": t.get("name", url), "method": method, "url": url,
           "sent_cookie": bool(hdr.get("Cookie"))}
    try:
        req = urllib.request.Request(url, data=data, headers=hdr, method=method)
        r = OPENER.open(req, timeout=timeout)
        raw = r.read()
        rec["status"] = r.status
        rec["resp_headers"] = dict(r.headers)
        jar_store(host, r.headers)
    except urllib.error.HTTPError as e:
        raw = e.read()
        rec["status"] = e.code
        rec["resp_headers"] = dict(e.headers)
        jar_store(host, e.headers)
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
    rec["jar_after"] = json.dumps(JAR, ensure_ascii=False)[:1200]
    return rec


def one_follow(t):
    url = t["url"]
    hops = []
    rec = {"name": t.get("name", url), "method": "GET", "url": url}
    for i in range(int(t.get("follow", 6))):
        tt = dict(t)
        tt["url"] = url
        tt["follow"] = 0
        r = one(tt)
        h = {k.lower(): v for k, v in (r.get("resp_headers") or {}).items()}
        hops.append({"url": url, "status": r.get("status"), "error": r.get("error"),
                     "location": h.get("location"), "content-type": h.get("content-type"),
                     "content-disposition": h.get("content-disposition"),
                     "x-content-type-options": h.get("x-content-type-options"),
                     "x-frame-options": h.get("x-frame-options"),
                     "content-security-policy": h.get("content-security-policy"),
                     "size": r.get("size")})
        if r.get("status") in (301, 302, 303, 307, 308) and h.get("location"):
            url = h["location"]
            time.sleep(0.5)
            continue
        rec["status"] = r.get("status")
        rec["resp_headers"] = r.get("resp_headers")
        rec["size"] = r.get("size")
        rec["body"] = r.get("body")
        rec["error"] = r.get("error")
        break
    rec["hops"] = hops
    return rec


def main():
    with open("reqs427.json") as f:
        spec = json.load(f)
    out = {"nonce": spec.get("nonce"), "ts": int(time.time()), "results": []}
    for t in spec.get("tasks", []):
        if t.get("follow"):
            out["results"].append(one_follow(t))
        else:
            out["results"].append(one(t))
        time.sleep(float(t.get("sleep", 0.25)))
    with open("i427resp.json", "w") as f:
        json.dump(out, f, ensure_ascii=False)
    print("done", len(out["results"]))


main()
