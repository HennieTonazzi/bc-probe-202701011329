#!/usr/bin/env python3
"""is388 runner 侧中继（isolated reqs347/resp347，支持执行时刻实时 TOTP 注入）。"""
import base64, hashlib, hmac, json, ssl, struct, time, urllib.error, urllib.request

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

DEFAULT_HEADERS = {
    "User-Agent": UA, "Device": DEV, "Cookie": "__device=" + DEV,
    "Origin": "https://bitcastle.io", "Referer": "https://bitcastle.io/", "Accept": "*/*",
}

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def totp(secret, digits=6, period=30, skew=0):
    k = base64.b32decode(secret.replace(" ", "").upper() + "=" * (-len(secret) % 8))
    c = struct.pack(">Q", int(time.time()) // period + skew)
    h = hmac.new(k, c, hashlib.sha1).digest()
    o = h[-1] & 0xF
    return str((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)).zfill(digits)


def one(t):
    url = t["url"]
    method = t.get("method", "GET").upper()
    hdr = dict(DEFAULT_HEADERS) if t.get("defaults", True) else {"User-Agent": UA}
    hdr.update(t.get("headers") or {})
    body = t.get("body")
    if t.get("totp") and isinstance(body, dict):
        ts = t["totp"]
        body = dict(body)
        body[ts.get("field", "authenticator_otp")] = totp(
            ts["secret"], ts.get("digits", 6), ts.get("period", 30), ts.get("skew", 0))
    data = None
    if body is not None:
        if isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            hdr.setdefault("Content-Type", "application/json")
    t0 = time.time()
    rec = {"name": t.get("name", url), "method": method, "url": url}
    if t.get("totp"):
        rec["otp_used"] = body.get(t["totp"].get("field", "authenticator_otp"))
        rec["otp_epoch"] = int(time.time()) // 30
    try:
        req = urllib.request.Request(url, data=data, headers=hdr, method=method)
        r = urllib.request.urlopen(req, timeout=t.get("timeout", 25))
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
    rec["body"] = raw[:t.get("max_bytes", 60000)].decode("utf-8", "replace")
    return rec


def main():
    with open("reqs388.json") as f:
        spec = json.load(f)
    out = {"nonce": spec.get("nonce"), "ts": int(time.time()), "results": []}
    for t in spec.get("tasks", []):
        out["results"].append(one(t))
        time.sleep(float(t.get("sleep", 0.4)))
    with open("resp388.json", "w") as f:
        json.dump(out, f, ensure_ascii=False)
    print("done", len(out["results"]))


main()
