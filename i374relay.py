#!/usr/bin/env python3
"""i374 relay: 读 reqs374.json -> 可选先用 refresh_token 换新 access_token -> 顺序执行请求 -> 写 resp374.json"""
import base64
import hashlib
import hmac
import json
import ssl
import struct
import time
import urllib.error
import urllib.request


def totp(secret, step=30, digits=6):
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    c = int(time.time()) // step
    msg = struct.pack(">Q", c)
    h = hmac.new(key, msg, hashlib.sha1).digest()
    o = h[-1] & 0x0f
    code = (struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % (10 ** digits)
    return str(code).zfill(digits)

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
    "User-Agent": UA,
    "Device": DEV,
    "Cookie": "__device=" + DEV,
    "Origin": "https://bitcastle.io",
    "Referer": "https://bitcastle.io/",
    "Accept": "*/*",
}

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX))


def one(t, token=""):
    url = t["url"]
    method = t.get("method", "GET").upper()
    hdr = dict(DEFAULT_HEADERS) if t.get("defaults", True) else {"User-Agent": UA}
    for k, v in (t.get("headers") or {}).items():
        hdr[k] = v.replace("$TOKEN", token) if isinstance(v, str) else v
    body = t.get("body")
    if t.get("totp"):
        code = totp(t["totp"]["secret"])
        if isinstance(body, dict):
            body[t["totp"].get("field", "authenticator_otp")] = code
    if isinstance(body, str):
        body = body.replace("$TOKEN", token)
    data = None
    if body is not None:
        if isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            hdr.setdefault("Content-Type", "application/json")
    timeout = t.get("timeout", 25)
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
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:160])
        rec["sec"] = round(time.time() - t0, 2)
        return rec
    rec["sec"] = round(time.time() - t0, 2)
    rec["size"] = len(raw)
    rec["body"] = raw[:t.get("max_bytes", 4000)].decode("utf-8", "replace")
    return rec


def main():
    with open("reqs374.json") as f:
        spec = json.load(f)
    out = {"nonce": spec.get("nonce"), "ts": int(time.time()),
           "token": "", "new_rt": "", "refresh_try": [], "results": []}
    token = spec.get("token") or ""
    for rt in (spec.get("refresh_tokens") or []):
        r = one({"name": "refresh", "url": "https://api.bitcastle.io/auth/v1.1/token",
                 "method": "POST", "body": {"refresh_token": rt},
                 "defaults": True, "max_bytes": 1200})
        out["refresh_try"].append({"status": r.get("status"), "body": (r.get("body") or "")[:200]})
        try:
            j = json.loads(r.get("body") or "{}")
        except Exception:
            j = {}
        if j.get("access_token"):
            token = j["access_token"]
            out["token"] = token
            out["new_rt"] = j.get("refresh_token") or ""
            break
    if not out["token"] and token:
        out["token"] = token
    for t in spec.get("tasks", []):
        out["results"].append(one(t, token))
        with open("resp374.json", "w") as f:
            json.dump(out, f, ensure_ascii=False)
        time.sleep(float(t.get("sleep", 0.25)))
    with open("resp374.json", "w") as f:
        json.dump(out, f, ensure_ascii=False)
    print("done", len(out["results"]))


main()
