#!/usr/bin/env python3
"""i527 chain relay (runner 侧): 一次 dispatch 内完成
   refresh(带注入) -> 取 access -> 立刻 GET user/me + balance-account（闭环身份验证）。
   读 reqs527c.json，写 i527cresp.json。"""
import base64
import json
import ssl
import time
import urllib.error
import urllib.request

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/152.0.0.0 Safari/537.36")
DEV = ("eyJ2aXNpdG9ySWQiOiJlM2U0YzBkYTZiOTAyZjMzZjNjY2FiNmQyZmQ5ZTgzMSIsInBsYXRm"
       "b3JtIjp7InZhbHVlIjoiTGludXgiLCJkdXJhdGlvbiI6MH19")
BASE = "https://api.bitcastle.io"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX), NoRedirect())


def go(method, path, token=None, body=None, extra=None, dev=True, timeout=20):
    hdr = {"User-Agent": UA, "Accept": "application/json, text/plain, */*",
           "Content-Type": "application/json",
           "Origin": "https://bitcastle.io", "Referer": "https://bitcastle.io/"}
    if dev:
        hdr["Device"] = DEV
        hdr["Cookie"] = "__device=" + DEV
    if token:
        hdr["Authorization"] = "Bearer " + token
    hdr.update(extra or {})
    data = None
    if body is not None:
        data = body.encode() if isinstance(body, str) else json.dumps(
            body, separators=(",", ":")).encode()
    rec = {}
    try:
        req = urllib.request.Request(BASE + path, data=data, headers=hdr, method=method)
        r = OPENER.open(req, timeout=timeout)
        raw = r.read()
        rec["status"] = r.status
    except urllib.error.HTTPError as e:
        raw = e.read()
        rec["status"] = e.code
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:150])
        return rec
    rec["body"] = raw[:2500].decode("utf-8", "replace")
    return rec


def pl(t):
    try:
        p = t.split(".")[1]
        p += "=" * (-len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p))
    except Exception:
        return {}


def main():
    spec = json.load(open("reqs527c.json"))
    out = {"nonce": spec.get("nonce"), "ts": int(time.time()), "results": []}
    rt = spec["rt"]
    for v in spec.get("variants", []):
        body = {"refresh_token": rt}
        body.update(v.get("inject") or {})
        r = go("POST", v.get("path") or "/auth/v1.1/token", token=v.get("token"),
               body=body, extra=v.get("headers"), dev=v.get("dev", True))
        ent = {"name": v.get("name"), "step": "refresh", **r}
        acc = None
        if (r.get("body") or "").lstrip().startswith("{"):
            try:
                j = json.loads(r["body"])
                acc = j.get("access_token")
                if isinstance(acc, str) and acc.count(".") == 2:
                    p = pl(acc)
                    ent["tok_uid"] = str(p.get("uid"))
                    ent["tok_iat"] = p.get("iat")
                if "statusCode" in j:
                    ent["err"] = "%s/%s" % (j.get("statusCode"), str(j.get("msg"))[:60])
            except Exception:
                pass
        out["results"].append(ent)
        if acc:
            me = go("GET", "/auth/v1.1/user/me", token=acc)
            me["name"] = v.get("name") + "::me"
            me["step"] = "user/me"
            out["results"].append(me)
            bal = go("GET", "/balance/v2/balance-account?types[]=1&types[]=2&types[]=3"
                            "&types[]=4&types[]=5", token=acc)
            bal["name"] = v.get("name") + "::bal"
            bal["step"] = "balance"
            out["results"].append(bal)
        time.sleep(0.3)
    with open("i527cresp.json", "w") as f:
        json.dump(out, f, ensure_ascii=False)
    print("done", len(out["results"]))


main()
