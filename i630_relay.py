#!/usr/bin/env python3
"""i630 relay (GitHub Actions runner 侧): 读 reqs630.json -> 顺序执行 -> 写 i630resp.json"""
import json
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


def one(t):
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
    timeout = float(t.get("timeout", 25))
    t0 = time.time()
    rec = {"name": t.get("name", url), "method": method, "url": url}
    try:
        req = urllib.request.Request(url, data=data, headers=hdr, method=method)
        r = OPENER.open(req, timeout=timeout)
        raw = r.read()
        rec["status"] = r.status
        rec["hdrs"] = {k: v for k, v in r.headers.items()
                       if k.lower() in ("content-type", "content-range", "content-length",
                                        "server", "www-authenticate", "location",
                                        "content-disposition", "x-content-type-options")}
    except urllib.error.HTTPError as e:
        raw = e.read()
        rec["status"] = e.code
        rec["hdrs"] = {k: v for k, v in e.headers.items()
                       if k.lower() in ("content-type", "content-range", "content-length",
                                        "server", "www-authenticate", "location",
                                        "content-disposition", "x-content-type-options")}
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
        rec["sec"] = round(time.time() - t0, 2)
        return rec
    rec["sec"] = round(time.time() - t0, 2)
    rec["size"] = len(raw)
    rec["body"] = raw[:t.get("max_bytes", 4000)].decode("utf-8", "replace")
    return rec


def main():
    with open("reqs630.json") as f:
        spec = json.load(f)
    rounds = int(spec.get("rounds", 1))
    interval = float(spec.get("interval", 10))
    out = {"nonce": spec.get("nonce"), "ts": int(time.time()), "rounds": []}
    for i in range(rounds):
        res = []
        for t in spec.get("tasks", []):
            res.append(one(t))
            time.sleep(float(t.get("sleep", 0.3)))
        out["rounds"].append({"round": i, "ts": int(time.time()), "results": res})
        print("round", i, "done", flush=True)
        if i + 1 < rounds:
            time.sleep(interval)
    with open("i630resp.json", "w") as f:
        json.dump(out, f, ensure_ascii=False)
    print("done rounds=", len(out["rounds"]))


main()
