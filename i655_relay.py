#!/usr/bin/env python3
"""i655 relay (GitHub Actions runner 侧): 读 reqs655.json -> 顺序执行 -> 写 i655resp.json

支持两种任务：
  1) urllib 模式（url/method/headers/body）
  2) curl 模式（带 resolve 字段：如 {"resolve": "socialtrading.staging-bitcastle.work:443:13.214.29.30"}）
     用于精确控制 SNI（--resolve）+ TCP 目标 IP 探测。
"""
import json
import subprocess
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


def one_curl(t):
    url = t["url"]
    cmd = ["curl", "-sk", "-m", str(int(float(t.get("timeout", 20)))),
           "-D", "/tmp/i655.h", "-o", "/tmp/i655.b", "--noproxy", "*",
           "-X", t.get("method", "GET").upper(),
           "-w", "%{http_code} %{time_total} %{remote_ip}"]
    if t.get("resolve"):
        cmd += ["--resolve", t["resolve"]]
    for k, v in (t.get("headers") or {}).items():
        cmd += ["-H", "%s: %s" % (k, v)]
    if t.get("body") is not None:
        cmd += ["--data-binary", json.dumps(t["body"])]
    cmd.append(url)
    t0 = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True)
    rec = {"name": t.get("name", url), "mode": "curl", "url": url,
           "resolve": t.get("resolve"), "sec": round(time.time() - t0, 2),
           "rc": p.returncode, "wm": (p.stdout or "").strip()}
    try:
        rec["head"] = open("/tmp/i655.h", "rb").read()[:1200].decode("utf-8", "replace")
    except Exception:
        rec["head"] = ""
    try:
        rec["body"] = open("/tmp/i655.b", "rb").read()[:t.get("max_bytes", 3000)].decode("utf-8", "replace")
    except Exception:
        rec["body"] = ""
    rec["stderr"] = (p.stderr or "")[:300]
    toks = (p.stdout or "").strip().split()
    rec["status"] = int(toks[0]) if toks and toks[0].isdigit() else 0
    return rec


def one(t):
    if t.get("mode") == "curl" or t.get("resolve"):
        return one_curl(t)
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
    rec = {"name": t.get("name", url), "method": method, "url": url, "auth": t.get("auth", 0)}
    try:
        req = urllib.request.Request(url, data=data, headers=hdr, method=method)
        r = OPENER.open(req, timeout=timeout)
        raw = r.read()
        rec["status"] = r.status
        rec["hdrs"] = {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        raw = e.read()
        rec["status"] = e.code
        rec["hdrs"] = {k.lower(): v for k, v in e.headers.items()}
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
        rec["sec"] = round(time.time() - t0, 2)
        return rec
    rec["sec"] = round(time.time() - t0, 2)
    rec["size"] = len(raw)
    rec["body"] = raw[:t.get("max_bytes", 4000)].decode("utf-8", "replace")
    return rec


def main():
    with open("reqs655.json") as f:
        spec = json.load(f)
    nonce = spec["nonce"]
    rounds = int(spec.get("rounds", 1))
    interval = float(spec.get("interval", 5))
    tasks = spec["tasks"]
    out = {"nonce": nonce, "rounds": [], "runner_ip": None}
    try:
        r = OPENER.open(urllib.request.Request("https://api.ipify.org", headers={"User-Agent": UA}),
                        timeout=15)
        out["runner_ip"] = r.read().decode("utf-8", "replace").strip()
    except Exception as e:
        out["runner_ip"] = "ERR " + str(e)[:100]
    for i in range(rounds):
        res = []
        for t in tasks:
            res.append(one(t))
            time.sleep(float(t.get("sleep", 0.3)))
        out["rounds"].append({"i": i, "ts": int(time.time()), "results": res})
        with open("i655resp.json", "w") as f:
            json.dump(out, f)
        if i + 1 < rounds:
            time.sleep(interval)
    with open("i655resp.json", "w") as f:
        json.dump(out, f)


if __name__ == "__main__":
    main()
