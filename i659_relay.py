#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""i659 独立 relay：读 reqs659.json -> 执行 -> 写 i659resp.json（与 i606/i590 等隔离）。"""
import hashlib
import io
import json
import re
import ssl
import time
import urllib.error
import urllib.request
import zipfile

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/152.0.0.0 Safari/537.36")
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
OPENER = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX))


def fetch(url, hdr, timeout, maxsz=300 * 1024 * 1024):
    req = urllib.request.Request(url, headers=hdr, method="GET")
    r = OPENER.open(req, timeout=timeout)
    buf = io.BytesIO()
    while True:
        b = r.read(1024 * 256)
        if not b:
            break
        buf.write(b)
        if buf.tell() > maxsz:
            break
    return r.status, r.headers, buf.getvalue()


def one_regex(t):
    url = t["url"]
    hdr = {"User-Agent": UA}
    hdr.update(t.get("headers") or {})
    rec = {"name": t.get("name", url), "url": url, "kind": "regex"}
    t0 = time.time()
    try:
        st, hdrs, raw = fetch(url, hdr, float(t.get("timeout", 40)))
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:160])
        return rec
    rec["status"] = st
    rec["size"] = len(raw)
    rec["sec"] = round(time.time() - t0, 1)
    txt = raw.decode("utf-8", "replace")
    ctx = int(t.get("context", 80))
    lim = int(t.get("limit", 40))
    out = {}
    for rx in t.get("regexes", []):
        found = []
        for m in re.finditer(rx, txt):
            s = max(0, m.start() - ctx)
            e = min(len(txt), m.end() + ctx)
            found.append(txt[s:e].replace("\n", " "))
            if len(found) >= lim:
                break
        out[rx] = found
    rec["matches"] = out
    if t.get("keep_head"):
        rec["head"] = txt[:t["keep_head"]]
    return rec


def one_http(t):
    url = t["url"]
    method = t.get("method", "GET").upper()
    hdr = {"User-Agent": UA}
    hdr.update(t.get("headers") or {})
    body = t.get("body")
    data = None
    if body is not None:
        if isinstance(body, str):
            data = body.encode("utf-8")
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
        try:
            hh = {}
            for k in ("content-disposition", "content-length", "content-type", "location", "x-cache"):
                v = r.headers.get(k)
                if v:
                    hh[k] = v[:200]
            rec["headers"] = hh
        except Exception:
            pass
    except urllib.error.HTTPError as e:
        raw = e.read()
        rec["status"] = e.code
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:160])
        rec["sec"] = round(time.time() - t0, 2)
        return rec
    rec["sec"] = round(time.time() - t0, 2)
    rec["size"] = len(raw)
    rec["body"] = raw[:t.get("max_bytes", 2000)].decode("utf-8", "replace")
    return rec


def one_apk(t):
    url = t["url"]
    hdr = {"User-Agent": UA}
    hdr.update(t.get("headers") or {})
    rec = {"name": t.get("name", url), "url": url, "kind": "apk"}
    t0 = time.time()
    try:
        st, hdrs, data = fetch(url, hdr, float(t.get("timeout", 240)))
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
        return rec
    rec["status"] = st
    rec["size"] = len(data)
    rec["sec"] = round(time.time() - t0, 1)
    rec["sha256"] = hashlib.sha256(data).hexdigest()
    if data[:2] != b"PK":
        rec["error"] = "not a zip/apk"
        rec["head"] = data[:200].decode("utf-8", "replace")
        return rec
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception as e:
        rec["error"] = "zip fail: %s" % e
        return rec
    names = zf.namelist()
    rec["nfiles"] = len(names)
    rec["dex_names"] = [n for n in names if n.endswith(".dex")][:40]
    rec["has_bundle"] = any(n.startswith("base/") or n.endswith(".obb") for n in names)
    pats = [re.compile(p) for p in t.get("patterns", [])]
    old = set(x.strip() for x in t.get("baseline", []) if x.strip())
    hits = {}
    for n in names:
        if not (n.endswith(".dex") or n.startswith("assets/") or n.endswith(".json") or n.endswith(".properties")):
            continue
        try:
            blob = zf.read(n)
        except Exception:
            continue
        if n.startswith("assets/") and len(blob) > 4 * 1024 * 1024:
            blob = blob[:4 * 1024 * 1024]
        for m in re.finditer(rb"[ -~]{5,200}", blob):
            s = m.group().decode("ascii", "ignore").strip()
            if not pats or any(p.search(s) for p in pats):
                if s in hits:
                    continue
                hits[s] = "OLD" if s in old else (n.split("/")[0] if "/" in n else n)
    newitems = [k for k, v in hits.items() if v != "OLD"]
    rec["matched_new"] = len(newitems)
    rec["matched_old"] = sum(1 for v in hits.values() if v == "OLD")
    rec["new"] = sorted(newitems)[:int(t.get("limit", 600))]
    return rec


def gh_put(path, content_str):
    """用 GitHub Contents API 直写响应文件（比 git push 在共享仓库上更不易冲突，重试 40 次）。"""
    import os
    import base64
    import random
    tok = os.environ.get("GITHUB_TOKEN")
    repo = os.environ.get("GITHUB_REPOSITORY")
    if not tok or not repo:
        return False
    api = "https://api.github.com/repos/%s/contents/%s" % (repo, path)
    for i in range(40):
        try:
            req = urllib.request.Request(api + "?ref=main&t=%d" % int(time.time()),
                                         headers={"Authorization": "token " + tok,
                                                  "User-Agent": "curl/8",
                                                  "Accept": "application/vnd.github+json"})
            sha = None
            try:
                with OPENER.open(req, timeout=30) as r:
                    sha = json.loads(r.read().decode()).get("sha")
            except urllib.error.HTTPError as e:
                if e.code != 404:
                    raise
            body = {"message": "i659 resp api", "branch": "main",
                    "content": base64.b64encode(content_str.encode()).decode()}
            if sha:
                body["sha"] = sha
            req2 = urllib.request.Request(api, method="PUT",
                                          data=json.dumps(body).encode(),
                                          headers={"Authorization": "token " + tok,
                                                   "User-Agent": "curl/8",
                                                   "Content-Type": "application/json",
                                                   "Accept": "application/vnd.github+json"})
            with OPENER.open(req2, timeout=30) as r2:
                if r2.status in (200, 201):
                    return True
        except Exception:
            pass
        time.sleep(1 + random.random() * 3)
    return False


def main():
    with open("reqs659.json") as f:
        spec = json.load(f)
    res = []
    for t in spec.get("tasks", []):
        kind = t.get("kind", "http")
        try:
            if kind == "apk":
                r = one_apk(t)
            elif kind == "regex":
                r = one_regex(t)
            else:
                r = one_http(t)
        except Exception as e:
            r = {"name": t.get("name", t.get("url", "?")),
                 "error": "taskfail %s: %s" % (type(e).__name__, str(e)[:200])}
        res.append(r)
        time.sleep(float(t.get("sleep", 0.2)))
    payload = json.dumps({"nonce": spec.get("nonce"), "ts": int(time.time()), "results": res})
    with open("i659resp.json", "w") as f:
        f.write(payload)
    wb = spec.get("wb")
    if wb:
        ok = False
        for i in range(6):
            try:
                req = urllib.request.Request(wb, data=payload.encode(), method="POST",
                                             headers={"Content-Type": "application/json"})
                with OPENER.open(req, timeout=60) as r:
                    if r.status in (200, 201, 202):
                        ok = True
                        break
            except Exception:
                pass
            time.sleep(3)
        print("wb_post_ok=%s len=%d" % (ok, len(payload)))
    gh_put("i659resp.json", payload)


if __name__ == "__main__":
    main()
