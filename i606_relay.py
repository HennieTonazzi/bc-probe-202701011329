#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""i606 独立 relay（GA runner 侧）：读 reqs606.json，执行任务，写 i606resp.json。

任务类型：
  kind=http（默认）：普通 HTTP 请求，返回 status/size/body(截断)
  kind=apk：下载 APK，在 runner 本地解包并抽取新增 host/路径/密钥（与给定基线集合做差集）
"""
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
    except urllib.error.HTTPError as e:
        raw = e.read()
        rec["status"] = e.code
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:160])
        rec["sec"] = round(time.time() - t0, 2)
        return rec
    rec["sec"] = round(time.time() - t0, 2)
    rec["size"] = len(raw)
    hh = {}
    try:
        for k in ("content-disposition", "content-length", "content-type", "location", "x-cache"):
            v = r.headers.get(k)
            if v:
                hh[k] = v[:200]
    except Exception:
        pass
    rec["headers"] = hh
    rec["body"] = raw[:t.get("max_bytes", 2000)].decode("utf-8", "replace")
    return rec


HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)+$")
PATH_RE = re.compile(r"^[a-z0-9][a-z0-9\-_]*(?:/[a-z0-9\-_{}$:]+)+/?$")
SECRET_RE = re.compile(r"(?:SECRET|API_KEY|_KEY|APIKEY|TOKEN|PASSWORD|CLIENT_ID|APP_ID|WIDGET_ID)\s*[=:]\s*[\"']?[A-Za-z0-9_\-\.]{6,}")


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
    # Manifest 字符串池（抽 versionName / package 粗匹配）
    try:
        man = zf.read("AndroidManifest.xml")
        ss = set()
        # utf16 与 utf8 两种粗略抽取
        for m in re.finditer(rb"[ -~]{4,80}", man):
            ss.add(m.group().decode("ascii", "ignore"))
        rec["manifest_strings"] = sorted(s for s in ss if re.match(r"^\d+\.\d+\.\d+", s) or s == "com.llc.bitcastle")[:20]
        # 版本号 int：查 resource id 0x0101021b 的位置后取其 data 字段
    except Exception as e:
        rec["manifest_err"] = str(e)
    # 反查 versionCode：直接扫属性结构
    try:
        vc = None
        i = 0
        while True:
            i = man.find(b"\x1b\x02\x01\x01", i)
            if i < 0:
                break
            # 属性结构里 name 在 i，typedValue.data 在 i+16 (name@i, raw@i+4, size@i+8, res0@i+10, dtype@i+11, data@i+12)
            if i + 16 <= len(man):
                dt = man[i + 11]
                dv = int.from_bytes(man[i + 12:i + 16], "little", signed=True)
                if dt == 0x10:
                    vc = dv
                    break
            i += 1
        rec["versionCode"] = vc
    except Exception:
        pass
    # dex + assets 字符串抽取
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
                if s in old:
                    hits[s] = "OLD"
                else:
                    hits[s] = n.split("/")[0] if "/" in n else n
    newitems = [k for k, v in hits.items() if v != "OLD"]
    olditems = sum(1 for v in hits.values() if v == "OLD")
    rec["matched_new"] = len(newitems)
    rec["matched_old"] = olditems
    lim = int(t.get("limit", 600))
    rec["new"] = sorted(newitems)[:lim]
    # 额外：仅密钥类
    sec = sorted(set(m.group() for m in SECRET_RE.finditer("\n".join(newitems))))
    rec["secrets"] = sec[:100]
    return rec


def main():
    with open("reqs606.json") as f:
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
            r = {"name": t.get("name", t.get("url", "?")), "error": "taskfail %s: %s" % (type(e).__name__, str(e)[:200])}
        res.append(r)
        time.sleep(float(t.get("sleep", 0.2)))
    with open("i606resp.json", "w") as f:
        json.dump({"nonce": spec.get("nonce"), "ts": int(time.time()), "results": res}, f)


if __name__ == "__main__":
    main()
