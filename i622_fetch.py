#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""i622 GA 侧：全量抓取 bitcastle.io /_nuxt chunk，落盘 out622/，写 manifest。"""
import concurrent.futures
import hashlib
import json
import os
import ssl
import time
import urllib.error
import urllib.request

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/152.0.0.0 Safari/537.36")
BASE = "https://bitcastle.io"
OUT = "out622"
os.makedirs(OUT, exist_ok=True)
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def opener():
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX))


def flat(p):
    q = p[len("/_nuxt/"):] if p.startswith("/_nuxt/") else p.lstrip("/")
    return q.replace("/", "__")


def fetch(p, op):
    url = BASE + p
    last = 0
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": UA, "Accept": "*/*", "Accept-Encoding": "identity",
                "Referer": "https://bitcastle.io/en"})
            r = op.open(req, timeout=30)
            raw = r.read()
            if r.status == 200 and len(raw) > 100:
                return p, 200, raw
            last = r.status
        except urllib.error.HTTPError as e:
            last = e.code
            if last in (403, 404):
                return p, last, b""
        except Exception:
            last = 0
        time.sleep(1.5 + attempt * 3)
    return p, last, b""


def main():
    paths = [l.strip() for l in open("i622_chunks.txt") if l.strip()]
    print("targets", len(paths), flush=True)
    op = opener()
    items = []
    ok = 0
    t0 = time.time()

    def work(p):
        return fetch(p, opener())

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        for i, (p, st, raw) in enumerate(ex.map(work, paths)):
            fn = flat(p)
            if st == 200 and raw:
                with open(os.path.join(OUT, fn), "wb") as f:
                    f.write(raw)
                ok += 1
                items.append({"path": p, "fn": fn, "status": 200, "size": len(raw),
                              "sha256": hashlib.sha256(raw).hexdigest()[:16]})
            else:
                items.append({"path": p, "fn": fn, "status": st, "size": 0})
            if (i + 1) % 100 == 0:
                print("progress %d/%d ok=%d %.0fs" % (i + 1, len(paths), ok, time.time() - t0),
                      flush=True)
    man = {"total": len(paths), "ok": ok, "fail": len(paths) - ok,
           "elapsed": round(time.time() - t0, 1), "items": items}
    with open(os.path.join(OUT, "manifest.json"), "w") as f:
        json.dump(man, f, ensure_ascii=False)
    print("DONE ok=%d fail=%d" % (ok, len(paths) - ok), flush=True)


main()
