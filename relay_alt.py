#!/usr/bin/env python3
"""i306 备用 runner 脚本：读写 reqs2.json / resp2.json，与主 relay.yml 完全隔离，
避免多 intent 并发写 reqs.json 造成 GitHub contents API 409 sha 冲突。"""
import runpy, sys, json, os

base = os.path.dirname(os.path.abspath(__file__))
src = os.path.join(base, "relay.py")
code = open(src).read()
# 把文件名常量替换
code = code.replace('open("reqs.json")', 'open("reqs2.json")').replace('open("resp.json", "w")', 'open("resp2.json", "w")')
g = {"__name__": "__main__", "__file__": src}
exec(compile(code, src, "exec"), g)
