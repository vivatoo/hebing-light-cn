#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
解析失效域名体检脚本 —— 生成 dead-domains.txt

原理：域名已经解析不出来（NXDOMAIN），说明这条规则永远不会命中，删掉不改变拦截效果。
判定标准（三条同时满足才删）：
  1. 两个独立解析器（阿里 DoH + 腾讯 DoH）都明确返回 NXDOMAIN；
  2. 任何一方超时 / SERVFAIL / 报错 → 一律保留（不删）；
  3. .cn 域名、大厂根域、运营商与免流认证域 → 一律保留（防止地域视角误杀）。

用法：
  python check_dead_domains.py --offline            # 用本地 rules-src 缓存
  python check_dead_domains.py --workers 80         # 默认 80 并发
  python check_dead_domains.py --limit 2000         # 小样本试跑
"""
import os
import re
import sys
import json
import time
import argparse
import threading
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

try:                                   # Actions 里 stdout 编码可能不是 UTF-8
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from merge_light_cn_rules import (  # noqa: E402
    build_candidate, under, PROTECT_ROOTS, DEAD_FILE, log,
)

RESOLVERS = {
    "ali": "https://dns.alidns.com/resolve?name={}&type=A",
    "pub": "https://doh.pub/dns-query?name={}&type=A",
}
HEADERS = {"accept": "application/dns-json", "User-Agent": "Mozilla/5.0 (dead-domain-check)"}
TIMEOUT = 6
_local = threading.local()


class Ctx(object):
    def __init__(self):
        self.q = 0
        self.lock = threading.Lock()

    def bump(self, n=1):
        with self.lock:
            self.q += n


def ask(domain, url, ctx):
    """返回 'nx'（明确不存在）/ 'live'（有记录或存在）/ 'unknown'（故障，不可判）"""
    req = urllib.request.Request(url.format(domain), headers=HEADERS)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            j = json.loads(r.read().decode("utf-8", errors="replace"))
        ctx.bump()
        st = j.get("Status")
        if st == 3:
            return "nx"
        if st == 0:
            return "live"          # 有 Answer 或无 Answer（NODATA）都算存在
        return "unknown"           # 2=SERVFAIL、5=REFUSED 等
    except Exception:              # noqa: BLE001
        ctx.bump()
        return "unknown"


def probe(domain, ctx):
    """双解析器投票。返回 (判定, 明细)"""
    a = ask(domain, RESOLVERS["ali"], ctx)
    if a == "live":
        return "keep", "ali-live"
    b = ask(domain, RESOLVERS["pub"], ctx)
    if b == "live":
        return "keep", "pub-live"
    if a == "nx" and b == "nx":
        return "dead", "both-nx"
    # 一方故障 / 一方 NX 一方故障 → 不可判，保留
    tries = 2
    while tries > 0 and "unknown" in (a, b):
        time.sleep(0.4)
        if a == "unknown":
            a = ask(domain, RESOLVERS["ali"], ctx)
        if b == "unknown":
            b = ask(domain, RESOLVERS["pub"], ctx)
        if a == "nx" and b == "nx":
            return "dead", "both-nx(retry)"
        tries -= 1
    return "keep", f"unclear({a}/{b})"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--workers", type=int, default=80)
    ap.add_argument("--limit", type=int, default=0, help="仅检查前 N 条，用于试跑")
    ap.add_argument("--out", default=DEAD_FILE)
    args = ap.parse_args()

    t0 = time.time()
    log("① 构建候选规则集（与合并脚本同口径）")
    kept, _exc, _wild, _stats = build_candidate(args.offline, {})
    if args.limit:
        kept = kept[: args.limit]
    total = len(kept)
    log(f"  待体检 {total} 个域名，并发 {args.workers}")

    ctx = Ctx()
    dead, unclear = [], 0
    protected = 0
    done = [0]
    lock = threading.Lock()

    def work(d):
        nonlocal unclear
        verdict, why = probe(d, ctx)
        with lock:
            done[0] += 1
            if verdict == "dead":
                dead.append(d)
            else:
                if why != "ali-live" and why != "pub-live":
                    unclear += 1
            if done[0] % 2000 == 0:
                log(f"  进度 {done[0]}/{total}  已判死 {len(dead)}  不可判 {unclear}  {ctx.q / (time.time() - t0):.0f} QPS")

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        list(ex.map(work, kept))

    log("② 施加保护：.cn / 大厂 / 运营商域不删")
    final = []
    for d in dead:
        if d.endswith(".cn") or under(d, PROTECT_ROOTS):
            protected += 1
            continue
        final.append(d)
    final.sort()

    generated = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %z")
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write("! dead-domains.txt 由 check_dead_domains.py 自动生成\n")
        f.write("! 判定：阿里 DoH + 腾讯 DoH 均返回 NXDOMAIN\n")
        f.write(f"! Generated: {generated}\n")
        f.write(f"! Checked: {total} / Dead: {len(final)} / Protected-kept: {protected}\n")
        f.write("!\n")
        for d in final:
            f.write(d + "\n")

    stats = {
        "generated": generated,
        "checked": total,
        "dead": len(final),
        "protected_kept": protected,
        "unclear_kept": unclear,
        "queries": ctx.q,
        "qps": round(ctx.q / max(time.time() - t0, 1e-6)),
        "elapsed_sec": round(time.time() - t0, 1),
        "dead_ratio": round(len(final) / max(total, 1) * 100, 2),
    }
    if args.out == DEAD_FILE:
        json.dump(stats, open(os.path.join(BASE_DIR, "dead-stats.json"), "w", encoding="utf-8"),
                  ensure_ascii=False, indent=2)
    log(f"完成：体检 {total}，判死 {len(final)}（{stats['dead_ratio']}%），"
        f"受保护保留 {protected}，不可判保留 {unclear}，耗时 {time.time() - t0:.0f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
#（注：内容由AI生成）
