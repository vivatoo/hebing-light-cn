#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
轻量中国版规则合并脚本（方案 C：全收）

规则来源：
  1. anti-AD          https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-adguard.txt
  2. 秋风 AWAvenue    https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt
  3. HaGeZi Light 的「中国相关」子集（按 .cn 后缀 + 两份中国域名清单判定）

处理流程：
  解析 -> 排除运营商/免流认证域 -> 跨源去重 -> 父域覆盖折叠
  -> 扣除 dead-domains.txt（解析无记录的域名，由 check_dead_domains.py 生成）
  -> 输出 adblock-light-cn.txt + light-cn-stats.json

用法：
  python merge_light_cn_rules.py              # 联网拉取并生成
  python merge_light_cn_rules.py --offline    # 用本地 rules-src/ 缓存
  python merge_light_cn_rules.py --no-dead    # 忽略 dead-domains.txt
"""
import os
import re
import sys
import json
import time
import argparse
import urllib.request
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CACHE_DIR = os.path.join(BASE_DIR, "rules-src")

OUT_FILE = os.path.join(BASE_DIR, "adblock-light-cn.txt")
STATS_FILE = os.path.join(BASE_DIR, "light-cn-stats.json")
DEAD_FILE = os.path.join(BASE_DIR, "dead-domains.txt")

UA = {"User-Agent": "Mozilla/5.0 (merge-light-cn-rules)"}

# ---------------------------------------------------------------- 规则来源
SOURCES = [
    ("anti-AD", "anti-ad.txt", [
        "https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-adguard.txt",
        "https://anti-ad.net/adguard.txt",
    ]),
    ("秋风", "awavenue.txt", [
        "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt",
    ]),
]
LIGHT_NAME = "hagezi-light.txt"
# HaGeZi 主仓偶尔会被压缩重建（期间 raw 会 404），所以按顺序试探多个官方源
LIGHT_URLS = [
    "https://hagezi-mirror.dnsbunker.org/adblock/light.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt",
    "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt",
]

CHINA_LISTS = [
    ("china-domains.conf",
     "https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf"),
    ("china-direct.txt",
     "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/direct-list.txt"),
]

# ------------------------------------------------- 运营商 / 免流认证：整体排除
# 拦住这些域会破坏中国移动/联通/电信的免流量识别与登录鉴权
CARRIER_ROOTS = [
    "10086.cn", "cmcc.cn", "chinamobile.com", "chinamobileltd.com",
    "10010.com", "chinaunicom.cn", "unicom.cn", "10016.cn",
    "189.cn", "chinatelecom.cn", "ct10000.com", "chinatelecom.com.cn",
    "migu.cn", "miguvideo.com", "cmvideo.cn", "chinanetcenter.com",
    "cmpassport.com", "wscdns.com", "jomodns.com",
]

# 云服务 / 系统域：按方案 C 照收（不排除），但受保护、不做解析失效删除
SYSTEM_ROOTS = [
    "hicloud.com", "dbankcloud.cn", "dbankcloud.com", "mi-idc.com", "vivoglobal.com",
]

# 手动白名单（命中即不收）
ALLOW_EXTRA = set()

# ------------------------------- 受保护根域：dead-domains.txt 不得删除这些
# 防止 DNS 抽查误杀（地域视角差异、临时故障）导致国内 App 功能异常
PROTECT_ROOTS = sorted(set(CARRIER_ROOTS) | set(SYSTEM_ROOTS) | {
    # 大厂
    "bytedance.com", "toutiao.com", "snssdk.com", "douyin.com", "byteimg.com",
    "alibaba.com", "aliyun.com", "alicdn.com", "taobao.com", "tmall.com",
    "alipay.com", "amap.com", "alipayobjects.com",
    "qq.com", "gtimg.com", "qpic.cn", "myqcloud.com", "tencent.com", "qqmail.com",
    "baidu.com", "bdstatic.com", "iqiyi.com",
    "xiaomi.com", "mi.com", "miui.com", "mistat.com",
    "huawei.com", "honor.com", "oppo.com", "coloros.com", "heytap.com",
    "heytapmobi.com", "realme.com", "vivo.com", "iqoo.com",
    "meituan.com", "dianping.com", "kuaishou.com", "gifshow.com", "kwai.com",
    "kwaipros.com", "jd.com", "pinduoduo.com", "bilibili.com", "hdslb.com",
    "netease.com", "163.com", "weibo.com", "sina.com.cn", "sinaimg.cn",
    "360.cn", "qihoo.com", "qhimg.com", "wps.cn", "wps.com", "kingsoft.com",
    "xiaojukeji.com", "ctrip.com", "zhihu.com", "douban.com", "youku.com",
    "ximalaya.com", "netease.im", "ele.me", "didi.cn",
})

try:                                   # Actions 里 stdout 编码可能不是 UTF-8
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


RULE_RE = re.compile(r"^(@@)?\|\|(.+?)\^$")


# ---------------------------------------------------------------- 工具函数
def log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def fetch(urls, filename, offline=False):
    """按顺序尝试多个镜像地址；优先读本地缓存；允许 --offline 完全断网。"""
    if isinstance(urls, str):
        urls = [urls]
    os.makedirs(CACHE_DIR, exist_ok=True)
    path = os.path.join(CACHE_DIR, filename)
    if offline and os.path.exists(path):
        log(f"  离线缓存 {filename} ({os.path.getsize(path)} 字节)")
        return open(path, encoding="utf-8", errors="replace").read()
    last = None
    for url in urls:
        for attempt in range(2):
            try:
                req = urllib.request.Request(url, headers=UA)
                with urllib.request.urlopen(req, timeout=60) as r:
                    data = r.read().decode("utf-8", errors="replace")
                if len(data) < 1000:
                    raise RuntimeError(f"内容过短 {len(data)} 字节")
                open(path, "w", encoding="utf-8").write(data)
                log(f"  下载 {filename} ({len(data)} 字节) ← {url.split('/')[2]}")
                return data
            except Exception as e:  # noqa: BLE001
                last = e
                log(f"  下载失败 {filename} 第 {attempt + 1} 次: {e}")
                time.sleep(2 + attempt * 4)
    if os.path.exists(path):
        log(f"  !! 全部源失败，退回旧缓存 {filename}")
        return open(path, encoding="utf-8", errors="replace").read()
    raise RuntimeError(f"无法获取 {filename}: {last}")


def parse_rules(text):
    """返回 (域名集合, 例外集合, 通配/其他规则行列表)。只认 ||domain^ 形式。"""
    hosts, exc, other = set(), set(), []
    for raw in text.splitlines():
        t = raw.strip()
        if not t or t.startswith("!") or t.startswith("#"):
            continue
        m = RULE_RE.match(t)
        if not m:
            if t.startswith("||") or t.startswith("@@") or t.startswith("/"):
                other.append(t)
            continue
        d = m.group(2).lower().strip(".")
        if "*" in d or "/" in d:
            other.append(t)
            continue
        (exc if m.group(1) else hosts).add(d)
    return hosts, exc, other


def load_china_set(offline=False):
    cs = set()
    for fn, url in CHINA_LISTS:
        text = fetch(url, fn, offline)
        n0 = len(cs)
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            m = re.match(r"^server=/(.+)/", s)
            if m:
                cs.add(m.group(1).lower())
            elif re.match(r"^[a-z0-9.*_-]+\.[a-z]{2,}$", s):
                cs.add(s.lower())
        log(f"  {fn}: 新增 {len(cs) - n0} 条，累计 {len(cs)}")
    return cs


def under(domain, roots):
    """domain 等于 roots 中任一项，或是其子域。"""
    if domain in roots:
        return True
    labels = domain.split(".")
    for i in range(1, len(labels)):
        if ".".join(labels[i:]) in roots:
            return True
    return False


def is_cn(domain, china_set):
    return domain.endswith(".cn") or under(domain, china_set)


def collapse(domains):
    """父域覆盖折叠：父域已在集合里，则子域不再单独出现。
    返回 (保留列表, 被折叠掉的条数)。"""
    kept, covered = [], set()
    for d in sorted(domains, key=lambda x: (x.count("."), x)):
        if under(d, covered):
            continue
        covered.add(d)
        kept.append(d)
    return kept, len(domains) - len(kept)


def load_dead(path=DEAD_FILE):
    if not os.path.exists(path):
        return set()
    dead = set()
    for line in open(path, encoding="utf-8", errors="replace"):
        s = line.strip()
        if not s or s.startswith("!") or s.startswith("#"):
            continue
        dead.add(s.lower())
    return dead


# ---------------------------------------------------------------- 核心流程
def build_candidate(offline=False, stats=None):
    """构建候选域名集合（已完成去重与父域覆盖，尚未扣除 dead 名单）。"""
    stats = stats if stats is not None else {}
    log("① 下载中国域名清单")
    china = load_china_set(offline)

    log("② 解析 anti-AD / 秋风")
    base_hosts, exc_all, other_all = set(), set(), []
    src_count = {}
    for name, fn, url in SOURCES:
        text = fetch(url, fn, offline)
        h, e, o = parse_rules(text)
        src_count[name] = len(h)
        base_hosts |= h
        exc_all |= e
        other_all.extend(o)
        log(f"  {name}: {len(h)} 域名 / {len(e)} 例外 / {len(o)} 其他")

    log("③ 解析 HaGeZi Light 并筛出中国相关部分")
    light_text = fetch(LIGHT_URLS, LIGHT_NAME, offline)
    light_hosts, _le, _lo = parse_rules(light_text)
    light_cn = {d for d in light_hosts if is_cn(d, china)}
    inc = {d for d in light_cn if not under(d, base_hosts)}
    src_count["HaGeZi Light(全表)"] = len(light_hosts)
    src_count["HaGeZi Light(中国相关)"] = len(light_cn)
    log(f"  Light 全表 {len(light_hosts)} → 中国相关 {len(light_cn)} → 相对 anti-AD/秋风 净增 {len(inc)}")

    log("④ 排除运营商 / 免流认证域")
    cand = base_hosts | inc
    before = len(cand)
    cand = {d for d in cand if not under(d, CARRIER_ROOTS)}
    cand = {d for d in cand if d not in ALLOW_EXTRA}
    dropped_carrier = before - len(cand)
    log(f"  排除 {dropped_carrier} 条，剩余 {len(cand)}")

    log("⑤ 父域覆盖折叠")
    kept, folded = collapse(cand)
    log(f"  折叠 {folded} 条，剩余 {len(kept)}")

    stats.update({
        "sources": src_count,
        "carrier_excluded": dropped_carrier,
        "parent_folded": folded,
        "before_dead": len(kept),
        "exceptions": len(exc_all),
        "wildcards": len(set(other_all)),
    })
    return kept, sorted(exc_all), sorted(set(other_all)), stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true", help="只用本地 rules-src 缓存")
    ap.add_argument("--no-dead", action="store_true", help="忽略 dead-domains.txt")
    ap.add_argument("--out", default=OUT_FILE)
    args = ap.parse_args()

    t0 = time.time()
    stats = {}
    kept, exceptions, wildcards, stats = build_candidate(args.offline, stats)

    log("⑥ 扣除 dead-domains.txt（解析无记录、确实不生效的域名）")
    dead = set() if args.no_dead else load_dead()
    removed, protected_hit = [], 0
    if dead:
        for d in kept:
            if d not in dead:
                continue
            if under(d, PROTECT_ROOTS):   # 受保护根域一律保留
                protected_hit += 1
                continue
            removed.append(d)
        kept = [d for d in kept if d not in set(removed)]
    stats["dead_total_in_file"] = len(dead)
    stats["dead_removed"] = len(removed)
    stats["dead_protected_kept"] = protected_hit
    log(f"  dead 名单 {len(dead)} 条 → 实际删除 {len(removed)} 条（受保护保留 {protected_hit} 条）")

    log("⑦ 写出成品")
    generated = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %z")
    lines = [
        "! Title: 轻量中国版 anti-AD + 秋风 + HaGeZi Light(中国子集)",
        "! Description: 国内 App 广告/追踪拦截，已排除运营商免流认证域与解析失效域名",
        f"! Generated: {generated}",
        f"! Entries: 域名 {len(kept)} / 例外 {len(exceptions)} / 通配 {len(wildcards)}",
        "! Source: anti-AD + AWAvenue(秋风) + HaGeZi Light(china subset)",
        "! Repo: 自用合并规则，请勿二次分发",
        "!",
    ]
    lines += [f"||{d}^" for d in kept]
    if exceptions:
        lines.append("!")
        lines.append("! ---------- 白名单（例外规则优先于屏蔽规则，与位置无关） ----------")
        lines += [f"@@||{d}^" for d in exceptions]
    if wildcards:
        lines.append("!")
        lines.append("! ---------- 通配 / 其他形式规则 ----------")
        lines += wildcards

    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")

    size = os.path.getsize(args.out)
    stats.update({
        "generated": generated,
        "output": os.path.basename(args.out),
        "domains": len(kept),
        "exceptions": len(exceptions),
        "wildcards": len(wildcards),
        "total_rules": len(kept) + len(exceptions) + len(wildcards),
        "bytes": size,
        "elapsed_sec": round(time.time() - t0, 1),
    })
    if args.out == OUT_FILE:
        json.dump(stats, open(STATS_FILE, "w", encoding="utf-8"), ensure_ascii=False, indent=2)

    log(f"完成：{len(kept)} 域名，{size / 1048576:.2f}MB，耗时 {time.time() - t0:.0f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
#（注：内容由AI生成）
