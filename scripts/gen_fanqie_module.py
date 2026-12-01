#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
生成 Shadowrocket/module/FanQieNovel.module（来自 home-dns-adblock 的 dnsmasq 配置）。

用法：
    python3 scripts/gen_fanqie_module.py \
        --upstream config/adblock-upstream.conf \
        --extra    config/adblock-extra.conf \
        --fq       config/adblock-fq.conf \
        --output   Shadowrocket/module/FanQieNovel.module

输入：三个 dnsmasq 风格配置文件（`address=/X/` 行，`#` 开头为注释）。
输出：`[Rule]` 段模块 —— DOMAIN / DOMAIN-SUFFIX + REJECT（DNS 层拦截），
      另对广告投放接口的 UDP/QUIC 流量追加 AND 逻辑规则（真机未确认 SR 支持时删该段即可）。
      若指定 --output-qx，另生成 Quantumult X 分流文件（HOST / HOST-SUFFIX + REJECT）。

版本规则：版本 = 规则集最后变化日期；规则集无变化保持原日期（幂等），有变化置为今天。
"""
import argparse
import datetime
import os
import re
import sys


def parse_config(path):
    """提取配置里启用的 address=/X/ 条目（跳过 # 注释行）。"""
    domains = set()
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"^address=/([^/]+)/", line)
            if m:
                domains.add(m.group(1))
    return domains


def classify(domains):
    """按标签数分成 精确(>2段) 与 后缀(2段) 两组，各自排序。"""
    exact, suffix = [], []
    for d in sorted(domains):
        if d.count(".") == 1:
            suffix.append(d)
        else:
            exact.append(d)
    return exact, suffix


# [Rule] 为主，另对广告投放接口的 UDP/QUIC 流量加 AND 逻辑规则（见 build_module）。
#   历史：2026-11-29 曾按用户决策全量改 [Host] `X = 127.0.0.1`，真机实测一条不拦，
#   2026-12-01 改回 [Rule]；纯 IP 写法不生效、[Host] 只拦 A 记录且丢响应级语义。

UDP_AND_RE = re.compile(r"^ads\d+-normal(?:-(?:hl|lf|lq))?\.zijieapi\.com$")
# 广告专用签名的 CDN 节点：加 `extended-matching`，让 CNAME 指向它的一次性域名也能命中。
EXT_MATCH_RE = re.compile(r"-ad-sign\.byteimg\.com$")


RULE_RE = re.compile(
    r"^((?:DOMAIN|HOST)(?:-SUFFIX)?),([^,]+),REJECT(?:,extended-matching)?\s*(?:#\s*(.*))?$"
)
HOST_RE = re.compile(r"^([^#=]+?)\s*=\s*(?:server:)?127\.0\.0\.1\s*(?:#\s*(.*))?$")


def read_existing(path):
    """读取现有规则集（新 [Host] 行 + 旧 [Rule] REJECT 行兼容）与行尾注释。"""
    rules, annotations = set(), {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                m = RULE_RE.match(line)
                if m:
                    rules.add(f"{m.group(1)},{m.group(2)},REJECT")
                    if m.group(3):
                        annotations[m.group(2)] = m.group(3)
                    continue
                m = HOST_RE.match(line)
                if m:
                    domain = m.group(1).strip()
                    rules.add(f"HOST,{domain}")
                    if m.group(2):
                        annotations[domain] = m.group(2)
    return rules, annotations


def read_version(path):
    """读取现有文件的 version 字符串（如 "2026-11-24" 或 "4.6"）。"""
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                m = re.search(r"(?:version = |生成时间：)(\d{4}-\d{2}-\d{2}|\d+(?:\.\d+)?)", line)
                if m:
                    return m.group(1)
    return None


def build_module(exact, suffix, version, annotations):
    """产出 [Rule] 段模块（DOMAIN / DOMAIN-SUFFIX + REJECT）+ 广告接口的 UDP/QUIC AND 规则。"""
    total = len(exact) + len(suffix)
    v = version

    def rule_line(kind, d):
        line = f"{kind},{d},REJECT"
        if EXT_MATCH_RE.search(d):
            line += ",extended-matching"
        if d in annotations:
            line += f" # {annotations[d]}"
        return line

    lines = [
        "#!name=番茄小说 @zqzess",
        f"#!desc=番茄小说/红果 DNS 广告屏蔽, version = {v}",
        "#!desc=（[Rule] DNS 层拦截，源自 home-dns-adblock/config）",
        "[Rule]",
        "# 全部走 [Rule] DNS 层拦截，不依赖 [Host] 映射、不依赖 MITM。",
        "#   完整广告主机名 → `DOMAIN,X,REJECT` 精确拦（如 ads3-normal-lf.zijieapi.com）。",
        "#   注册域 → `DOMAIN-SUFFIX,X,REJECT` 拦 X 及全部子域（如 googleadservices.com）。",
        "#   `*-ad-sign.byteimg.com` 广告签名节点加 `extended-matching`：CNAME 指向它的别名域名同样命中。",
        "#   2026-11-29 曾全量改用 [Host] `X = 127.0.0.1`，真机实测一条不拦；2026-12-01 改回 [Rule]。",
        "# 白名单（正片/图床/基础设施）已剔除（来源 whitelist）；`-reading-ad.qznovelvod.com` 广告视频子域故意保留（正片走 -reading-video）。",
        "# ═══════════════════════════════════════════",
        "# 来源：home-dns-adblock/config（adblock-upstream.conf + adblock-extra.conf + adblock-fq.conf）",
        "# ═══════════════════════════════════════════",
        "# 上游广告规则（自动生成，勿手改）",
        "# 生成：GitHub Actions 定时任务（.github/workflows/sync-fanqie-module.yml）",
        f"# 条数：{total}（已过白名单过滤）",
        f"# 精确 {len(exact)} 条 + 后缀 {len(suffix)} 条",
    ]
    for d in exact:
        lines.append(rule_line("DOMAIN", d))
    for d in suffix:
        lines.append(rule_line("DOMAIN-SUFFIX", d))

    # UDP/QUIC：广告投放接口常走 QUIC（UDP 443），AND 规则只掐 UDP，TCP 正常流量放行。
    udp_hosts = [d for d in exact if UDP_AND_RE.match(d)]
    lines.extend([
        "# ═══════════════════════════════════════════",
        "# 广告接口 UDP/QUIC 拦截（AND 逻辑规则，`PROTOCOL,UDP` 只掐 QUIC，TCP 通行）",
        "# 注意：Shadowrocket 对 `PROTOCOL` 子条件的支持未经确认；真机若请求记录无命中，删掉本段即可，上方 [Rule] 不受影响。",
        f"# UDP 规则数：{len(udp_hosts)}",
    ])
    for d in udp_hosts:
        lines.append(f"AND,((DOMAIN,{d}),(PROTOCOL,UDP)),REJECT")
    return "\n".join(lines) + "\n"


def build_qx_list(exact, suffix, version):
    """生成 Quantumult X 分流文件（filter_remote）：HOST / HOST-SUFFIX + REJECT。

    QX 的规则类型是 HOST 系列（不是 Surge 的 DOMAIN 系列），REJECT 为 DNS 层拦截
    （官方文档：REJECT 操作将向查询返回具有 127.0.0.1 的 DNS 响应）。
    """
    total = len(exact) + len(suffix)
    lines = [
        "# 番茄小说 @zqzess",
        f"# 生成时间：{version}（规则最后变化日；仅在规则集变化时重生成并更新）",
        "# 用法：Quantumult X「分流」-> 「引用规则」，作为 filter_remote 引入，REJECT 走 REJECT 策略组。",
        "#",
        "# 上游广告规则（自动生成，勿手改；与 Shadowrocket 模块同源同规则集）",
        "# QX 语法：HOST / HOST-SUFFIX + REJECT（QX 的 REJECT 为 DNS 层拦截，返回 127.0.0.1 的 DNS 响应；",
        "#       DOMAIN/DOMAIN-SUFFIX 是 Surge 写法，圈X 不识别，勿改回）。",
        "# 生成：GitHub Actions 定时任务（.github/workflows/sync-fanqie-module.yml）",
        f"# 条数：{total}（{len(exact)} 精确 + {len(suffix)} 后缀）",
        "#",
        "# 注意：本文件全量按上游生成，未保留原手写 QX 特化规则（IP-CIDR / 精确 HOST 绕开 HOST-SUFFIX 等），",
        "#       若个别域在圈X HOST-SUFFIX 下不命中，按真机请求记录改回精确 HOST。",
    ]
    for d in exact:
        lines.append(f"HOST,{d},REJECT")
    for d in suffix:
        lines.append(f"HOST-SUFFIX,{d},REJECT")
    return "\n".join(lines) + "\n"


def resolve_version(path, new_rules):
    """版本 = 规则集最后变化日期：规则集无变化保持原日期（幂等），有变化置为今天。"""
    cur = read_version(path)
    old_rules, _ = read_existing(path)
    if cur is not None and old_rules == new_rules:
        return cur
    return datetime.date.today().isoformat()


def main():
    ap = argparse.ArgumentParser(description="生成 FanQieNovel.module / FanQieNovel.list")
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--extra", required=True)
    ap.add_argument("--fq", required=True)
    ap.add_argument("--output", required=True, help="Shadowrocket 模块输出路径")
    ap.add_argument("--output-qx", default=None, help="Quantumult X 分流文件输出路径（可选）")
    args = ap.parse_args()

    domains = set()
    for path in (args.upstream, args.extra, args.fq):
        try:
            domains |= parse_config(path)
        except FileNotFoundError:
            print(f"错误：找不到输入文件 {path}", file=sys.stderr)
            sys.exit(1)

    exact, suffix = classify(domains)
    module_rules = set(f"DOMAIN,{d},REJECT" for d in exact) | set(
        f"DOMAIN-SUFFIX,{d},REJECT" for d in suffix
    )
    qx_rules = set(f"HOST,{d},REJECT" for d in exact) | set(
        f"HOST-SUFFIX,{d},REJECT" for d in suffix
    )

    # 模块（[Rule] DNS 拦截 + 广告接口 UDP/QUIC AND 规则）
    old_rules, annotations = read_existing(args.output)
    version = resolve_version(args.output, module_rules)
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(build_module(exact, suffix, version, annotations))

    # QX 分流文件（可选，各自独立跟踪版本；与模块同源同规则集）
    if args.output_qx:
        version_qx = resolve_version(args.output_qx, qx_rules)
        with open(args.output_qx, "w", encoding="utf-8") as f:
            f.write(build_qx_list(exact, suffix, version_qx))
        print(
            f"QX 分流：{len(exact)} 精确 + {len(suffix)} 后缀 = {len(exact) + len(suffix)} 条，"
            f"version={version_qx}"
        )

    print(
        f"模块：{len(exact)} 精确 + {len(suffix)} 后缀 = {len(exact) + len(suffix)} 条 [Rule]，"
        f"version={version}"
    )


if __name__ == "__main__":
    main()
