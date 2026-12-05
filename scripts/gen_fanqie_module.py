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
ADS_REWRITE_REGEX = r"^https://ads[35]-normal(?:-(?:hl|lf|lq))?\.zijieapi\.com(?::443)?/"


def ads_dict_hosts(exact):
    """走 reject-dict 的广告投放接口（从 [Rule] 里排除，避免连接被 REJECT 掉）。"""
    return [d for d in exact if UDP_AND_RE.match(d)]


def wildcard_collapse(exact):
    """把「数字序号 + 固定后缀」的埋点主机折叠成通配规则。

    返回 (被折叠的主机集合, 通配规则字符串列表)；被折叠主机不再逐条进 [Rule]。
    """
    collapsed, out = set(), []
    for rex, wc in WILDCARD_RULES:
        for d in exact:
            if re.match(rex, d):
                collapsed.add(d)
        out.append(f"{wc}{RULE_OPTS}")
    return collapsed, out


# Map Local：广告 SDK 的请求接口返回 200 + 空 JSON，SDK 判定"无广告"。
# 这些域名同样必须从 [Rule] 排除（含整域后缀），否则连接先被 REJECT，Map Local 失效。
MAP_LOCAL = [
    (
        r"^https://[^/]*pangolin-sdk-toutiao[^/]*/api/ad/union/sdk/",
        'data-type=text data="{}" status-code=200 header="Content-Type:application/json"',
    ),
    (
        r"^https://(?:[^/]*\.)?snssdk\.com/api/ad/",
        'data-type=text data="{}" status-code=200 header="Content-Type:application/json"',
    ),
]
# 需要从 [Rule] 让路的域名：主机名含该串，或等于这些整域后缀。
MAP_LOCAL_HOST_RE = re.compile(r"pangolin-sdk-toutiao")
MAP_LOCAL_SUFFIX_EXCLUDE = {"pangolin-sdk-toutiao.com", "pangolin-sdk-toutiao-b.com"}
# Map Local 需要 MITM；snssdk 用通配（其下已 REJECT 的主机不受影响，未列出的才会真正被改写）。
MAP_LOCAL_MITM = [
    "*.pangolin-sdk-toutiao.com",
    "*.pangolin-sdk-toutiao-b.com",
    "*.pangolin-sdk-toutiao1.com",
    "*.pangolin-sdk-toutiao2.com",
    "*.pangolin-sdk-toutiao3.com",
    "*.pangolin-sdk-toutiao4.com",
    "*.pangolin-sdk-toutiao5.com",
    "*.snssdk.com",
]


# 用户 2026-12-01 决策：把「数字序号 + 固定后缀」的埋点主机折叠成 DOMAIN-WILDCARD，
#   避免上游每加一个序号就要补一条。这些是纯日志/埋点主机，非内容 CDN，通配无误伤。
#   2026-12-05 起通配规则与 DOMAIN/DOMAIN-SUFFIX 一并加 `pre-matching,extended-matching`（覆盖 12-03 移除时"不支持"的判断）。
WILDCARD_RULES = [
    (r"^log\d+-applog-hl\.fqnovel\.com$", "DOMAIN-WILDCARD,log*-applog-hl.fqnovel.com,REJECT"),
    (r"^rtlog\d+-applog-hl\.fqnovel\.com$", "DOMAIN-WILDCARD,rtlog*-applog-hl.fqnovel.com,REJECT"),
    (r"^rtlog\d+-applog-lf\.fqnovel\.com$", "DOMAIN-WILDCARD,rtlog*-applog-lf.fqnovel.com,REJECT"),
    (r"^mon\d+-misc-hl\.fqnovel\.com$", "DOMAIN-WILDCARD,mon*-misc-hl.fqnovel.com,REJECT"),
    (r"^mon\d+-misc-lf\.fqnovel\.com$", "DOMAIN-WILDCARD,mon*-misc-lf.fqnovel.com,REJECT"),
]
# 规则参数沿革（SR 规则级选项，仅 [Rule] 适用；位于动作之后、行尾注释之前）：
#   2026-12-01：曾全量给 DOMAIN / DOMAIN-SUFFIX 加 `extended-matching`。
#   2026-12-03：真机验证与不加行为一致（规则均按主机名直配命中），全量移除。
#   2026-12-05：决策对 DOMAIN / DOMAIN-SUFFIX 加 `pre-matching,extended-matching`（精确+后缀全量），
#               其后（同日）又扩展到 DOMAIN-WILDCARD 与 AND（UDP/QUIC）规则——覆盖 12-03"通配不支持/AND 不适用"的结论。
#   幂等/版本：规则指纹（read_existing / module_rules）包含该参数，规则集未变保持原版本。
RULE_OPTS = ",pre-matching,extended-matching"


RULE_RE = re.compile(
    r"^((?:DOMAIN|HOST)(?:-SUFFIX)?),([^,]+),(REJECT(?:,pre-matching)?(?:,extended-matching)?)\s*(?:#\s*(.*))?$"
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
                    rules.add(f"{m.group(1)},{m.group(2)},{m.group(3)}")
                    if m.group(4):
                        annotations[m.group(2)] = m.group(4)
                    continue
                m = HOST_RE.match(line)
                if m:
                    domain = m.group(1).strip()
                    rules.add(f"HOST,{domain}")
                    if m.group(2):
                        annotations[domain] = m.group(2)
                    continue
                if line == f"{ADS_REWRITE_REGEX} reject-dict":
                    rules.add(f"RW,{ADS_REWRITE_REGEX}")
                    continue
                for rex, params in MAP_LOCAL:
                    if line == f"{rex} {params}":
                        rules.add(f"ML,{rex}")
                        break
                m = re.match(
                    r"^DOMAIN-WILDCARD,([^,]+),(REJECT(?:,pre-matching)?(?:,extended-matching)?)$", line
                )
                if m:
                    # 与 main() 的 `WC,{完整规则串}` 指纹一致（含参数），否则 WC 段恒判"规则变化"、版本每天被刷新。
                    rules.add(f"WC,DOMAIN-WILDCARD,{m.group(1)},{m.group(2)}")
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
    """产出 [Rule] 段模块（DOMAIN / DOMAIN-SUFFIX + REJECT）+ 广告接口的 UDP/QUIC AND 规则
    + 广告接口的 [URL Rewrite] reject-dict（返回空 JSON，避免 SDK 报错/重试）+ [MITM]。"""
    total = len(exact) + len(suffix)
    v = version
    dict_hosts = ads_dict_hosts(exact)
    dict_set = set(dict_hosts)
    ml_hosts = [d for d in exact if MAP_LOCAL_HOST_RE.search(d)]
    ml_set = set(ml_hosts)
    wc_collapsed, wc_lines = wildcard_collapse(exact)
    passthrough = dict_set | ml_set | wc_collapsed

    def rule_line(kind, d):
        opts = RULE_OPTS if kind in ("DOMAIN", "DOMAIN-SUFFIX") else ""
        line = f"{kind},{d},REJECT{opts}"
        if d in annotations:
            line += f" # {annotations[d]}"
        return line

    lines = [
        "#!name=番茄小说 @zqzess",
        f"#!desc=番茄小说/红果 DNS 广告屏蔽, version = {v}",
        "#!desc=（[Rule] DNS 层拦截 + 广告接口 reject-dict，源自 home-dns-adblock/config）",
        "[Rule]",
        "# 域名规则走 [Rule] DNS 层拦截，不依赖 [Host] 映射。",
        "#   完整广告主机名 → `DOMAIN,X,REJECT,pre-matching,extended-matching` 精确拦（如 p9-ad-sign.byteimg.com）。",
        "#   注册域 → `DOMAIN-SUFFIX,X,REJECT,pre-matching,extended-matching` 拦 X 及全部子域（如 googleadservices.com）。",
        "#   `ads{3,5}-normal*` 广告投放接口不在此段：它们走 [URL Rewrite] reject-dict（见文件末尾），",
        "#     因为响应级 REJECT-DICT 能让 SDK 拿到空 JSON 而不是连接失败，不会触发报错/重试循环。",
        "#   2026-11-29 曾全量改用 [Host] `X = 127.0.0.1`，真机实测一条不拦；2026-12-01 改回 [Rule]。",
        "# 白名单（正片/图床/基础设施）已剔除（来源 whitelist）；`-reading-ad.qznovelvod.com` 广告视频子域故意保留（正片走 -reading-video）。",
        "# ═══════════════════════════════════════════",
        "# 来源：home-dns-adblock/config（adblock-upstream.conf + adblock-extra.conf + adblock-fq.conf）",
        "# ═══════════════════════════════════════════",
        "# 上游广告规则（自动生成，勿手改）",
        "# 生成：GitHub Actions 定时任务（.github/workflows/sync-fanqie-module.yml）",
        f"# 条数：{total}（已过白名单过滤）",
        f"# 精确 {len(exact)} 条 + 后缀 {len(suffix)} 条（其中 {len(dict_hosts)} 条改走 reject-dict）",
    ]
    for d in exact:
        if d in passthrough:
            continue
        lines.append(rule_line("DOMAIN", d))
    for d in suffix:
        if d in MAP_LOCAL_SUFFIX_EXCLUDE:
            continue
        lines.append(rule_line("DOMAIN-SUFFIX", d))

    if wc_lines:
        lines.extend([
            "# ═══════════════════════════════════════════",
            "# 埋点主机折叠为通配：数字序号主机合并成一条，上游新增序号无需再补规则（纯埋点，非内容 CDN）。",
        ])
        for wc in wc_lines:
            lines.append(wc)

    # UDP/QUIC：广告投放接口常走 QUIC（UDP 443），AND 规则只掐 UDP，TCP 正常流量放行。
    udp_hosts = [d for d in exact if UDP_AND_RE.match(d)]
    lines.extend([
        "# ═══════════════════════════════════════════",
        "# 广告接口 UDP/QUIC 拦截（AND 逻辑规则，`PROTOCOL,UDP` 只掐 QUIC，TCP 通行）",
        "# 注意：Shadowrocket 对 `PROTOCOL` 子条件的支持未经确认；真机若请求记录无命中，删掉本段即可，上方 [Rule] 不受影响。",
        f"# UDP 规则数：{len(udp_hosts)}",
    ])
    for d in udp_hosts:
        lines.append(f"AND,((DOMAIN,{d}),(PROTOCOL,UDP)),REJECT{RULE_OPTS}")

    # reject-dict：返回空 JSON，广告 SDK 拿到合法响应，不会因连接失败无限重试。
    lines.extend([
        "",
        "[URL Rewrite]",
        "# 广告投放接口：reject-dict 返回空 JSON `{}`，SDK 视为请求成功，减少报错/重试循环。",
        "# 注意：这里的域名必须从上方 [Rule] 移除，否则连接在域名阶段被 REJECT，重写根本没机会执行。",
        f"{ADS_REWRITE_REGEX} reject-dict",
        "",
        "[Map Local]",
        "# 穿山甲广告请求接口：返回 200 + 空 JSON，SDK 判定无广告，不触发报错/重试。",
        "# 这些域名（含 pangolin-sdk-toutiao* 整域）已从上方 [Rule] 移除，其余路径按正常链路放行。",
    ])
    for rex, params in MAP_LOCAL:
        lines.append(f"{rex} {params}")
    lines.extend([
        "",
        "[MITM]",
        "# URL Rewrite / Map Local 只对 MITM 域名生效。",
        f"hostname = %APPEND% {','.join(MAP_LOCAL_MITM + dict_hosts)}",
    ])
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
    dict_set = set(ads_dict_hosts(exact))
    ml_set = set(d for d in exact if MAP_LOCAL_HOST_RE.search(d))
    wc_collapsed, wc_lines = wildcard_collapse(exact)
    module_rules = set(
        f"DOMAIN,{d},REJECT{RULE_OPTS}" for d in exact if d not in dict_set | ml_set | wc_collapsed
    ) | set(
        f"DOMAIN-SUFFIX,{d},REJECT{RULE_OPTS}"
        for d in suffix
        if d not in MAP_LOCAL_SUFFIX_EXCLUDE
    )
    if dict_set:
        module_rules.add(f"RW,{ADS_REWRITE_REGEX}")
    for rex, _ in MAP_LOCAL:
        module_rules.add(f"ML,{rex}")
    for wc in wc_lines:
        module_rules.add(f"WC,{wc}")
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
