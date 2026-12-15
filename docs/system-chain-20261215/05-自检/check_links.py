#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
步道乐跑项目 · 系统链自检
  1) 校验所有链文档 / 参数索引里的「路径:行」证据是否真实存在、行号是否越界
  2) 校验客户端/服务端清单数量（接口 390、实体 689、界面 268、表 29）
  3) 统计每条链的引用数，生成 05-自检/链路自检报告.md

用法：python3 check_links.py
退出码：0=全过，1=有失败项
"""
import csv
import datetime
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]          # 步道乐跑项目
CHAIN = ROOT / "07-系统链" / "03-数据链"
OUT = ROOT / "07-系统链" / "04-参数索引"
REPORT = Path(__file__).resolve().parent / "链路自检报告.md"

REF_RE = re.compile(
    r"((?:01-文档|02-APK交付|03-工具与脚本|04-证据与数据|05-专项|06-存档|07-系统链)/"
    r"[^`\s|,，;；)）]+?):(\d+)(?:-(\d+))?"
)

EXPECT = {
    "api": 390,
    "entity": 689,
    "ui": 268,
    "db": 29,
    "crypto": 9,
}


def scan_refs_from_text(text):
    for m in REF_RE.finditer(text):
        yield m.group(1), int(m.group(2)), int(m.group(3) or m.group(2))


def check_ref(rel, start, end, cache):
    if rel not in cache:
        p = ROOT / rel
        if not p.is_file():
            cache[rel] = None
        else:
            cache[rel] = len(p.read_text(encoding="utf-8", errors="replace").splitlines())
    total = cache[rel]
    if total is None:
        return "missing"
    if start < 1 or end < start or end > total:
        return f"out_of_range(total={total}, ref={start}-{end})"
    return "ok"


def main():
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    sources = []
    sources += sorted(CHAIN.glob("*.md"))
    sources.append(ROOT / "07-系统链" / "00-系统链总图.md")
    idx_md = OUT / "00-参数索引说明.md"
    if idx_md.exists():
        sources.append(idx_md)
    for csv_name in ["参数索引.csv", "文档索引.csv", "接口-链归属.csv", "数据表-链归属.csv"]:
        p = OUT / csv_name
        if p.exists():
            sources.append(p)

    cache = {}
    total_refs = 0
    unique_refs = {}
    broken = []
    by_chain = Counter()
    by_file = Counter()
    per_chain_total = {}

    for src in sources:
        text = src.read_text(encoding="utf-8", errors="replace")
        cnt = 0
        for rel, s, e in scan_refs_from_text(text):
            cnt += 1
            total_refs += 1
            key = f"{rel}:{s}" + (f"-{e}" if e != s else "")
            unique_refs[key] = unique_refs.get(key, 0) + 1
            by_file[rel] += 1
            st = check_ref(rel, s, e, cache)
            if st != "ok":
                broken.append((src.name, key, st))
        if src.parent == CHAIN and src.name[0].isdigit() and src.name != "00-链条总览.md":
            cid = "C" + src.name[:2]
            by_chain[cid] += cnt
            per_chain_total[cid] = cnt
        elif src.name.startswith("00-系统链总图"):
            by_chain["总图"] += cnt

    # 清单数量
    api_docs = list((ROOT / "07-系统链" / "02-服务端" / "api2.lptiyu.com" / "v3-api.php").rglob("*.md"))
    ent = list((ROOT / "07-系统链" / "01-客户端" / "官方App" / "实体-689").rglob("*.md"))
    ui = list((ROOT / "07-系统链" / "01-客户端" / "官方App" / "界面-268").rglob("*.md"))
    db = list((ROOT / "07-系统链" / "01-客户端" / "官方App" / "数据库-29表").rglob("*.md"))
    crypto = [p for p in (ROOT / "07-系统链" / "01-客户端" / "官方App" / "加密与资源").iterdir() if p.is_file()]
    actual = {"api": len(api_docs), "entity": len(ent), "ui": len(ui), "db": len(db), "crypto": len(crypto)}
    inv_bad = [(k, actual[k], EXPECT[k]) for k in EXPECT if actual[k] != EXPECT[k]]

    # 链文件存在性
    need = ["01-跑步全链.md", "02-时间闸门.md", "03-设备绑定链.md", "04-人脸链.md",
            "06-恢复跑步链.md", "07-成绩体测链.md", "08-签到链.md", "09-打卡模式与点位分类链.md",
            "10-六应用主干.md", "11-登录凭证链.md", "12-反作弊风控链.md", "13-密钥与签名链.md",
            "15-冻结续跑与助手交付链.md"]
    missing_chains = [n for n in need if not (CHAIN / n).exists()]

    # 参数索引行数
    n_params = n_docs_idx = n_api_idx = n_full_idx = 0
    for name, var in [("参数索引.csv", "p"), ("文档索引.csv", "d"), ("接口-链归属.csv", "a"), ("接口-覆盖清单.csv", "f")]:
        p = OUT / name
        if p.exists():
            with open(p, encoding="utf-8-sig") as f:
                n = max(0, sum(1 for _ in f) - 1)
            if var == "p":
                n_params = n
            elif var == "d":
                n_docs_idx = n
            elif var == "a":
                n_api_idx = n
            else:
                n_full_idx = n

    # 全项目文件索引 vs 磁盘
    n_disk = sum(1 for p in ROOT.rglob("*") if p.is_file())
    n_all_idx = 0
    p_all = OUT / "全项目文件索引.csv"
    if p_all.exists():
        with open(p_all, encoding="utf-8-sig") as f:
            n_all_idx = max(0, sum(1 for _ in f) - 1)
    file_index_bad = n_disk != n_all_idx

    # 报告
    lines = []
    lines.append("# 链路自检报告")
    lines.append("")
    lines.append(f"- 生成时间：{now}")
    lines.append(f"- 校验文件数：{len(sources)}")
    lines.append(f"- 证据引用总数：{total_refs}（去重 {len(unique_refs)}）")
    lines.append(f"- 失效引用：{len(broken)}")
    lines.append(f"- 清单数量：API {actual['api']}/{EXPECT['api']} · 实体 {actual['entity']}/{EXPECT['entity']} · "
                 f"界面 {actual['ui']}/{EXPECT['ui']} · 表 {actual['db']}/{EXPECT['db']} · 加密资源 {actual['crypto']}/{EXPECT['crypto']}")
    lines.append(f"- 索引行数：参数索引 {n_params} · 文档索引 {n_docs_idx} · 接口-链归属 {n_api_idx} · 接口-覆盖 {n_full_idx}")
    lines.append(f"- 全项目文件索引：{n_all_idx} / 磁盘 {n_disk}（{'一致' if not file_index_bad else '不一致'}）")
    lines.append("")
    lines.append("## 逐链引用数")
    lines.append("")
    lines.append("| 链 | 证据引用数 |")
    lines.append("|---|---|")
    for cid in sorted(per_chain_total):
        lines.append(f"| {cid} | {per_chain_total[cid]} |")
    if "总图" in by_chain:
        lines.append(f"| 00-系统链总图 | {by_chain['总图']} |")
    lines.append("")
    lines.append("## 被引用最多的文档（前 15）")
    lines.append("")
    lines.append("| 文档 | 次数 |")
    lines.append("|---|---|")
    for rel, n in by_file.most_common(15):
        lines.append(f"| `{rel}` | {n} |")
    lines.append("")
    lines.append("## 失败项")
    lines.append("")
    if broken or inv_bad or missing_chains or file_index_bad:
        if broken:
            lines.append("### 失效的 文件:行 引用")
            for src, key, st in broken:
                lines.append(f"- [{src}] {key} → {st}")
            lines.append("")
        if inv_bad:
            lines.append("### 清单数量不符")
            for k, a, e in inv_bad:
                lines.append(f"- {k}: 实际 {a}，期望 {e}")
            lines.append("")
        if file_index_bad:
            lines.append("### 全项目文件索引与磁盘不一致")
            lines.append(f"- 索引 {n_all_idx}，磁盘 {n_disk}")
            lines.append("")
        if missing_chains:
            lines.append("### 缺少链文件")
            for n in missing_chains:
                lines.append(f"- {n}")
            lines.append("")
    else:
        lines.append("无。全部证据引用可解析、清单数量一致、16 条链齐全。")
        lines.append("")

    REPORT.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines[:8]))
    print("FAILED" if (broken or inv_bad or missing_chains) else "OK")
    return 0 if not (broken or inv_bad or missing_chains or file_index_bad) else 1


if __name__ == "__main__":
    raise SystemExit(main())
