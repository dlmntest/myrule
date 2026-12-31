#!/usr/bin/env python3
"""
Compile all custom / non-srs upstream rules into sing-box binary .srs files under srs/.
Works both locally (--sing-box /path/to/sing-box) and in GitHub Actions (sing-box in PATH).
"""
import argparse, json, os, re, shutil, subprocess, sys, tempfile, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT, "srs")

FLY = "https://raw.githubusercontent.com/hoobnn/fly-rule/release"
SKK = "https://ruleset.skk.moe/sing-box"

# 1) Local classical files in this repo
LOCAL_CLASSICAL = {
    "mydirect": os.path.join(ROOT, "Direct.txt"),
    "proxylite": os.path.join(ROOT, "customproxy.txt"),
}

# 2) Remote YAML/list rules needing conversion to sing-box source JSON before compiling
REMOTE_CONVERT = {
    "apple_push":    (f"{FLY}/custom/mihomo/apple-push-domain.yaml", "domain"),
    "apple_push_ip": (f"{FLY}/custom/mihomo/apple-push-ip.yaml", "ipcidr"),
    "fakeip_bypass": (f"{FLY}/custom/mihomo/fakeip-bypass-domain.yaml", "domain"),
    "direct":        (f"{FLY}/aethersailor/rule-mihomo/Custom_Direct_Domain.yaml", "domain"),
}

# 3) Remote sing-box source JSON rules compiled directly into binary .srs
REMOTE_JSON = {
    "reject_non_ip": f"{SKK}/non_ip/reject.json",
    "reject_ip":     f"{SKK}/ip/reject.json",
    "apple_cdn":     f"{SKK}/domainset/apple_cdn.json",
    "apple_cn":      f"{SKK}/non_ip/apple_cn.json",
    "apple_service": f"{SKK}/non_ip/apple_services.json",
    "awavenue":      "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Singbox.json",
}


def fetch(url, timeout=45, retries=2):
    last = None
    for _ in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "sing-box-srs-builder/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read().decode("utf-8", "replace")
        except Exception as e:
            last = e
    raise last


def wild_to_regex(pat):
    return "^" + ".".join("[^.]+" if p == "*" else re.escape(p) for p in pat.split(".")) + "$"


def parse_payload(text):
    items = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s == "payload:":
            continue
        if s.startswith("- "):
            s = s[2:].strip()
        items.append(s.strip("'\""))
    return items


def domain_items_to_rules(items):
    dom, suf, rx = [], [], []
    for d in items:
        if d.startswith("+."):
            suf.append(d[2:])
        elif "*" in d:
            rx.append(wild_to_regex(d))
        elif d.startswith("."):
            suf.append(d)
        else:
            dom.append(d)
    rule = {}
    if dom:
        rule["domain"] = sorted(set(dom))
    if suf:
        rule["domain_suffix"] = sorted(set(suf))
    if rx:
        rule["domain_regex"] = sorted(set(rx))
    return [rule] if rule else []


def classical_to_rules(items):
    acc = {"domain": [], "domain_suffix": [], "domain_keyword": [], "domain_regex": [], "ip_cidr": []}
    for it in items:
        parts = [p.strip() for p in it.split(",")]
        if len(parts) < 2:
            continue
        t, v = parts[0].upper(), parts[1]
        key = {
            "DOMAIN": "domain",
            "DOMAIN-SUFFIX": "domain_suffix",
            "DOMAIN-KEYWORD": "domain_keyword",
            "DOMAIN-REGEX": "domain_regex",
            "IP-CIDR": "ip_cidr",
            "IP-CIDR6": "ip_cidr",
        }.get(t)
        if key:
            acc[key].append(v)
    dom_rule = {k: sorted(set(v)) for k, v in acc.items() if v and k != "ip_cidr"}
    rules = [dom_rule] if dom_rule else []
    if acc["ip_cidr"]:
        rules.append({"ip_cidr": sorted(set(acc["ip_cidr"]))})
    return rules


def compile_json(sing_box, src_obj, out_srs, tmpdir, tag):
    src_path = os.path.join(tmpdir, f"{tag}.json")
    with open(src_path, "w", encoding="utf-8") as f:
        json.dump(src_obj, f, ensure_ascii=False)
    r = subprocess.run([sing_box, "rule-set", "compile", src_path, "-o", out_srs], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"compile {tag} failed:\n{r.stderr}")
    sz = os.path.getsize(out_srs)
    print(f"  OK {tag:<15} -> srs/{tag}.srs ({sz} B)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sing-box", default=shutil.which("sing-box") or "sing-box")
    args = ap.parse_args()

    os.makedirs(OUT_DIR, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        for tag, path in LOCAL_CLASSICAL.items():
            items = parse_payload(open(path, encoding="utf-8").read())
            obj = {"version": 3, "rules": classical_to_rules(items)}
            compile_json(args.sing_box, obj, os.path.join(OUT_DIR, f"{tag}.srs"), td, tag)

        for tag, (url, kind) in REMOTE_CONVERT.items():
            items = parse_payload(fetch(url))
            rules = domain_items_to_rules(items) if kind == "domain" else [{"ip_cidr": sorted(set(items))}]
            obj = {"version": 3, "rules": rules}
            compile_json(args.sing_box, obj, os.path.join(OUT_DIR, f"{tag}.srs"), td, tag)

        for tag, url in REMOTE_JSON.items():
            obj = json.loads(fetch(url))
            compile_json(args.sing_box, obj, os.path.join(OUT_DIR, f"{tag}.srs"), td, tag)


if __name__ == "__main__":
    main()
