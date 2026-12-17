#!/usr/bin/env python3
"""Build local Mihomo rule providers from the upstream Incy whitelist."""
import argparse
import ipaddress
import json
import re
import urllib.request
from functools import lru_cache
from pathlib import Path

BASE = "https://raw.githubusercontent.com/GrimbirdUsers/ru-routing-dat/"
API = "https://api.github.com/repos/GrimbirdUsers/ru-routing-dat/commits/main"

def download(url):
    req = urllib.request.Request(url, headers={"User-Agent": "giran-routing"})
    with urllib.request.urlopen(req, timeout=60) as response:
        return response.read().decode("utf-8")

def build(output, public_base):
    revision = json.loads(download(API))["sha"]
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("Invalid upstream revision")
    @lru_cache(None)
    def get(path):
        return download(BASE + revision + "/" + path)
    profile = json.loads(get("INCY/WHITELIST.JSON"))
    if profile["GlobalProxy"] != "true" or any(profile[k] for k in ("ProxySites", "ProxyIp", "BlockSites", "BlockIp")):
        raise ValueError("Upstream policy changed; review required")
    def category(value, prefix):
        if not value.startswith(prefix + ":"):
            raise ValueError(value)
        name = value.split(":", 1)[1]
        if not re.fullmatch(r"[a-z0-9_-]+", name):
            raise ValueError(value)
        return name
    def domains(name, stack=()):
        if name in stack:
            raise ValueError("Cyclic include: " + name)
        for raw in get("data-geosite/" + name).splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if len(line.split()) != 1:
                raise ValueError("Unsupported attributes: " + line)
            kind, sep, value = line.partition(":")
            if not sep:
                kind, value = "domain", line
            if kind == "include":
                yield from domains(category("geosite:" + value, "geosite"), stack + (name,))
            else:
                types = {"domain": "DOMAIN-SUFFIX", "full": "DOMAIN", "keyword": "DOMAIN-KEYWORD", "plain": "DOMAIN-KEYWORD", "regexp": "DOMAIN-REGEX"}
                # RE2 accepts \x2c inside character classes, but not as a
                # quantifier separator. Expand the known upstream quantifier
                # into equivalent nested optional repetitions without commas.
                if kind == "regexp" and value == r"^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$":
                    value = "^[a-z](" + "[a-z0-9-]?" * 61 + "[a-z0-9])?$"
                if kind not in types or not value or "," in value:
                    raise ValueError("Unsupported domain rule: " + line)
                yield types[kind] + "," + value
    domain_rules = sorted({r for c in profile["DirectSites"] for r in domains(category(c, "geosite"))})
    # Use upstream Apple categories, but restrict additions to service-owned
    # suffixes; the broad upstream Apple list also contains legacy retail domains.
    apple_suffixes = ("apple.com", "icloud.com", "icloud-content.com", "apple-cloudkit.com", "apple-dns.net", "cdn-apple.com", "mzstatic.com", "applemusic.com", "me.com", "itunes.com", "apple-mapkit.com")
    apple_rules = set()
    for name in ("apple", "icloud", "apple-update", "apple-pki"):
        for rule in domains(name):
            kind, value = rule.split(",", 1)
            if kind in ("DOMAIN", "DOMAIN-SUFFIX") and any(value == d or value.endswith("." + d) for d in apple_suffixes):
                apple_rules.add(rule)
    if not apple_rules:
        raise ValueError("Empty Apple service rules")
    domain_rules = sorted(set(domain_rules) | apple_rules)
    networks = set()
    for c in profile["DirectIp"]:
        for raw in get("data-geoip/" + category(c, "geoip") + ".txt").splitlines():
            line = raw.split("#", 1)[0].strip()
            if line:
                networks.add(ipaddress.ip_network(line, strict=True))
    ip_rules = [str(n) for n in sorted(networks, key=lambda n: (n.version, int(n.network_address), n.prefixlen))]
    if not domain_rules or not ip_rules:
        raise ValueError("Empty upstream rules")
    base = public_base.rstrip("/")
    if not base.startswith("https://") or any(c.isspace() for c in base):
        raise ValueError("Expected HTTPS base URL")
    # Use block YAML for rule providers; Mihomo may parse payloads line by line.
    local_dns = "https://common.dot.dns.yandex.net/dns-query#DIRECT"
    dns_policy = {"+." + d: [local_dns] for d in (
        "ru", "su", "xn--p1ai", "apple.com", "icloud.com",
        "icloud-content.com", "mzstatic.com", "lan", "local"
    )}
    dns_policy["rule-set:grimbird-domains"] = [local_dns]
    config = {
        "dns": {
            "enable": True,
            "ipv6": False,
            "prefer-h3": False,
            "use-hosts": True,
            "use-system-hosts": True,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter-mode": "blacklist",
            "fake-ip-filter": ["+.lan", "+.local", "+.home.arpa", "localhost"],
            "respect-rules": False,
            "default-nameserver": ["77.88.8.8", "77.88.8.1"],
            "nameserver": ["https://8.8.8.8/dns-query#PROXY", "https://8.8.4.4/dns-query#PROXY"],
            "proxy-server-nameserver": [local_dns],
            "direct-nameserver": [local_dns],
            "nameserver-policy": dns_policy,
        },
        "rule-providers": {
            "grimbird-domains": {"type": "http", "behavior": "classical", "format": "yaml", "url": base + "/direct-domains.yaml", "path": "./ruleset/grimbird-domains.yaml", "interval": 3600, "proxy": "DIRECT"},
            "grimbird-ip": {"type": "http", "behavior": "ipcidr", "format": "yaml", "url": base + "/direct-ip.yaml", "path": "./ruleset/grimbird-ip.yaml", "interval": 3600, "proxy": "DIRECT"},
        },
        "rules": [
            "DOMAIN-SUFFIX,ru,DIRECT",
            "DOMAIN-SUFFIX,su,DIRECT",
            "DOMAIN-SUFFIX,xn--p1ai,DIRECT",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "DOMAIN-SUFFIX,push.apple.com,DIRECT",
            "DOMAIN-SUFFIX,icloud.com,DIRECT",
            "DOMAIN-SUFFIX,icloud-content.com,DIRECT",
            "DOMAIN-SUFFIX,apple.com,DIRECT",
            "DOMAIN-SUFFIX,mzstatic.com,DIRECT",
            "RULE-SET,grimbird-domains,DIRECT",
            "RULE-SET,grimbird-ip,DIRECT",
            "MATCH,PROXY"
        ]
    }
    output.mkdir(parents=True, exist_ok=True)
    for name, data in {"direct-domains.yaml": {"payload": domain_rules}, "direct-ip.yaml": {"payload": ip_rules}, "routing.yaml": config, "revision.json": {"upstream": revision, "domains": len(domain_rules), "networks": len(ip_rules), "apple_rules": len(apple_rules)}}.items():
        target = output / name
        tmp = target.with_suffix(target.suffix + ".tmp")
        if "payload" in data:
            content = "payload:\n" + "".join("  - '" + rule.replace("'", "''") + "'\n" for rule in data["payload"])
        else:
            content = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
        tmp.write_text(content, encoding="utf-8")
        tmp.replace(target)
    print(revision, len(domain_rules), len(ip_rules))

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--public-base", required=True)
    args = parser.parse_args()
    build(args.output, args.public_base)
