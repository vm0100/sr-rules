from pathlib import Path
from urllib.request import Request, urlopen

ROOT_DIR = Path(__file__).resolve().parent
TEMPLATE_PATH = ROOT_DIR / "templates" / "base.conf"
DIST_DIR = ROOT_DIR / "dist"
UPSTREAM_BASE = "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/ruleset"
USER_AGENT = "shadowrocket-rules-builder/1.0"

DOMAIN_RULE_TYPES = frozenset({"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"})
IP_RULE_TYPES = frozenset({"IP-CIDR", "IP-CIDR6"})

UPSTREAM_FILES = (
    "private.txt",
    "gfw.txt",
    "greatfire.txt",
    "telegramcidr.txt",
    "cncidr.txt",
)


def fetch_ruleset(filename: str) -> list[str]:
    url = f"{UPSTREAM_BASE}/{filename}"
    request = Request(url, headers={"User-Agent": USER_AGENT})
    with urlopen(request, timeout=30) as response:
        content = response.read().decode("utf-8")
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    if not lines:
        raise ValueError(f"Empty ruleset downloaded from {url}")
    return lines


def attach_policy(lines: list[str], policy: str) -> list[str]:
    formatted: list[str] = []
    for raw_line in lines:
        parts = raw_line.split(",")
        if len(parts) != 2:
            raise ValueError(f"Unexpected rule format: {raw_line}")
        rule_type, rule_value = parts
        if rule_type in DOMAIN_RULE_TYPES:
            formatted.append(f"{rule_type},{rule_value},{policy}")
        elif rule_type in IP_RULE_TYPES:
            # IP rules need no-resolve so Shadowrocket skips unnecessary DNS lookup.
            formatted.append(f"{rule_type},{rule_value},{policy},no-resolve")
        else:
            raise ValueError(f"Unsupported rule type: {rule_type}")
    return formatted


def deduplicate_lines(lines: list[str]) -> list[str]:
    return list(dict.fromkeys(lines))


def write_profile(output_path: Path, base_template: str, rules: list[str], tail_rules: list[str]) -> None:
    merged_rules = deduplicate_lines([*rules, *tail_rules])
    content = f"{base_template.rstrip()}\n" + "\n".join(merged_rules) + "\n"
    output_path.write_text(content, encoding="utf-8")
    print(f"Wrote {output_path.name}: {len(merged_rules)} rules")


def build_profiles() -> None:
    base_template = TEMPLATE_PATH.read_text(encoding="utf-8")
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    raw_sets = {name: fetch_ruleset(name) for name in UPSTREAM_FILES}

    private_rules = attach_policy(raw_sets["private.txt"], "DIRECT")
    gfw_rules = attach_policy(raw_sets["gfw.txt"], "PROXY")
    greatfire_rules = attach_policy(raw_sets["greatfire.txt"], "PROXY")
    telegram_rules = attach_policy(raw_sets["telegramcidr.txt"], "PROXY")
    cncidr_rules = attach_policy(raw_sets["cncidr.txt"], "DIRECT")

    gfw_profile_rules = [*private_rules, *gfw_rules, *greatfire_rules, *telegram_rules]
    write_profile(
        DIST_DIR / "gfw.conf",
        base_template,
        gfw_profile_rules,
        ["FINAL,DIRECT"],
    )

    whitelist_profile_rules = [
        *private_rules,
        *gfw_rules,
        *greatfire_rules,
        *telegram_rules,
        *cncidr_rules,
    ]
    write_profile(
        DIST_DIR / "whitelist.conf",
        base_template,
        whitelist_profile_rules,
        ["GEOIP,CN,DIRECT", "FINAL,PROXY"],
    )


if __name__ == "__main__":
    build_profiles()
