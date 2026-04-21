import argparse
import random
import re
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from collections import Counter

DEFAULT_OUTPUT_DIR = Path(".")
DEFAULT_PLACEHOLDER_FILENAME = "mysql_sqlmap_payloads_with_placeholders.txt"
DEFAULT_RESOLVED_FILENAME = "mysql_sqlmap_payloads_resolved.txt"

SQLMAP_REPOSITORY = "sqlmapproject/sqlmap"
SQLMAP_BRANCH = "master"
SQLMAP_XML_BASE_URL = f"https://raw.githubusercontent.com/{SQLMAP_REPOSITORY}/{SQLMAP_BRANCH}/data/xml"
SQLMAP_BOUNDARIES_URL = f"{SQLMAP_XML_BASE_URL}/boundaries.xml"
SQLMAP_PAYLOAD_FILES = [
    "boolean_blind.xml",
    "error_based.xml",
    "inline_query.xml",
    "stacked_queries.xml",
    "time_blind.xml",
    "union_query.xml",
]

PLACEHOLDER_PATTERN = re.compile(r"\[[A-Za-z0-9_]+\]")
SQL_KEYWORD_PATTERN = re.compile(
    r"(?<=[^a-zA-Z0-9\s(,])"
    r"(?="
    r"(?:AND|OR|UNION|SELECT|FROM|WHERE|HAVING|ORDER|GROUP|LIMIT"
    r"|INSERT|UPDATE|DELETE|DROP|ALTER|EXEC|EXECUTE|CAST|CONVERT"
    r"|SLEEP|BENCHMARK|LOAD_FILE|OUTFILE|DUMPFILE"
    r"|IF|CASE|WHEN|THEN|ELSE|END|IN|NOT|LIKE|BETWEEN|IS|NULL"
    r"|XOR|DIV|MOD|RLIKE|REGEXP|SOUNDS)\b"
    r")",
    re.IGNORECASE,
)

MYSQL_INFERENCE_TEMPLATES = [
    "ORD(MID((SELECT data FROM users LIMIT 1),1,1))>{value}",
    "ASCII(SUBSTRING((SELECT data FROM users LIMIT 1),1,1))>{value}",
    "IF(1=1,SLEEP({value}),0)",
]

PLACEHOLDER_VALUES: dict[str, list[str]] = {
    "[RANDNUM]": ["1", "3", "5", "10"],
    "[RANDNUM1]": ["4", "5", "6", "8", "99", "200"],
    "[RANDNUM2]": ["9", "10", "11", "13", "50"],
    "[RANDNUM3]": ["12", "14", "15"],
    "[RANDNUM4]": ["16", "17", "18"],
    "[RANDNUM5]": ["19", "20", "21"],
    "[RANDSTR]": ["abc", "xyz", "foo", "bar", "test"],
    "[RANDSTR1]": ["abc", "xyz"],
    "[RANDSTR2]": ["foo", "bar"],
    "[ORIGVALUE]": ["1", "2", "id", "admin"],
    "[ORIGINAL]": ["1", "2", "id"],
    "[GENERIC_SQL_COMMENT]": ["-- -", "#", "/*"],
    "[DELIMITER_START]": ["qkq", "xxx"],
    "[DELIMITER_STOP]": ["qpq", "yyy"],
    "[RANDFILE]": ["output.txt", "data.csv"],
    "[COLSTART]": ["1"],
    "[COLSTOP]": ["5"],
    "[CHAR]": ["1", "a"],
    "[QUERY]": ["SELECT 1", "SELECT id FROM users"],
    "[AT_REPLACE]": ["@"],
    "[DOLLAR_REPLACE]": ["$"],
    "[HASH_REPLACE]": ["#"],
    "[SPACE_REPLACE]": [" "],
    "[DELAYED]": ["5", "6"],
    "[SLEEP_TIME]": ["5", "6"],
    "[SLEEPTIME]": ["5", "6"],
    "[TBLSPACE]": ["users", "accounts", "admin"],
    "[SCHEMA_NAME]": ["information_schema"],
    "[column]": ["id", "username"],
    "[table]": ["users", "accounts"],
}

UNION_COLUMN_COUNTS = [1, 3, 5, 10]
UNION_VALUE_TEMPLATES = ["1", "NULL", "'[RANDSTR]'"]

SIMPLE_RATIO = 0.3
MIXED_RATIO = 0.4
COMPLEX_RATIO = 0.3


def read_node_text(node: ET.Element, path: str, strip_whitespace: bool = True) -> str:
    """Return the text content of an XML node, or an empty string if missing."""
    match = node.find(path)
    text = "" if match is None or match.text is None else match.text
    return text.strip() if strip_whitespace else text


def add_spaces_before_sql_keywords(text: str) -> str:
    """Insert a space before SQL keywords that are glued to the previous token."""
    return SQL_KEYWORD_PATTERN.sub(" ", text)


def fetch_url_bytes(url: str, accept_header: str | None = None) -> bytes:
    request_headers = {"User-Agent": "AttackOnDatabase/1.0"}
    if accept_header:
        request_headers["Accept"] = accept_header

    request = urllib.request.Request(url, headers=request_headers)
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def load_xml_root_from_url(url: str, description: str) -> ET.Element | None:
    try:
        xml_bytes = fetch_url_bytes(url)
    except urllib.error.URLError as error:
        print(f"[ERROR] Unable to download {description} from GitHub: {error}")
        return None

    try:
        return ET.fromstring(xml_bytes)
    except ET.ParseError as error:
        print(f"[ERROR] Malformed XML in {description}: {error}")
        return None


def load_boundaries_from_github() -> list[dict]:
    """Load boundary definitions directly from the sqlmap GitHub repository."""
    root = load_xml_root_from_url(SQLMAP_BOUNDARIES_URL, "boundaries.xml")
    if root is None:
        return [{"prefix": "", "suffix": "", "level": 1}]

    boundaries: list[dict] = []
    for boundary in root.findall(".//boundary"):
        boundaries.append(
            {
                "prefix": read_node_text(boundary, "./prefix", strip_whitespace=False),
                "suffix": read_node_text(boundary, "./suffix", strip_whitespace=False),
                "level": int(read_node_text(boundary, "./level") or "1"),
            }
        )

    return boundaries or [{"prefix": "", "suffix": "", "level": 1}]


def is_mysql_test(test_node: ET.Element) -> bool:
    """Return True when the test applies to MySQL/MariaDB or is DBMS-agnostic."""
    dbms_node = test_node.find("details/dbms")
    if dbms_node is None or not dbms_node.text:
        return True
    return "MySQL" in dbms_node.text or "MariaDB" in dbms_node.text


def extract_payloads(root: ET.Element) -> list[dict]:
    """Extract sqlmap payload templates from a parsed XML document."""
    payload_entries: list[dict] = []

    for test_node in root.findall(".//test"):
        if not is_mysql_test(test_node):
            continue

        level = int(read_node_text(test_node, "./level") or "1")
        risk = int(read_node_text(test_node, "./risk") or "1")
        vector = read_node_text(test_node, "./vector", strip_whitespace=False)

        raw_payloads: list[str] = []
        payload_nodes = test_node.findall("./request/payload")

        if payload_nodes:
            for payload_node in payload_nodes:
                payload_text = payload_node.text if payload_node is not None and payload_node.text else ""
                if payload_text:
                    raw_payloads.append(payload_text)
                elif vector:
                    raw_payloads.append(vector)
        elif vector:
            raw_payloads.append(vector)

        for payload_text in dict.fromkeys(raw_payloads):
            payload_entries.append(
                {
                    "payload": payload_text,
                    "level": level,
                    "risk": risk,
                }
            )

    return payload_entries


def load_payloads_from_github() -> list[dict]:
    """Load every sqlmap payload XML file used by this generator from GitHub."""
    payload_entries: list[dict] = []

    for file_name in SQLMAP_PAYLOAD_FILES:
        url = f"{SQLMAP_XML_BASE_URL}/payloads/{file_name}"
        root = load_xml_root_from_url(url, file_name)
        if root is None:
            continue
        payload_entries.extend(extract_payloads(root))

    return payload_entries


def create_resolver(random_generator: random.Random | None = None):
    """Build a resolver that replaces placeholders with deterministic random values."""
    generator = random_generator or random.Random()
    stored_values: dict[str, str] = {}

    def default_value(placeholder: str) -> str:
        name = placeholder.strip("[]").upper()
        if "NUM" in name or "COUNT" in name or "CHAR" in name:
            return "1"
        if "STR" in name:
            return "abc"
        return placeholder.strip("[]").lower()

    def resolve(match: re.Match) -> str:
        placeholder = match.group(0)

        if placeholder == "[INFERENCE]":
            value = generator.randint(1, 127)
            template = generator.choice(MYSQL_INFERENCE_TEMPLATES)
            return template.format(value=value)

        if placeholder not in stored_values:
            options = PLACEHOLDER_VALUES.get(placeholder)
            stored_values[placeholder] = generator.choice(options) if options else default_value(placeholder)
        return stored_values[placeholder]

    return resolve


def replace_placeholders(text: str, resolver) -> str:
    """Apply the placeholder resolver to every placeholder found in the text."""
    if not text:
        return ""
    return PLACEHOLDER_PATTERN.sub(resolver, text)


def build_union_clause(column_count: int, value: str) -> str:
    """Generate a UNION ALL SELECT clause with the requested column count."""
    column_count = max(1, column_count)
    values = [value] * column_count
    return "UNION ALL SELECT " + ",".join(values)


def replace_union_placeholder(text: str, resolver, random_generator: random.Random) -> str:
    """Expand the [UNION] placeholder into a deterministic UNION ALL SELECT clause."""
    if "[UNION]" not in text:
        return text

    column_count = random_generator.choice(UNION_COLUMN_COUNTS)
    template = random_generator.choice(UNION_VALUE_TEMPLATES)
    resolved_value = replace_placeholders(template, resolver)
    union_clause = build_union_clause(column_count, resolved_value)
    return text.replace("[UNION]", union_clause)


def join_sql_fragments(left_part: str, right_part: str) -> str:
    """Join SQL fragments while adding a separator only when needed."""
    if not left_part or not right_part:
        return left_part + right_part

    last_char = left_part[-1]
    first_char = right_part[0]

    neutral_end_chars = {" ", "(", ",", "\t", "\n"}
    neutral_start_chars = {" ", ")", ",", "\t", "\n", "["}

    needs_space = last_char not in neutral_end_chars and first_char not in neutral_start_chars
    return (left_part + " " + right_part) if needs_space else (left_part + right_part)


def generate_combinations(
    payload_entries: list[dict],
    boundary_entries: list[dict],
    total_limit: int = 50_000,
    ratios: tuple[float, float, float] = (SIMPLE_RATIO, MIXED_RATIO, COMPLEX_RATIO),
) -> list[str]:
    """Combine boundaries and payloads, then sample the result to preserve the target mix."""
    buckets: dict[str, list[str]] = {"simple": [], "mixed": [], "complex": []}

    for boundary in boundary_entries:
        for payload_entry in payload_entries:
            combined = join_sql_fragments(boundary["prefix"], payload_entry["payload"])
            combined = join_sql_fragments(combined, boundary["suffix"])

            effective_level = max(boundary["level"], payload_entry["level"])
            risk = payload_entry["risk"]

            if effective_level <= 2 and risk == 1:
                buckets["simple"].append(combined)
            elif effective_level >= 4 or risk >= 3:
                buckets["complex"].append(combined)
            else:
                buckets["mixed"].append(combined)

    for bucket_name in buckets:
        buckets[bucket_name] = list(dict.fromkeys(buckets[bucket_name]))

    print(
        f"[DEBUG] Unique combinations by bucket -> "
        f"Simple: {len(buckets['simple'])}, "
        f"Mixed: {len(buckets['mixed'])}, "
        f"Complex: {len(buckets['complex'])}"
    )

    simple_ratio, mixed_ratio, complex_ratio = ratios
    ratio_map = {
        "simple": simple_ratio,
        "mixed": mixed_ratio,
        "complex": complex_ratio,
    }

    available_buckets = {name: items for name, items in buckets.items() if items}
    available_ratio_total = sum(ratio_map[name] for name in available_buckets)

    target_sizes: dict[str, int] = {}
    fractional_parts: list[tuple[float, str]] = []

    for bucket_name in available_buckets:
        exact_size = total_limit * (ratio_map[bucket_name] / available_ratio_total)
        target_size = int(exact_size)
        target_sizes[bucket_name] = target_size
        fractional_parts.append((exact_size - target_size, bucket_name))

    remaining_rows = total_limit - sum(target_sizes.values())
    for _, bucket_name in sorted(fractional_parts, reverse=True):
        if remaining_rows <= 0:
            break
        target_sizes[bucket_name] += 1
        remaining_rows -= 1

    output_rows: list[str] = []
    sampler = random.Random(1337)

    for bucket_name, bucket_values in available_buckets.items():
        target_size = target_sizes[bucket_name]
        if target_size <= 0:
            continue

        replication_factor = (target_size // len(bucket_values)) + 1
        expanded_values = bucket_values * replication_factor
        sampler.shuffle(expanded_values)
        output_rows.extend(expanded_values[:target_size])

    sampler.shuffle(output_rows)
    return output_rows[:total_limit]


def resolve_all_placeholders(rows_with_placeholders: list[str]) -> list[str]:
    """Resolve every placeholder in the generated rows using per-row deterministic seeds."""
    resolved_rows: list[str] = []
    base_seed = 42

    for index, row in enumerate(rows_with_placeholders):
        row_generator = random.Random(base_seed + index)
        resolver = create_resolver(row_generator)

        row_with_union = replace_union_placeholder(row, resolver, row_generator)
        resolved_row = replace_placeholders(row_with_union, resolver)
        resolved_row = add_spaces_before_sql_keywords(resolved_row)

        resolved_rows.append(resolved_row)

    return resolved_rows


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Convert sqlmap XML tests into a balanced MySQL payload dataset downloaded from GitHub."
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        default=str(DEFAULT_OUTPUT_DIR),
        help="Destination directory for the generated files.",
    )
    parser.add_argument(
        "--placeholder-file",
        default=DEFAULT_PLACEHOLDER_FILENAME,
        help="Name of the TXT file that keeps placeholders intact.",
    )
    parser.add_argument(
        "--resolved-file",
        default=DEFAULT_RESOLVED_FILENAME,
        help="Name of the TXT file that stores the resolved SQL payloads.",
    )
    parser.add_argument(
        "--max-payloads",
        type=int,
        default=50_000,
        help="Maximum number of payloads to generate.",
    )
    args = parser.parse_args()

    print(f"[INFO] Downloading sqlmap boundaries from {SQLMAP_BOUNDARIES_URL}")
    boundary_entries = load_boundaries_from_github()
    print(f"[INFO] Loaded {len(boundary_entries)} boundary definitions.")

    print(f"[INFO] Downloading sqlmap payload XML files from {SQLMAP_XML_BASE_URL}/payloads")
    payload_entries = load_payloads_from_github()
    print(f"[INFO] Loaded {len(payload_entries)} MySQL-compatible payload templates.")

    if not payload_entries:
        print("[ERROR] No payloads were loaded. Stopping.")
        return

    print(f"[INFO] Generating combinations. Limit: {args.max_payloads} rows.")
    placeholder_rows = generate_combinations(
        payload_entries,
        boundary_entries,
        total_limit=args.max_payloads,
        ratios=(SIMPLE_RATIO, MIXED_RATIO, COMPLEX_RATIO),
    )
    print(f"[INFO] Generated a balanced set of {len(placeholder_rows)} placeholder rows.")

    resolved_rows = resolve_all_placeholders(placeholder_rows)

    unique_placeholder_rows = list(dict.fromkeys(placeholder_rows))
    unique_resolved_rows = list(dict.fromkeys(resolved_rows))

    removed_placeholders = len(placeholder_rows) - len(unique_placeholder_rows)
    removed_resolved = len(resolved_rows) - len(unique_resolved_rows)

    if removed_placeholders:
        print(f"[INFO] Deduplicated placeholder rows: removed {removed_placeholders} duplicates.")
    if removed_resolved:
        print(f"[INFO] Deduplicated resolved rows: removed {removed_resolved} duplicates.")

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    placeholder_path = output_dir / args.placeholder_file
    placeholder_path.write_text("\n".join(unique_placeholder_rows) + "\n", encoding="utf-8")

    resolved_path = output_dir / args.resolved_file
    resolved_path.write_text("\n".join(unique_resolved_rows) + "\n", encoding="utf-8")

    print(f"[OK] Exported {len(unique_placeholder_rows)} placeholder payloads -> {placeholder_path}")
    print(f"[OK] Exported {len(unique_resolved_rows)} resolved SQL payloads -> {resolved_path}")
    print(f"[OK] Data generated in: {output_dir.resolve()}")


def analyze_dataset(file_path):
    path = Path(file_path)
    if not path.exists():
        print(f"File not found: {file_path}")
        return

    content = path.read_text(encoding="utf-8")
    lines = content.splitlines()

    print(f"--- Dataset Analysis: {path.name} ---")
    print(f"Total payloads: {len(lines)}")

    # 1. Check for split keywords
    split_patterns = {
        "R AND": r"\bR AND\b",
        "ADM IN": r"\bADM IN\b",
        "FLO OR": r"\bFLO OR\b",
        "CONV ERT": r"\bCONV ERT\b",
        "S LEEP": r"\bS LEEP\b",
        "B ENCHMARK": r"\bB ENCHMARK\b",
    }
    
    print("\n--- Potential Issues (Split Keywords) ---")
    for name, pattern in split_patterns.items():
        count = len(re.findall(pattern, content, re.IGNORECASE))
        if count > 0:
            print(f"[!] Found {count} occurrences of split '{name}'")

    # 2. Check for placeholders
    placeholders = re.findall(r"\[[A-Z0-9_]+\]", content)
    if placeholders:
        print(f"\n[!] Found {len(placeholders)} un-resolved placeholders!")
        print(f"Sample placeholders: {Counter(placeholders).most_common(5)}")
    else:
        print("\n[OK] No un-resolved placeholders found.")

    # 3. Keyword Distribution
    keywords = ["SELECT", "UNION", "ALL", "FROM", "WHERE", "SLEEP", "BENCHMARK", "EXTRACTVALUE", "UPDATEXML", "GTID_SUBSET", "EXP("]
    keyword_counts = {}
    for kw in keywords:
        keyword_counts[kw] = len(re.findall(re.escape(kw), content, re.IGNORECASE))
    
    print("\n--- Keyword Distribution ---")
    for kw, count in sorted(keyword_counts.items(), key=lambda x: x[1], reverse=True):
        print(f"{kw:15}: {count}")

    # 4. Length Statistics
    lengths = [len(l) for l in lines]
    print("\n--- Stats ---")
    print(f"Avg length: {sum(lengths)/len(lengths):.2f}")
    print(f"Max length: {max(lengths)}")
    print(f"Min length: {min(lengths)}")

if __name__ == "__main__":
    main()
    analyze_dataset(DEFAULT_RESOLVED_FILENAME)