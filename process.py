import base64
import hashlib
import json
import os
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests


# Supported Xray / sing-box subscription URI schemes.
VALID_SCHEMES = {
    "vless", "vmess", "trojan", "ss", "shadowsocks",
    "tuic", "hy2", "hysteria2", "hysteria",
}
REQUEST_TIMEOUT = 15
USER_AGENT = "JAVIDSUB-Subscription-Merger/2.0"

# ============ TCP Test config ============
TCP_TEST_ENABLED = True
TCP_TEST_TIMEOUT = 3            # seconds per attempt
TCP_TEST_WORKERS = 100          # concurrent connections
TCP_TEST_MAX_ADDRS = 2          # try up to 2 resolved addresses per host
TCP_TEST_MIN_LATENCY_DROP = 0   # ms; 0 = only drop timeouts. e.g. 2000 = drop >2s

# ============ Aggressive dedup ============
AGGRESSIVE_DEDUP = True         # collapse same-(scheme, host, port, auth) — keep fastest

# ============ Fingerprint normalization ============
COSMETIC_QUERY_PARAMS = {
    "remarks", "remark", "name", "ps", "emoji", "flag",
    "tag", "title", "label", "comment", "servername",
}
BOOLEAN_QUERY_PARAMS = {
    "tls", "allowinsecure", "insecure", "skip-cert-verify",
    "udp", "tfo", "reality", "fast-open",
}
HOST_LIKE_PARAMS = {"sni", "host", "peer", "server"}
SCHEME_ALIASES = {"shadowsocks": "ss", "hysteria2": "hy2"}


def _normalize_scheme(scheme: str) -> str:
    s = scheme.lower()
    return SCHEME_ALIASES.get(s, s)


def decode_base64_text(value: str):
    """Decode standard or URL-safe Base64; return None when input is not Base64."""
    candidate = re.sub(r"\s+", "", value)
    if not candidate or re.search(r"[^A-Za-z0-9_+/=-]", candidate):
        return None
    candidate += "=" * (-len(candidate) % 4)
    try:
        raw = base64.b64decode(
            candidate.encode("ascii"), altchars=b"-_", validate=True
        )
        decoded = raw.decode("utf-8-sig").strip()
        if decoded and (
            re.search(r"(?im)^(?:[a-z][a-z0-9+.-]*://)", decoded)
            or decoded.startswith("{")
        ):
            return decoded
    except (ValueError, UnicodeError):
        return None
    return None


def decode_subscription(text: str) -> str:
    text = text.lstrip("\ufeff").strip()
    if not text:
        return ""
    if re.search(r"(?im)^[a-z][a-z0-9+.-]*://", text):
        return text
    decoded = decode_base64_text(text)
    if decoded:
        nested = decode_base64_text(decoded)
        return nested if nested else decoded
    return text


def clean_host(host: str) -> str:
    return host.strip().strip("[]").rstrip(".").lower()


def parse_port(value):
    try:
        port = int(value)
        return port if 1 <= port <= 65535 else None
    except (TypeError, ValueError):
        return None


def parse_ss_host_port(config: str):
    """Handle SIP002 and legacy Base64 Shadowsocks links."""
    try:
        body = config.split("://", 1)[1].split("#", 1)[0]
        body = body.split("?", 1)[0]
        if "@" in body:
            host_port = body.rsplit("@", 1)[1]
        else:
            # Legacy SS: base64(method:password@host:port)
            decoded = decode_ss_credentials(body)
            if "@" not in decoded:
                return None
            host_port = decoded.rsplit("@", 1)[1]

        parsed = urlsplit("//" + host_port)
        host = clean_host(parsed.hostname or "")
        port = parse_port(parsed.port)
        return (host, port) if host and port else None
    except (ValueError, IndexError):
        return None


def parse_vmess(config: str):
    try:
        payload = decode_base64_text(config[len("vmess://"):])
        if not payload:
            return None
        data = json.loads(payload)
        host = clean_host(str(data.get("add", "")))
        port = parse_port(data.get("port"))
        user_id = str(data.get("id", "")).strip()
        if not host or not port or not user_id:
            return None
        return data
    except (ValueError, TypeError, json.JSONDecodeError):
        return None


def extract_host_port(config: str):
    config = config.strip()
    scheme = _normalize_scheme(config.split("://", 1)[0]) if "://" in config else ""
    if scheme not in {_normalize_scheme(s) for s in VALID_SCHEMES}:
        return None

    if scheme == "vmess":
        data = parse_vmess(config)
        if not data:
            return None
        return clean_host(str(data.get("add", ""))), parse_port(data.get("port"))

    if scheme == "ss":
        return parse_ss_host_port(config)

    try:
        parsed = urlsplit(config)
        host = clean_host(parsed.hostname or "")
        port = parse_port(parsed.port)
        if not host or not port:
            return None

        if scheme in {"vless", "trojan", "tuic"}:
            if not (parsed.username or parsed.password):
                return None
        elif scheme in {"hy2", "hysteria"}:
            if not (parsed.username or parsed.password or parsed.query):
                return None

        return host, port
    except ValueError:
        return None


def is_valid_config(line: str) -> bool:
    line = line.strip()
    if not line or "://" not in line:
        return False
    scheme = _normalize_scheme(line.split("://", 1)[0])
    return scheme in {_normalize_scheme(s) for s in VALID_SCHEMES} and extract_host_port(line) is not None


def decode_ss_credentials(userinfo: str) -> str:
    value = userinfo.strip()
    if not value:
        return ""
    padded = value + "=" * (-len(value) % 4)
    try:
        raw = base64.b64decode(
            padded.encode("ascii"), altchars=b"-_", validate=True
        )
        decoded = raw.decode("utf-8").strip()
        if ":" in decoded:
            return decoded
    except (ValueError, UnicodeError):
        pass
    return value


def _normalize_query(query_string: str) -> str:
    """Filter cosmetic params, normalize booleans/hosts, sort."""
    pairs = []
    for k, v in parse_qsl(query_string, keep_blank_values=True):
        key = k.lower().strip()
        if key in COSMETIC_QUERY_PARAMS:
            continue
        value = v.strip()
        if key in BOOLEAN_QUERY_PARAMS:
            lv = value.lower()
            if lv in {"", "1", "true", "yes", "on"}:
                value = "true"
            elif lv in {"0", "false", "no", "off"}:
                value = "false"
        if key in HOST_LIKE_PARAMS and value:
            value = clean_host(value)
        pairs.append((key, value))
    pairs.sort()
    return urlencode(pairs)


def fingerprint(config: str) -> str:
    """
    Strict semantic fingerprint.
    Ignores cosmetic params (remark/name/flag/...), normalizes booleans/hosts,
    sorts query parameters. Two configs that differ only cosmetically collide.
    """
    config = config.strip()
    scheme = _normalize_scheme(config.split("://", 1)[0])

    if scheme == "vmess":
        data = parse_vmess(config)
        if data is not None:
            normalized = {}
            for key, value in data.items():
                k = str(key).lower()
                if k in COSMETIC_QUERY_PARAMS:
                    continue
                normalized[k] = value
            normalized["add"] = clean_host(str(data.get("add", "")))
            normalized["port"] = parse_port(data.get("port"))
            if "id" in normalized:
                normalized["id"] = str(normalized["id"]).lower()
            for field in ("host", "sni", "servername"):
                if field in normalized and normalized[field]:
                    normalized[field] = clean_host(str(normalized[field]))
            canonical = "vmess|" + json.dumps(
                normalized, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False,
            )
            return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    if scheme == "ss":
        try:
            parsed = urlsplit(config)
            host = clean_host(parsed.hostname or "")
            port = parse_port(parsed.port)
            if host and port:
                credentials = decode_ss_credentials(parsed.username or "")
                if not credentials and parsed.password:
                    credentials = decode_ss_credentials(parsed.password)
                if not credentials:
                    body = config.split("://", 1)[1].split("#", 1)[0]
                    body = body.split("?", 1)[0]
                    decoded = decode_ss_credentials(body)
                    if "@" in decoded:
                        credentials = decoded.rsplit("@", 1)[0]
                query = _normalize_query(parsed.query)
                canonical = "|".join(["ss", host, str(port), credentials, query])
                return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        except ValueError:
            pass

    try:
        parsed = urlsplit(config)
        host = clean_host(parsed.hostname or "")
        port = parsed.port or ""
        username = parsed.username or ""
        password = parsed.password or ""
        if scheme == "vless":
            username = username.lower()
        query = _normalize_query(parsed.query)
        path = parsed.path.rstrip("/") or parsed.path
        canonical = urlunsplit((
            scheme,
            f"{username}:{password}@{host}:{port}" if username or password
            else f"{host}:{port}",
            path,
            query,
            "",
        ))
    except ValueError:
        canonical = config.strip()
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def server_key(config: str):
    """
    Aggressive dedup key: (normalized_scheme, host, port, auth).
    Two configs on the same server with the same credentials collapse to one,
    regardless of path / SNI / extra params.
    """
    hp = extract_host_port(config)
    if not hp:
        return None
    host, port = hp
    scheme = _normalize_scheme(config.split("://", 1)[0])
    auth = ""
    if scheme == "vmess":
        data = parse_vmess(config)
        if not data:
            return None
        auth = str(data.get("id", "")).lower()
    elif scheme == "ss":
        try:
            parsed = urlsplit(config)
            creds = decode_ss_credentials(parsed.username or "")
            if not creds and parsed.password:
                creds = decode_ss_credentials(parsed.password)
            if not creds:
                body = config.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
                if "@" in body:
                    creds = decode_ss_credentials(body.rsplit("@", 1)[0])
            auth = creds
        except ValueError:
            pass
    else:
        try:
            parsed = urlsplit(config)
            auth = (parsed.username or "").lower() + "|" + (parsed.password or "")
        except ValueError:
            pass
    return (scheme, host, port, auth)


# ============ TCP Test ============
def tcp_test(host: str, port: int, timeout: float = TCP_TEST_TIMEOUT):
    """
    Test TCP connectivity. Returns latency in ms (float) or None on failure.
    Uses getaddrinfo to support IPv4 + IPv6 and caps attempts to TCP_TEST_MAX_ADDRS.
    """
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return None
    if not infos:
        return None

    for family, socktype, proto, _canon, sockaddr in infos[:TCP_TEST_MAX_ADDRS]:
        sock = None
        try:
            start = time.perf_counter()
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(timeout)
            sock.connect(sockaddr)
            elapsed = (time.perf_counter() - start) * 1000
            return elapsed
        except (socket.timeout, socket.error, OSError):
            continue
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
    return None


def run_tcp_tests(candidates: list) -> None:
    """Mutates each candidate dict, adding 'latency' (float ms or None)."""
    total = len(candidates)
    if total == 0:
        return

    completed = 0
    alive_so_far = 0
    with ThreadPoolExecutor(max_workers=TCP_TEST_WORKERS) as ex:
        future_map = {
            ex.submit(tcp_test, c["host"], c["port"]): c
            for c in candidates
        }
        for future in as_completed(future_map):
            c = future_map[future]
            try:
                latency = future.result()
            except Exception:
                latency = None
            c["latency"] = latency
            if latency is not None:
                alive_so_far += 1
            completed += 1
            if completed % 500 == 0 or completed == total:
                print(f"    TCP test: {completed}/{total} | alive: {alive_so_far}")


# ============ IO ============
def get_subscription_urls():
    raw = os.getenv("MY_SUBS_LIST", "").strip()
    if not raw:
        for filename in ("MY_SUBS_LIST", "MY_SUBS_LIST.txt"):
            if os.path.exists(filename):
                with open(filename, "r", encoding="utf-8") as f:
                    raw = f.read()
                print(f"INFO: خواندن لینک‌ها از فایل محلی '{filename}'")
                break
    return [
        item.strip().strip('"').strip("'")
        for item in re.split(r"[\r\n,;]+", raw)
        if item.strip()
    ]


def fetch_subscription(session: requests.Session, url: str):
    response = session.get(
        url,
        timeout=REQUEST_TIMEOUT,
        headers={"User-Agent": USER_AGENT},
    )
    response.raise_for_status()
    return decode_subscription(response.text)


def decode_line_to_configs(line: str) -> list:
    line = line.strip()
    if not line:
        return []
    if is_valid_config(line):
        return [line]
    decoded = decode_base64_text(line)
    if decoded:
        result = []
        for sub_line in decoded.splitlines():
            sub_line = sub_line.strip()
            if is_valid_config(sub_line):
                result.append(sub_line)
        return result
    return []


# ============ Main pipeline ============
def fetch_and_process_subs():
    urls = get_subscription_urls()
    if not urls:
        print("ERROR: MY_SUBS_LIST خالی است؛ هیچ لینکی برای دریافت وجود ندارد.")
        raise SystemExit(1)

    print(f"تعداد منابع ورودی: {len(urls)}")
    session = requests.Session()
    seen_fingerprints = set()
    candidates = []
    totals = {
        "downloaded_lines": 0,
        "valid_configs": 0,
        "semantic_duplicates": 0,
        "invalid_lines": 0,
        "fetch_errors": 0,
    }

    # --- 1) Fetch + decode + semantic dedup ---
    for index, url in enumerate(urls, 1):
        stats = {"lines": 0, "valid": 0, "added": 0, "duplicates": 0, "invalid": 0}
        try:
            content = fetch_subscription(session, url)
            raw_lines = [line.strip() for line in content.splitlines() if line.strip()]
            stats["lines"] = len(raw_lines)
            totals["downloaded_lines"] += stats["lines"]

            for raw_line in raw_lines:
                configs_from_line = decode_line_to_configs(raw_line)
                if not configs_from_line:
                    stats["invalid"] += 1
                    totals["invalid_lines"] += 1
                    continue
                for config in configs_from_line:
                    stats["valid"] += 1
                    totals["valid_configs"] += 1
                    fp = fingerprint(config)
                    if fp in seen_fingerprints:
                        stats["duplicates"] += 1
                        totals["semantic_duplicates"] += 1
                        continue
                    seen_fingerprints.add(fp)
                    hp = extract_host_port(config)
                    if not hp:
                        stats["invalid"] += 1
                        totals["invalid_lines"] += 1
                        continue
                    host, port = hp
                    candidates.append({
                        "config": config,
                        "host": host,
                        "port": port,
                        "source_index": index,
                        "latency": None,
                    })
                    stats["added"] += 1

            print(
                f"[{index}/{len(urls)}] OK | "
                f"خطوط: {stats['lines']} | معتبر: {stats['valid']} | "
                f"افزوده‌شده: {stats['added']} | تکراری: {stats['duplicates']} | "
                f"نامعتبر: {stats['invalid']} | منبع: {url[:60]}"
            )
        except requests.RequestException as exc:
            totals["fetch_errors"] += 1
            print(f"[{index}/{len(urls)}] ERROR | دریافت ناموفق: {url[:60]} | {exc}")
        except Exception as exc:
            totals["fetch_errors"] += 1
            print(f"[{index}/{len(urls)}] ERROR | پردازش ناموفق: {url[:60]} | {exc}")

    print(f"\n>>> {len(candidates)} کانفیگ یکتا آماده تست TCP...")
    if not candidates:
        print("ERROR: هیچ کانفیگ معتبری یافت نشد.")
        raise SystemExit(1)

    # --- 2) TCP test ---
    if TCP_TEST_ENABLED:
        print(f">>> شروع TCP test (timeout={TCP_TEST_TIMEOUT}s, workers={TCP_TEST_WORKERS})")
        t0 = time.perf_counter()
        run_tcp_tests(candidates)
        elapsed = time.perf_counter() - t0
        alive = [c for c in candidates if c["latency"] is not None]
        if TCP_TEST_MIN_LATENCY_DROP > 0:
            before = len(alive)
            alive = [c for c in alive if c["latency"] <= TCP_TEST_MIN_LATENCY_DROP]
            print(f">>> drop >{TCP_TEST_MIN_LATENCY_DROP}ms: {before} → {len(alive)}")
        print(f">>> TCP test کامل شد در {elapsed:.1f}s | زنده: {len(alive)}/{len(candidates)}")
    else:
        print(">>> TCP test غیرفعال است (همه کانفیگ‌ها نگه داشته می‌شوند)")
        alive = candidates

    if not alive:
        print("ERROR: هیچ کانفیگ زنده‌ای باقی نماند.")
        raise SystemExit(1)

    # --- 3) Aggressive dedup ---
    if AGGRESSIVE_DEDUP:
        print(">>> Dedup سختگیرانه بر اساس (scheme, host, port, auth)...")
        before = len(alive)
        by_key = {}
        for c in alive:
            key = server_key(c["config"])
            if key is None:
                by_key[("__raw__", c["config"])] = c
                continue
            if key not in by_key or c["latency"] < by_key[key]["latency"]:
                by_key[key] = c
        alive = list(by_key.values())
        print(f">>> از {before} به {len(alive)} کانفیگ کاهش یافت")

    # --- 4) Sort by latency (best first) ---
    alive.sort(key=lambda c: c["latency"])

    final_configs = [c["config"] for c in alive]

    print("\n========== گزارش نهایی JAVIDSUB ==========")
    print(f"تعداد منابع: {len(urls)}")
    print(f"مجموع خطوط دریافت‌شده: {totals['downloaded_lines']}")
    print(f"کانفیگ‌های معتبر: {totals['valid_configs']}")
    print(f"تکراری‌های معنایی: {totals['semantic_duplicates']}")
    print(f"خطوط نامعتبر: {totals['invalid_lines']}")
    print(f"خطاهای دریافت: {totals['fetch_errors']}")
    print(f"زنده پس از TCP test: {len(alive)}")
    if alive:
        print(f"سریع‌ترین: {alive[0]['latency']:.0f}ms | کندترین: {alive[-1]['latency']:.0f}ms")
        # Top 5 latency
        print("پنج سریع‌ترین سرورها:")
        for i, c in enumerate(alive[:5], 1):
            print(f"  {i}. {c['host']}:{c['port']}  ({c['latency']:.0f}ms)")
    print(f"تعداد نهایی: {len(final_configs)}")
    print("===========================================\n")

    if not final_configs:
        print("ERROR: هیچ کانفیگ زنده‌ای باقی نماند.")
        raise SystemExit(1)

    output_path = "JAVIDSUB.txt"
    with open(output_path, "w", encoding="utf-8", newline="\n") as output:
        output.write("\n".join(final_configs) + "\n")

    print(f"فایل {output_path} با {len(final_configs)} کانفیگ یکتا و زنده ذخیره شد.")


if __name__ == "__main__":
    fetch_and_process_subs()
