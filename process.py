import base64
import hashlib
import json
import os
import re
import shutil
import socket
import statistics
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests


# ============================================================
# Constants
# ============================================================
VALID_SCHEMES = {
    "vless", "vmess", "trojan", "ss", "shadowsocks",
    "tuic", "hy2", "hysteria2", "hysteria",
}
XRAY_SUPPORTED = {"vless", "vmess", "trojan", "ss", "shadowsocks"}

REQUEST_TIMEOUT = 15
USER_AGENT = "JAVIDSUB-Subscription-Merger/3.0"
SCHEME_ALIASES = {"shadowsocks": "ss", "hysteria2": "hy2"}

# ============================================================
# Test configuration (tune here)
# ============================================================
# Stage 1: TCP
TCP_TEST_ENABLED = True
TCP_TEST_TIMEOUT = 3
TCP_TEST_WORKERS = 150

# Stage 2: Real delay + stability (xray)
REAL_DELAY_ENABLED = True
REAL_DELAY_WORKERS = 20
REAL_DELAY_TIMEOUT = 8             # seconds per request
REAL_DELAY_TEST_URL = "http://www.gstatic.com/generate_204"

STABILITY_ENABLED = True
STABILITY_ROUNDS = 3
STABILITY_MIN_SUCCESS = 2          # need 2/3 successes
STABILITY_GAP = 1.0                # seconds between rounds

# Stage 3: IP info (metadata + optional filter)
IP_LOOKUP_ENABLED = True
IP_LOOKUP_TOP_N = 100              # only for top N by latency
IP_LOOKUP_TIMEOUT = 10
IP_LOOKUP_URL = "http://ip-api.com/json/?fields=status,country,countryCode,isp,as,org,query,proxy,hosting"
IP_FILTER_ALLOWED_COUNTRIES = None # e.g. {"IR","DE"}; None = any
IP_FILTER_DROP_HOSTING = False     # True = drop datacenter/hosting IPs

# Stage 4: Speed test
SPEED_TEST_ENABLED = True
SPEED_TEST_TOP_N = 30
SPEED_TEST_TIMEOUT = 25
SPEED_TEST_SIZE_BYTES = 2 * 1024 * 1024   # 2 MB
SPEED_TEST_URL = f"https://speed.cloudflare.com/__down?bytes={SPEED_TEST_SIZE_BYTES}"
SPEED_TEST_MIN_KBPS = 300          # drop if slower than this

# Aggressive dedup
AGGRESSIVE_DEDUP = True

# Cosmetic params (ignored in fingerprint)
COSMETIC_QUERY_PARAMS = {
    "remarks", "remark", "name", "ps", "emoji", "flag",
    "tag", "title", "label", "comment",
}
BOOLEAN_QUERY_PARAMS = {
    "tls", "allowinsecure", "insecure", "skip-cert-verify",
    "udp", "tfo", "reality", "fast-open",
}
HOST_LIKE_PARAMS = {"sni", "host", "peer", "server"}


# ============================================================
# Basic utilities
# ============================================================
def _normalize_scheme(scheme: str) -> str:
    s = scheme.lower()
    return SCHEME_ALIASES.get(s, s)


def decode_base64_text(value: str):
    candidate = re.sub(r"\s+", "", value)
    if not candidate or re.search(r"[^A-Za-z0-9_+/=-]", candidate):
        return None
    candidate += "=" * (-len(candidate) % 4)
    try:
        raw = base64.b64decode(candidate.encode("ascii"), altchars=b"-_", validate=True)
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


def decode_ss_credentials(userinfo: str) -> str:
    value = userinfo.strip()
    if not value:
        return ""
    padded = value + "=" * (-len(value) % 4)
    try:
        raw = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
        decoded = raw.decode("utf-8").strip()
        if ":" in decoded:
            return decoded
    except (ValueError, UnicodeError):
        pass
    return value


def parse_ss_host_port(config: str):
    try:
        body = config.split("://", 1)[1].split("#", 1)[0]
        body = body.split("?", 1)[0]
        if "@" in body:
            host_port = body.rsplit("@", 1)[1]
        else:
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


# ============================================================
# Fingerprint & aggressive dedup
# ============================================================
def _normalize_query(query_string: str) -> str:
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
                normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False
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
                    body = config.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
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
            f"{username}:{password}@{host}:{port}" if username or password else f"{host}:{port}",
            path, query, "",
        ))
    except ValueError:
        canonical = config.strip()
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def server_key(config: str):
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


# ============================================================
# Xray binary detection & process management
# ============================================================
def find_xray_binary():
    candidates = [
        os.getenv("XRAY_BIN", ""),
        "./xray-bin/xray",
        "./xray",
        "/usr/local/bin/xray",
        "/usr/bin/xray",
    ]
    for c in candidates:
        if not c:
            continue
        if "/" in c:
            if os.path.isfile(c) and os.access(c, os.X_OK):
                return os.path.abspath(c)
        else:
            found = shutil.which(c)
            if found:
                return found
    return None


XRAY_BIN = find_xray_binary()
XRAY_AVAILABLE = XRAY_BIN is not None


def get_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port_open(port, timeout=3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except (ConnectionRefusedError, socket.timeout, OSError):
            time.sleep(0.1)
    return False


def start_xray(outbound, local_port, tmpdir):
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": local_port,
            "protocol": "http",
            "settings": {"timeout": 30},
        }],
        "outbounds": [outbound],
    }
    config_path = os.path.join(tmpdir, f"xray_{local_port}.json")
    with open(config_path, "w", encoding="utf-8") as f:
        json.dump(config, f)
    return subprocess.Popen(
        [XRAY_BIN, "run", "-c", config_path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def kill_process(proc):
    if proc is None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=2)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


# ============================================================
# URI -> Xray outbound JSON
# ============================================================
def uri_to_xray_outbound(uri):
    scheme = _normalize_scheme(uri.split("://", 1)[0]) if "://" in uri else ""
    if scheme not in {"vless", "vmess", "trojan", "ss"}:
        return None
    try:
        if scheme == "vmess":
            return _vmess_to_xray(uri)
        if scheme == "vless":
            return _vless_to_xray(uri)
        if scheme == "trojan":
            return _trojan_to_xray(uri)
        if scheme == "ss":
            return _ss_to_xray(uri)
    except Exception:
        return None
    return None


def _build_stream_settings(network, security, tls_params, params, header_host=None):
    stream = {"network": network}

    if security in {"tls", "xtls"}:
        stream["security"] = "tls"
        tls = {}
        if "sni" in tls_params and tls_params["sni"]:
            tls["serverName"] = tls_params["sni"]
        elif header_host:
            tls["serverName"] = header_host
        if str(tls_params.get("allowInsecure", "")).lower() in {"1", "true"}:
            tls["allowInsecure"] = True
        if "fp" in tls_params:
            tls["fingerprint"] = tls_params["fp"]
        if "alpn" in tls_params and tls_params["alpn"]:
            tls["alpn"] = tls_params["alpn"].split(",")
        stream["tlsSettings"] = tls
    elif security == "reality":
        stream["security"] = "reality"
        reality = {}
        if "sni" in tls_params and tls_params["sni"]:
            reality["serverName"] = tls_params["sni"]
        elif header_host:
            reality["serverName"] = header_host
        pbk = tls_params.get("pbk") or tls_params.get("publicKey")
        if pbk:
            reality["publicKey"] = pbk
        sid = tls_params.get("sid") or tls_params.get("shortId")
        if sid is not None:
            reality["shortId"] = sid
        spx = tls_params.get("spx") or tls_params.get("spiderX")
        if spx:
            reality["spiderX"] = spx
        if "fp" in tls_params:
            reality["fingerprint"] = tls_params["fp"]
        stream["realitySettings"] = reality

    if network == "ws":
        ws = {}
        if params.get("path"):
            ws["path"] = params["path"]
        host = params.get("host") or header_host
        if host:
            ws["headers"] = {"Host": host}
        stream["wsSettings"] = ws
    elif network == "grpc":
        grpc = {}
        if params.get("serviceName"):
            grpc["serviceName"] = params["serviceName"]
        elif params.get("path"):
            grpc["serviceName"] = params["path"].lstrip("/")
        stream["grpcSettings"] = grpc
    elif network == "tcp" and params.get("headerType") == "http":
        stream["tcpSettings"] = {
            "header": {
                "type": "http",
                "request": {
                    "path": [params.get("path", "/")],
                    "headers": {"Host": [params.get("host", header_host or "")]},
                },
            }
        }
    elif network in {"xhttp", "splithttp"}:
        # xray-core may not support xhttp in older versions; skip
        return None
    elif network == "httpupgrade":
        stream["network"] = "httpupgrade"
        hu = {}
        if params.get("path"):
            hu["path"] = params["path"]
        if params.get("host"):
            hu["host"] = params["host"]
        stream["httpupgradeSettings"] = hu

    return stream


def _vless_to_xray(uri):
    parsed = urlsplit(uri)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    if not parsed.hostname or not parsed.port or not parsed.username:
        return None

    outbound = {
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": parsed.hostname,
                "port": int(parsed.port),
                "users": [{
                    "id": parsed.username,
                    "encryption": "none",
                    "flow": params.get("flow", ""),
                }],
            }],
        },
    }

    security = params.get("security", "none").lower()
    network = (params.get("type") or "tcp").lower()
    stream = _build_stream_settings(network, security, params, params, params.get("host"))
    if stream is None:
        return None
    outbound["streamSettings"] = stream
    return outbound


def _vmess_to_xray(uri):
    data = parse_vmess(uri)
    if not data:
        return None
    outbound = {
        "protocol": "vmess",
        "settings": {
            "vnext": [{
                "address": data["add"],
                "port": int(data["port"]),
                "users": [{
                    "id": data["id"],
                    "alterId": int(data.get("aid", 0) or 0),
                    "security": data.get("scy", "auto"),
                }],
            }],
        },
    }
    network = (data.get("net") or "tcp").lower()
    tls = str(data.get("tls", "")).lower()
    security = "tls" if tls in {"tls", "true", "1"} else "none"
    tls_params = {
        "sni": data.get("sni") or data.get("host"),
        "fp": data.get("fp"),
        "alpn": data.get("alpn"),
        "allowInsecure": data.get("skip-cert-verify"),
    }
    params = {
        "path": data.get("path"),
        "host": data.get("host"),
        "serviceName": data.get("path"),
    }
    stream = _build_stream_settings(network, security, tls_params, params, data.get("host"))
    if stream is None:
        return None
    outbound["streamSettings"] = stream
    return outbound


def _trojan_to_xray(uri):
    parsed = urlsplit(uri)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    if not parsed.hostname or not parsed.port or not parsed.username:
        return None

    outbound = {
        "protocol": "trojan",
        "settings": {
            "servers": [{
                "address": parsed.hostname,
                "port": int(parsed.port),
                "password": parsed.username,
            }],
        },
    }
    network = (params.get("type") or "tcp").lower()
    tls_params = {
        "sni": params.get("sni") or parsed.hostname,
        "fp": params.get("fp"),
        "alpn": params.get("alpn"),
        "allowInsecure": params.get("allowInsecure"),
    }
    stream = _build_stream_settings(network, "tls", tls_params, params, params.get("host"))
    if stream is None:
        return None
    outbound["streamSettings"] = stream
    return outbound


def _ss_to_xray(uri):
    parsed = urlsplit(uri)
    host = parsed.hostname
    port = int(parsed.port) if parsed.port else None
    if not host or not port:
        return None
    creds = decode_ss_credentials(parsed.username or "")
    if not creds and parsed.password:
        creds = decode_ss_credentials(parsed.password)
    if not creds:
        body = uri.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
        decoded = decode_ss_credentials(body)
        if "@" in decoded:
            creds = decoded.rsplit("@", 1)[0]
    if ":" not in creds:
        return None
    method, password = creds.split(":", 1)

    outbound = {
        "protocol": "shadowsocks",
        "settings": {
            "servers": [{
                "address": host,
                "port": port,
                "method": method,
                "password": password,
            }],
        },
    }
    return outbound


# ============================================================
# TCP test
# ============================================================
def tcp_test(host: str, port: int, timeout: float = TCP_TEST_TIMEOUT):
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return None
    if not infos:
        return None
    for family, socktype, proto, _canon, sockaddr in infos[:2]:
        sock = None
        try:
            start = time.perf_counter()
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(timeout)
            sock.connect(sockaddr)
            return (time.perf_counter() - start) * 1000
        except (socket.timeout, socket.error, OSError):
            continue
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
    return None


def run_tcp_tests(candidates):
    if not candidates:
        return
    print(f"    TCP test: {len(candidates)} candidates, {TCP_TEST_WORKERS} workers")
    with ThreadPoolExecutor(max_workers=TCP_TEST_WORKERS) as ex:
        futures = {ex.submit(tcp_test, c["host"], c["port"]): c for c in candidates}
        done = 0
        alive = 0
        for f in as_completed(futures):
            c = futures[f]
            try:
                lat = f.result()
            except Exception:
                lat = None
            c["tcp_latency"] = lat
            done += 1
            if lat is not None:
                alive += 1
            if done % 500 == 0 or done == len(candidates):
                print(f"    TCP progress: {done}/{len(candidates)} | alive: {alive}")


# ============================================================
# Real delay + stability test
# ============================================================
def real_delay_and_stability(uri):
    """
    One xray session does up to STABILITY_ROUNDS requests.
    Returns dict:
      {"status": "ok", "latency_ms": median, "successes": k, "rounds": n}
      {"status": "unstable"|"dead"|"unsupported"|"xray_start_fail", ...}
    """
    if not XRAY_AVAILABLE:
        return {"status": "xray_unavailable"}

    scheme = _normalize_scheme(uri.split("://", 1)[0]) if "://" in uri else ""
    if scheme not in XRAY_SUPPORTED:
        return {"status": "unsupported"}

    outbound = uri_to_xray_outbound(uri)
    if outbound is None:
        return {"status": "parse_fail"}

    port = get_free_port()
    tmpdir = tempfile.mkdtemp(prefix="javid_xray_")
    proc = None
    try:
        proc = start_xray(outbound, port, tmpdir)
        if not wait_port_open(port, timeout=4.0):
            return {"status": "xray_start_fail"}

        proxies = {
            "http": f"http://127.0.0.1:{port}",
            "https": f"http://127.0.0.1:{port}",
        }

        latencies = []
        attempts = 0
        target_rounds = STABILITY_ROUNDS if STABILITY_ENABLED else 1
        min_success = STABILITY_MIN_SUCCESS if STABILITY_ENABLED else 1

        while attempts < target_rounds:
            if attempts > 0 and STABILITY_GAP > 0:
                time.sleep(STABILITY_GAP)
            attempts += 1
            start = time.perf_counter()
            try:
                r = requests.get(
                    REAL_DELAY_TEST_URL,
                    proxies=proxies,
                    timeout=REAL_DELAY_TIMEOUT,
                    headers={"User-Agent": USER_AGENT},
                )
                lat = (time.perf_counter() - start) * 1000
                if r.status_code in (200, 204):
                    latencies.append(lat)
            except requests.RequestException:
                pass

            # Early exit: already enough successes
            if len(latencies) >= min_success and attempts >= target_rounds - (target_rounds - min_success):
                if len(latencies) >= min_success and (target_rounds - attempts) <= 0:
                    break
            # Early exit: impossible to reach min_success
            if (target_rounds - attempts) + len(latencies) < min_success:
                break

        if len(latencies) < min_success:
            return {"status": "dead", "successes": len(latencies), "rounds": attempts}

        return {
            "status": "ok",
            "latency_ms": statistics.median(latencies),
            "successes": len(latencies),
            "rounds": attempts,
            "latencies": latencies,
        }
    finally:
        kill_process(proc)
        try:
            shutil.rmtree(tmpdir, ignore_errors=True)
        except Exception:
            pass


def run_real_delay_tests(candidates):
    if not XRAY_AVAILABLE:
        print("    WARNING: xray not found — skipping real delay tests")
        for c in candidates:
            c["real_delay"] = {"status": "xray_unavailable"}
        return
    print(f"    Real delay: {len(candidates)} candidates, {REAL_DELAY_WORKERS} workers")
    with ThreadPoolExecutor(max_workers=REAL_DELAY_WORKERS) as ex:
        futures = {ex.submit(real_delay_and_stability, c["config"]): c for c in candidates}
        done = 0
        ok = 0
        for f in as_completed(futures):
            c = futures[f]
            try:
                res = f.result()
            except Exception as e:
                res = {"status": "exception", "error": str(e)}
            c["real_delay"] = res
            done += 1
            if res.get("status") == "ok":
                ok += 1
            if done % 20 == 0 or done == len(candidates):
                print(f"    Real delay progress: {done}/{len(candidates)} | ok: {ok}")


# ============================================================
# IP lookup (metadata only, after filtering)
# ============================================================
def ip_lookup(uri):
    if not XRAY_AVAILABLE:
        return None
    outbound = uri_to_xray_outbound(uri)
    if outbound is None:
        return None
    port = get_free_port()
    tmpdir = tempfile.mkdtemp(prefix="javid_xray_ip_")
    proc = None
    try:
        proc = start_xray(outbound, port, tmpdir)
        if not wait_port_open(port, timeout=4.0):
            return None
        proxies = {
            "http": f"http://127.0.0.1:{port}",
            "https": f"http://127.0.0.1:{port}",
        }
        r = requests.get(IP_LOOKUP_URL, proxies=proxies, timeout=IP_LOOKUP_TIMEOUT)
        if r.status_code == 200:
            return r.json()
    except Exception:
        return None
    finally:
        kill_process(proc)
        try:
            shutil.rmtree(tmpdir, ignore_errors=True)
        except Exception:
            pass
    return None


def ip_passes_filter(info):
    if not info or info.get("status") != "success":
        return True
    if IP_FILTER_ALLOWED_COUNTRIES is not None:
        cc = info.get("countryCode", "").upper()
        if cc not in IP_FILTER_ALLOWED_COUNTRIES:
            return False
    if IP_FILTER_DROP_HOSTING and info.get("hosting"):
        return False
    return True


# ============================================================
# Speed test
# ============================================================
def speed_test(uri):
    """Download SPEED_TEST_SIZE_BYTES through proxy; return kbps or None."""
    if not XRAY_AVAILABLE:
        return None
    outbound = uri_to_xray_outbound(uri)
    if outbound is None:
        return None
    port = get_free_port()
    tmpdir = tempfile.mkdtemp(prefix="javid_xray_spd_")
    proc = None
    try:
        proc = start_xray(outbound, port, tmpdir)
        if not wait_port_open(port, timeout=4.0):
            return None
        proxies = {
            "http": f"http://127.0.0.1:{port}",
            "https": f"http://127.0.0.1:{port}",
        }
        start = time.perf_counter()
        r = requests.get(
            SPEED_TEST_URL,
            proxies=proxies,
            timeout=SPEED_TEST_TIMEOUT,
            stream=True,
            headers={"User-Agent": USER_AGENT},
        )
        if r.status_code != 200:
            return None
        total = 0
        for chunk in r.iter_content(chunk_size=65536):
            if chunk:
                total += len(chunk)
        elapsed = time.perf_counter() - start
        if elapsed <= 0 or total <= 0:
            return None
        return (total / 1024) / elapsed  # KB/s
    except Exception:
        return None
    finally:
        kill_process(proc)
        try:
            shutil.rmtree(tmpdir, ignore_errors=True)
        except Exception:
            pass


def run_speed_tests(candidates):
    if not XRAY_AVAILABLE:
        return
    print(f"    Speed test: top {len(candidates)} candidates")
    with ThreadPoolExecutor(max_workers=5) as ex:
        futures = {ex.submit(speed_test, c["config"]): c for c in candidates}
        done = 0
        for f in as_completed(futures):
            c = futures[f]
            try:
                spd = f.result()
            except Exception:
                spd = None
            c["speed_kbps"] = spd
            done += 1
            if done % 5 == 0 or done == len(candidates):
                print(f"    Speed progress: {done}/{len(candidates)}")


# ============================================================
# I/O
# ============================================================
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


def fetch_subscription(session, url):
    response = session.get(url, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT})
    response.raise_for_status()
    return decode_subscription(response.text)


def decode_line_to_configs(line):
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


# ============================================================
# Main pipeline
# ============================================================
def fetch_and_process_subs():
    urls = get_subscription_urls()
    if not urls:
        print("ERROR: MY_SUBS_LIST خالی است؛ هیچ لینکی برای دریافت وجود ندارد.")
        raise SystemExit(1)

    print(f"تعداد منابع ورودی: {len(urls)}")
    if XRAY_AVAILABLE:
        print(f"xray binary: {XRAY_BIN}")
    else:
        print("WARNING: xray binary not found — real delay / stability / speed tests will be skipped")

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

    # ---------- Stage 0: Fetch + decode + semantic dedup ----------
    for index, url in enumerate(urls, 1):
        stats = {"lines": 0, "valid": 0, "added": 0, "duplicates": 0, "invalid": 0}
        try:
            content = fetch_subscription(session, url)
            raw_lines = [line.strip() for line in content.splitlines() if line.strip()]
            stats["lines"] = len(raw_lines)
            totals["downloaded_lines"] += stats["lines"]

            for raw_line in raw_lines:
                cfgs = decode_line_to_configs(raw_line)
                if not cfgs:
                    stats["invalid"] += 1
                    totals["invalid_lines"] += 1
                    continue
                for config in cfgs:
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
                        "tcp_latency": None,
                        "real_delay": None,
                        "ip_info": None,
                        "speed_kbps": None,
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

    print(f"\n>>> مرحله ۰ (دریافت): {len(candidates)} کانفیگ یکتا")
    if not candidates:
        print("ERROR: هیچ کانفیگ معتبری یافت نشد.")
        raise SystemExit(1)

    # ---------- Stage 1: TCP test ----------
    if TCP_TEST_ENABLED:
        print(">>> مرحله ۱: TCP test")
        run_tcp_tests(candidates)
        before = len(candidates)
        candidates = [c for c in candidates if c["tcp_latency"] is not None]
        print(f">>> TCP: {before} → {len(candidates)} زنده")
    if not candidates:
        print("ERROR: هیچ کانفیگی TCP را پاس نکرد.")
        raise SystemExit(1)

    # ---------- Stage 2: Real delay + stability ----------
    if REAL_DELAY_ENABLED and XRAY_AVAILABLE:
        print(">>> مرحله ۲: Real delay + stability test")
        run_real_delay_tests(candidates)
        before = len(candidates)
        candidates = [
            c for c in candidates
            if (c.get("real_delay") or {}).get("status") == "ok"
        ]
        print(f">>> Real delay: {before} → {len(candidates)} سالم")
    elif REAL_DELAY_ENABLED:
        print(">>> مرحله ۲: skipped (xray unavailable)")

    if not candidates:
        print("ERROR: هیچ کانفیگ سالمی پس از real delay باقی نماند.")
        raise SystemExit(1)

    # sort by real latency (or tcp latency if real delay skipped)
    def _sort_key(c):
        rd = c.get("real_delay") or {}
        if rd.get("status") == "ok":
            return rd.get("latency_ms", 1e9)
        return c.get("tcp_latency") or 1e9

    candidates.sort(key=_sort_key)

    # ---------- Stage 3: Speed test (top N) ----------
    if SPEED_TEST_ENABLED and XRAY_AVAILABLE and candidates:
        print(f">>> مرحله ۳: Speed test (top {min(SPEED_TEST_TOP_N, len(candidates))})")
        top_n = candidates[:SPEED_TEST_TOP_N]
        run_speed_tests(top_n)
        # Drop top_n entries that tested too slow
        survivors = []
        for c in top_n:
            spd = c.get("speed_kbps")
            if spd is None or spd >= SPEED_TEST_MIN_KBPS:
                survivors.append(c)
        rest = candidates[SPEED_TEST_TOP_N:]
        candidates = survivors + rest
        print(f">>> Speed test: {len(top_n)} tested | {len(survivors)} passed min ({SPEED_TEST_MIN_KBPS} KB/s)")
    elif SPEED_TEST_ENABLED:
        print(">>> مرحله ۳: skipped (xray unavailable)")

    # ---------- Stage 4: IP lookup + country filter (top N) ----------
    if IP_LOOKUP_ENABLED and XRAY_AVAILABLE and candidates:
        n = min(IP_LOOKUP_TOP_N, len(candidates))
        print(f">>> مرحله ۴: IP lookup (top {n})")
        top_n = candidates[:n]
        with ThreadPoolExecutor(max_workers=5) as ex:
            futures = {ex.submit(ip_lookup, c["config"]): c for c in top_n}
            for f in as_completed(futures):
                c = futures[f]
                try:
                    c["ip_info"] = f.result()
                except Exception:
                    c["ip_info"] = None
        # optional country filter
        if IP_FILTER_ALLOWED_COUNTRIES is not None or IP_FILTER_DROP_HOSTING:
            before = len(candidates)
            candidates = [c for c in candidates if ip_passes_filter(c.get("ip_info"))]
            print(f">>> IP filter: {before} → {len(candidates)}")
        print(">>> IP lookup done")

    # ---------- Stage 5: Aggressive dedup ----------
    if AGGRESSIVE_DEDUP and candidates:
        print(">>> مرحله ۵: Dedup سختگیرانه (scheme, host, port, auth)")
        before = len(candidates)
        by_key = {}
        for c in candidates:
            key = server_key(c["config"])
            if key is None:
                by_key[("__raw__", c["config"])] = c
                continue
            existing = by_key.get(key)
            if existing is None:
                by_key[key] = c
            else:
                # Prefer the one with better latency (or tcp_latency fallback)
                if _sort_key(c) < _sort_key(existing):
                    by_key[key] = c
        candidates = list(by_key.values())
        print(f">>> Dedup: {before} → {len(candidates)}")

    # ---------- Stage 6: Final sort ----------
    candidates.sort(key=_sort_key)

    final_configs = [c["config"] for c in candidates]

    # ---------- Report ----------
    print("\n========== گزارش نهایی JAVIDSUB ==========")
    print(f"تعداد منابع: {len(urls)}")
    print(f"مجموع خطوط دریافت‌شده: {totals['downloaded_lines']}")
    print(f"کانفیگ‌های معتبر: {totals['valid_configs']}")
    print(f"تکراری‌های معنایی: {totals['semantic_duplicates']}")
    print(f"خطوط نامعتبر: {totals['invalid_lines']}")
    print(f"خطاهای دریافت: {totals['fetch_errors']}")
    print(f"تعداد نهایی: {len(final_configs)}")
    if candidates:
        print("پنج سرور برتر:")
        for i, c in enumerate(candidates[:5], 1):
            rd = c.get("real_delay") or {}
            lat = rd.get("latency_ms", c.get("tcp_latency") or 0)
            spd = c.get("speed_kbps")
            spd_str = f"{spd:.0f} KB/s" if spd else "?"
            country = (c.get("ip_info") or {}).get("countryCode", "?")
            print(f"  {i}. {c['host']}:{c['port']} | {lat:.0f}ms | {spd_str} | {country}")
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
