"""Bounded public registry transport observations; no credentials or image access."""

import datetime
import hashlib
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys

HOSTS = ("cr.yandex", "ghcr.io")
MARKER = "REGISTRY_NETDIAG_JSON="
CURL = ["curl", "-q", "--noproxy", "*", "--silent", "--show-error",
        "--connect-timeout", "5", "--max-time", "12", "--max-redirs", "0",
        "--proto", "=https", "--request", "GET"]
FORMAT = ("http=%{http_code}\nremote=%{remote_ip}\ndns=%{time_namelookup}\n"
          "tcp=%{time_connect}\ntls=%{time_appconnect}\nfirst=%{time_starttransfer}\n"
          "total=%{time_total}\nverify=%{ssl_verify_result}\n")


def command(args, timeout):
    child = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True)
    try:
        stdout, _ = child.communicate(timeout=timeout)
        return child.returncode, stdout
    except BaseException:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.communicate(timeout=5)
        raise


def classify(code, values):
    status = int(values.get("http", "0"))
    if code == 0 and status >= 100:
        return "HTTP_REACHED"
    if code == 6:
        return "DNS_FAILED"
    if code == 7:
        return "TCP_CONNECT_FAILED"
    if code == 28:
        if float(values.get("tcp", "0")) == 0:
            return "TIMEOUT_BEFORE_TCP_CONNECTED"
        if float(values.get("tls", "0")) == 0:
            return "TIMEOUT_BEFORE_TLS_COMPLETED"
        return "TIMEOUT_AFTER_TLS"
    if code in (35, 51, 58, 60, 77, 80, 83, 90, 91):
        return "TLS_OR_CERTIFICATE_FAILED"
    return "TRANSPORT_ERROR"


def self_test():
    cases = [
        (0, {"http": "401"}, "HTTP_REACHED"),
        (0, {"http": "403"}, "HTTP_REACHED"),
        (0, {"http": "429"}, "HTTP_REACHED"),
        (6, {}, "DNS_FAILED"),
        (7, {}, "TCP_CONNECT_FAILED"),
        (28, {"tcp": "0", "tls": "0"}, "TIMEOUT_BEFORE_TCP_CONNECTED"),
        (28, {"tcp": ".1", "tls": "0"}, "TIMEOUT_BEFORE_TLS_COMPLETED"),
        (28, {"tcp": ".1", "tls": ".2"}, "TIMEOUT_AFTER_TLS"),
        (60, {}, "TLS_OR_CERTIFICATE_FAILED"),
        (0, {"http": "000"}, "TRANSPORT_ERROR"),
    ]
    for code, values, expected in cases:
        assert classify(code, values) == expected
    assert HOSTS == ("cr.yandex", "ghcr.io")
    assert not any(x in CURL for x in ("-k", "--insecure", "-L", "--location", "-u", "--user"))
    valid = parse_egress(b'{"ip":"1.1.1.1","country":"RU","org":"AS1234 fixture"}')
    assert valid["country"] == "RU" and valid["asn"] == "AS1234" and "ip" not in valid
    for raw in (b"{}", b"not-json", b'{"ip":"127.0.0.1"}'):
        assert parse_egress(raw)["status"] == "UNKNOWN"
    assert public_answers([[2, "1.1.1.1"]])["addresses"] == [
        {"family": 4, "address": "1.1.1.1"}]
    for address in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fe80::1",
                    "224.0.0.1", "ff02::1"):
        answer = public_answers([[2, address]])
        assert answer["status"] == "BLOCKED_NON_PUBLIC_DNS" and answer["addresses"] == []
        assert address not in json.dumps(answer)
        try:
            request("cr.yandex", address)
        except ValueError:
            pass
        else:
            raise AssertionError("Non-public destination was not blocked")
    assert "--resolve" in curl_destination("ipinfo.io", "1.1.1.1")
    mixed = public_answers([[2, "1.1.1.1"], [2, "10.0.0.1"]])
    assert mixed["addresses"] == []
    assert "10.0.0.1" not in json.dumps(mixed)
    return len(cases) + 31


def public_address(text):
    address = ipaddress.ip_address(text)
    if not address.is_global or address.is_multicast:
        raise ValueError("Non-public destination")
    return address


def public_answers(rows):
    addresses = []
    for _, text in rows:
        try:
            address = public_address(text)
        except ValueError:
            return {"status": "BLOCKED_NON_PUBLIC_DNS", "addresses": []}
        addresses.append({"family": address.version, "address": str(address)})
    return {"status": "RESOLVED", "addresses": addresses}


def curl_destination(host, address):
    if host not in HOSTS + ("ipinfo.io",):
        raise ValueError("Unapproved public hostname")
    address = public_address(address)
    target = f"[{address}]" if address.version == 6 else str(address)
    return [f"-{address.version}", "--resolve", f"{host}:443:{target}"]


def dns(host):
    program = ("import json,socket,sys;"
               "print(json.dumps(sorted(set((x[0],x[4][0]) for x in "
               "socket.getaddrinfo(sys.argv[1],443,type=socket.SOCK_STREAM)))))")
    try:
        code, raw = command([sys.executable, "-B", "-c", program, host], 6)
    except subprocess.TimeoutExpired:
        return {"status": "TIMEOUT", "addresses": []}
    if code:
        return {"status": "FAILED", "addresses": []}
    return public_answers(json.loads(raw))


def request(host, address):
    destination = curl_destination(host, address)
    code, raw = command(CURL + destination + ["--output", os.devnull,
                                             "--write-out", FORMAT, f"https://{host}/v2/"], 15)
    values = dict(line.split("=", 1) for line in raw.decode().splitlines())
    status = int(values.get("http", "0"))
    peer = values.get("remote", "")
    matches = not peer or ipaddress.ip_address(peer) == ipaddress.ip_address(address)
    return {"family": ipaddress.ip_address(address).version, "curlExitCode": code,
            "outcome": classify(code, values) if matches else "BLOCKED_PEER_MISMATCH",
            "httpStatus": status,
            "expectedUnauthenticatedRegistryStatus": matches and code == 0 and status in (200, 401),
            "remoteAddress": str(ipaddress.ip_address(peer)) if peer and matches else None,
            "tlsVerificationResult": int(values.get("verify", "-1")),
            "seconds": {k: float(values.get(k, "0"))
                        for k in ("dns", "tcp", "tls", "first", "total")}}


def parse_egress(raw):
    result = {"source": "https://ipinfo.io/json", "approximate": True}
    try:
        value = json.loads(raw)
        address = public_address(value.get("ip", ""))
        assert address.version == 4
        country = value.get("country", "").upper()
        asn = value.get("org", "").split(" ", 1)[0]
        result.update(status="OBSERVED", publicIPv4SHA256=hashlib.sha256(str(address).encode()).hexdigest(),
                      country=country if re.fullmatch(r"[A-Z]{2}", country) else None,
                      asn=asn if re.fullmatch(r"AS[0-9]{1,10}", asn) else None)
    except (ValueError, TypeError, AttributeError, AssertionError):
        result.update(status="UNKNOWN", country=None)
    return result


def egress():
    answers = dns("ipinfo.io")
    ipv4 = [x["address"] for x in answers["addresses"] if x["family"] == 4]
    if not ipv4:
        return {"source": "https://ipinfo.io/json", "approximate": True,
                "status": "UNKNOWN", "country": None, "dnsStatus": answers["status"]}
    args = CURL + curl_destination("ipinfo.io", ipv4[0]) + [
        "--max-filesize", "4096", "https://ipinfo.io/json"]
    code, raw = command(args, 15)
    return parse_egress(raw if code == 0 else b"{}")


def probe():
    result = {
        "schemaVersion": 1,
        "observedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "transport": "DIRECT_CURL_PINNED_PUBLIC_DNS_NO_PROXY_NO_CONFIG_NO_AUTH_NO_REDIRECTS",
        "egress": egress(),
        "environmentPresenceOnly": {key: key in os.environ for key in
                                    ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                                     "DOCKER_HOST", "DOCKER_CONTEXT")},
        "hosts": {},
        "credentialOrImageOperations": 0,
        "limits": "One sample per available family; curl DNS is pinned to the validated resolver snapshot; egress country is approximate; not a Docker login or historical-route reproduction.",
    }
    for host in HOSTS:
        entry = {"dns": dns(host), "requests": []}
        for family in (4, 6):
            addresses = [x["address"] for x in entry["dns"]["addresses"] if x["family"] == family]
            if not addresses:
                entry["requests"].append({"family": family, "outcome": "NO_DNS_ADDRESS_FOR_FAMILY"})
            else:
                entry["requests"].append(request(host, addresses[0]))
        result["hosts"][host] = entry
    print(MARKER + json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(SystemExit(143)))
    signal.signal(signal.SIGHUP, lambda *_: (_ for _ in ()).throw(SystemExit(129)))
    count = self_test()
    if sys.argv[1:] == ["--self-test"]:
        print(json.dumps({"selfChecks": count, "result": "PASS", "networkActions": 0}))
    elif sys.argv[1:] == ["--probe"]:
        probe()
    else:
        raise SystemExit("Use --self-test or --probe")
