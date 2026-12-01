import hashlib
import ipaddress
import re
import socket
import subprocess
import time
from email import policy as email_policy
from email.parser import BytesParser
from functools import lru_cache
from urllib.parse import urlsplit

from .common import MAX_PACKAGE_SIZE, RegistryError, require, sha256, validate_schema

GITHUB_DOWNLOAD = re.compile(r"/[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}"
                             r"/releases/download/[A-Za-z0-9][A-Za-z0-9._+~-]{0,119}/[^/]+")
GITHUB_ASSET_HOSTS = frozenset({"release-assets.githubusercontent.com", "objects.githubusercontent.com",
                                "github-releases.githubusercontent.com"})
RAW_MEDIA = re.compile(r"/NativeCraftLauncherRust/NCLR-ModAssets/[0-9a-f]{40}/media/([0-9a-f]{64})\.(png|jpg|jpeg|webp|gif)")
SAFE_PATH = re.compile(r"/[A-Za-z0-9_.~+/\-]*")
DNS_HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")
MAX_IMAGE = 8 << 20
CHUNK = 128 << 10


def https_url(value):
    require(value.isascii() and all(32 < ord(char) < 127 for char in value) and "\\" not in value,
            "expected a plain HTTPS URL")
    try:
        parsed = urlsplit(value)
        require(parsed.scheme == "https" and parsed.hostname and not parsed.fragment
                and parsed.netloc == parsed.hostname and DNS_HOST.fullmatch(parsed.hostname),
                "HTTPS URL must use a DNS hostname without credentials, port, or fragment")
    except ValueError as error:
        raise RegistryError("invalid HTTPS URL") from error
    return parsed


def fixed_path(parsed):
    require(not parsed.query and SAFE_PATH.fullmatch(parsed.path)
            and all(part not in (".", "..") for part in parsed.path.split("/")),
            "asset URL must use a fixed, plain path")


def primary_url(value, expected_name=None):
    parsed = https_url(value)
    fixed_path(parsed)
    require(parsed.hostname == "github.com" and GITHUB_DOWNLOAD.fullmatch(parsed.path),
            "primary file must be a fixed GitHub Releases attachment")
    filename = parsed.path.rsplit("/", 1)[1]
    require(expected_name is None or filename == expected_name, "GitHub asset name does not match file.name")


def validate_origin_policy(value):
    validate_schema("trusted-origins", value, "trusted-origins.json")
    for url in value["fileMirrors"] + value["mediaOrigins"]:
        parsed = https_url(url)
        fixed_path(parsed)
        require(parsed.path.endswith("/"), "trusted asset prefixes must end in /")


def approved_prefix(value, prefixes):
    parsed = https_url(value)
    fixed_path(parsed)
    return next((prefix for prefix in prefixes if value.startswith(prefix)), None)


def media_source(value, prefixes, expected_digest):
    parsed = https_url(value)
    fixed_path(parsed)
    if parsed.hostname == "raw.githubusercontent.com":
        match = RAW_MEDIA.fullmatch(parsed.path)
        require(match and match[1] == expected_digest, "raw GitHub media needs the pinned asset repository, commit, and matching digest")
        return value, match[2]
    prefix = approved_prefix(value, prefixes)
    require(prefix, "image must use a pinned NCLR-ModAssets commit or approved media prefix")
    return prefix, None


def redirected_url(value, github_release, prefix):
    parsed = https_url(value)
    if github_release:
        require(parsed.hostname in GITHUB_ASSET_HOSTS, "release redirected outside trusted GitHub asset hosts")
    else:
        require(prefix.endswith("/") and approved_prefix(value, (prefix,)), "asset redirected outside its approved prefix")
    return parsed.hostname


@lru_cache(maxsize=64)
def public_addresses(host):
    try:
        addresses = {ipaddress.ip_address(row[4][0]) for row in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    except OSError as error:
        raise RegistryError(f"DNS lookup failed for {host}") from error
    require(addresses and all(ip.is_global and not ip.is_multicast and not ip.is_reserved for ip in addresses),
            "download host must resolve only to public addresses")
    return ",".join(f"[{ip}]" if ip.version == 6 else str(ip) for ip in sorted(addresses, key=lambda ip: (ip.version, ip)))


def fetch_asset(url, destination, maximum, *, prefix=None, timeout=40):
    """Read one public asset, checking the URL again before every redirect."""
    host = https_url(url).hostname
    if prefix is None:
        primary_url(url)
    else:
        require(approved_prefix(url, (prefix,)), "asset does not match its permitted prefix")
    header_path = destination.with_suffix(".headers")
    expires = time.monotonic() + timeout
    for hop in range(4):
        addresses = public_addresses(host)
        remaining = expires - time.monotonic()
        require(remaining > 0, "asset download timed out")
        destination.unlink(missing_ok=True)
        header_path.unlink(missing_ok=True)
        command = [
            "curl", "--disable", "--silent", "--show-error", "--noproxy", "*", "--proto", "=https",
            "--request", "GET", "--header", "Accept-Encoding: identity", "--connect-timeout", "8",
            "--max-time", f"{remaining:.2f}", "--max-filesize", str(maximum), "--resolve", f"{host}:443:{addresses}",
            "--dump-header", str(header_path), "--output", str(destination), "--write-out", "%{http_code}", "--", url,
        ]
        try:
            response = subprocess.run(command, capture_output=True, timeout=remaining + 1, check=False)
        except subprocess.TimeoutExpired as error:
            raise RegistryError(f"download from {host} timed out") from error
        require(response.returncode == 0, f"download from {host} failed (curl {response.returncode})")
        require(not destination.exists() or destination.stat().st_size <= maximum, "download exceeds byte limit")
        status = response.stdout.decode("ascii")
        require(header_path.stat().st_size <= 64 << 10, "response headers exceed size limit")
        header_blocks = header_path.read_bytes().strip().split(b"\r\n\r\n")
        header_block = header_blocks[-1].split(b"\r\n", 1)
        headers = BytesParser(policy=email_policy.default).parsebytes(header_block[1] if len(header_block) == 2 else b"")
        if status == "200":
            require(headers.get("Content-Encoding", "identity").lower() == "identity", "encoded asset response")
            return headers.get_content_type() if headers.get("Content-Type") else None
        require(status in ("301", "302", "303", "307", "308") and hop < 3,
                f"asset request failed with HTTP {status} or too many redirects")
        locations = headers.get_all("Location", [])
        require(len(locations) == 1, "redirect must have one Location")
        url = str(locations[0])
        host = redirected_url(url, prefix is None, prefix)
    raise RegistryError("too many asset redirects")


def validate_file_policy(file, origins):
    require(file["size"] <= MAX_PACKAGE_SIZE, "package exceeds archive size limit")
    primary_url(file["url"], file["name"])
    urls = {file["url"]}
    for mirror in file["mirrors"]:
        require(approved_prefix(mirror["url"], origins["fileMirrors"]), "file mirror needs an approved prefix")
        require(mirror["sha256"] == file["sha256"], "file mirror SHA-256 must equal the primary digest")
        require(mirror["url"] not in urls, "duplicate file mirror URL")
        urls.add(mirror["url"])


def verify_file(url, destination, file, *, prefix=None):
    mime = fetch_asset(url, destination, file["size"], prefix=prefix)
    require(mime in (None, "application/octet-stream", "application/zip", "application/x-zip-compressed"),
            "unexpected package MIME type")
    require(destination.stat().st_size == file["size"], "package size differs from file.size")
    with destination.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    require(digest == file["sha256"], "package SHA-256 differs from file.sha256")


def detect_image(header):
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if header.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return "image/webp"
    if header.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    return None


def verify_image(image, destination, origins):
    prefix, extension = media_source(image["url"], origins["mediaOrigins"], image["sha256"])
    mime = fetch_asset(image["url"], destination, MAX_IMAGE, prefix=prefix)
    data = destination.read_bytes()
    expected_mime = detect_image(data[:12])
    require(expected_mime and mime in (None, "application/octet-stream", expected_mime), "invalid image type")
    if extension:
        require(expected_mime == "image/" + ("jpeg" if extension == "jpg" else extension), "image extension differs from content")
    require(sha256(data) == image["sha256"], "image SHA-256 differs from metadata")
