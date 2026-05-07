from __future__ import annotations

import re
import socket
import ssl
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import requests
from bs4 import BeautifulSoup, Comment

REQUEST_TIMEOUT = 15
USER_AGENT = "Mozilla/5.0 (compatible; LocalPassiveVulnScanner/1.0)"
REQUEST_HEADERS = {"User-Agent": USER_AGENT}

Finding = dict[str, str]
ScanResult = dict[str, object]


def severity_rank(severity: str) -> int:
    return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(severity, 5)


def normalize_url(raw_url: str) -> str:
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"
    parsed = urllib.parse.urlparse(url)
    if not parsed.netloc:
        raise ValueError("URL tidak valid. Gunakan format seperti https://example.com")
    return url


def finding(
    category: str,
    severity: str,
    title: str,
    description: str,
    evidence: str,
    remediation: str,
    reference: str,
) -> Finding:
    return {
        "category": category,
        "severity": severity,
        "title": title,
        "description": description,
        "evidence": evidence,
        "remediation": remediation,
        "reference": reference,
    }


def fetch_url(url: str) -> requests.Response:
    return requests.get(
        url,
        headers=REQUEST_HEADERS,
        timeout=REQUEST_TIMEOUT,
        allow_redirects=True,
        verify=True,
    )


def check_security_headers(response: requests.Response) -> list[Finding]:
    headers = {key.lower(): value for key, value in response.headers.items()}
    findings: list[Finding] = []

    missing_headers = [
        (
            "strict-transport-security",
            "high",
            "Missing Strict-Transport-Security (HSTS)",
            "Browser tidak dipaksa memakai HTTPS sehingga pengguna lebih rentan downgrade/MITM.",
            "Tambahkan `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`.",
            "https://portswigger.net/web-security/information-disclosure",
        ),
        (
            "content-security-policy",
            "medium",
            "Missing Content-Security-Policy (CSP)",
            "Tidak ada CSP untuk membatasi sumber script/style; dampak XSS bisa lebih besar.",
            "Tambahkan CSP ketat dengan sumber tepercaya dan nonce/hash untuk script.",
            "https://portswigger.net/web-security/cross-site-scripting",
        ),
        (
            "x-frame-options",
            "medium",
            "Missing X-Frame-Options",
            "Halaman berpotensi di-embed iframe dan rentan clickjacking.",
            "Tambahkan `X-Frame-Options: DENY`/`SAMEORIGIN` atau CSP `frame-ancestors`.",
            "https://portswigger.net/web-security/clickjacking",
        ),
        (
            "x-content-type-options",
            "low",
            "Missing X-Content-Type-Options",
            "Browser dapat melakukan MIME sniffing dan salah menafsirkan konten.",
            "Tambahkan `X-Content-Type-Options: nosniff`.",
            "https://portswigger.net/web-security/cross-site-scripting",
        ),
        (
            "referrer-policy",
            "low",
            "Missing Referrer-Policy",
            "URL sensitif bisa bocor melalui header Referer ke pihak ketiga.",
            "Tambahkan `Referrer-Policy: strict-origin-when-cross-origin`.",
            "https://portswigger.net/web-security/information-disclosure",
        ),
        (
            "permissions-policy",
            "low",
            "Missing Permissions-Policy",
            "Fitur browser seperti kamera, mikrofon, dan geolocation tidak dibatasi eksplisit.",
            "Tambahkan Permissions-Policy untuk menonaktifkan fitur yang tidak dipakai.",
            "https://portswigger.net/web-security/clickjacking",
        ),
    ]

    for header, severity, title, description, remediation, reference in missing_headers:
        if header not in headers:
            findings.append(
                finding(
                    "Security Headers",
                    severity,
                    title,
                    description,
                    f"Header `{header}` tidak ditemukan.",
                    remediation,
                    reference,
                )
            )

    csp = headers.get("content-security-policy", "")
    if csp and ("unsafe-inline" in csp or "unsafe-eval" in csp):
        findings.append(
            finding(
                "Security Headers",
                "medium",
                "Weak Content-Security-Policy",
                "CSP mengandung `unsafe-inline` atau `unsafe-eval`, melemahkan proteksi XSS.",
                f"Content-Security-Policy: {csp[:300]}",
                "Hapus unsafe directive; gunakan nonce atau hash untuk script yang sah.",
                "https://portswigger.net/web-security/cross-site-scripting",
            )
        )

    server = headers.get("server", "")
    if server and re.search(r"\d", server):
        findings.append(
            finding(
                "Information Disclosure",
                "low",
                "Server Version Disclosed",
                "Header Server membocorkan versi software untuk fingerprinting.",
                f"Server: {server}",
                "Gunakan header Server generik atau hapus versi detail.",
                "https://portswigger.net/web-security/information-disclosure",
            )
        )

    powered_by = headers.get("x-powered-by", "")
    if powered_by:
        findings.append(
            finding(
                "Information Disclosure",
                "low",
                "X-Powered-By Header Disclosed",
                "Header ini membocorkan teknologi backend.",
                f"X-Powered-By: {powered_by}",
                "Hapus header X-Powered-By dari konfigurasi server/framework.",
                "https://portswigger.net/web-security/information-disclosure",
            )
        )

    return findings


def check_cookies(response: requests.Response) -> list[Finding]:
    raw_cookies = response.raw.headers.getlist("Set-Cookie") if hasattr(response.raw.headers, "getlist") else []
    findings: list[Finding] = []

    for raw_cookie in raw_cookies:
        cookie_name = raw_cookie.split("=", 1)[0].strip()
        lower_cookie = raw_cookie.lower()

        if "secure" not in lower_cookie:
            findings.append(
                finding(
                    "Cookie Security",
                    "medium",
                    f"Cookie `{cookie_name}` Missing Secure Flag",
                    "Cookie dapat dikirim lewat HTTP dan bisa disadap.",
                    f"Set-Cookie: {raw_cookie[:220]}",
                    "Tambahkan atribut Secure pada cookie.",
                    "https://portswigger.net/web-security/csrf",
                )
            )

        if "httponly" not in lower_cookie:
            findings.append(
                finding(
                    "Cookie Security",
                    "medium",
                    f"Cookie `{cookie_name}` Missing HttpOnly Flag",
                    "Cookie dapat diakses JavaScript jika ada XSS.",
                    f"Set-Cookie: {raw_cookie[:220]}",
                    "Tambahkan atribut HttpOnly pada cookie sesi/sensitif.",
                    "https://portswigger.net/web-security/cross-site-scripting",
                )
            )

        if "samesite" not in lower_cookie:
            findings.append(
                finding(
                    "Cookie Security",
                    "low",
                    f"Cookie `{cookie_name}` Missing SameSite Attribute",
                    "Cookie berpotensi terkirim pada request lintas situs.",
                    f"Set-Cookie: {raw_cookie[:220]}",
                    "Tambahkan `SameSite=Lax` atau `SameSite=Strict` sesuai kebutuhan.",
                    "https://portswigger.net/web-security/csrf",
                )
            )

    return findings


def check_cors(response: requests.Response, url: str) -> list[Finding]:
    findings: list[Finding] = []
    allow_origin = response.headers.get("Access-Control-Allow-Origin", "")
    allow_credentials = response.headers.get("Access-Control-Allow-Credentials", "").lower()

    if allow_origin == "*":
        findings.append(
            finding(
                "CORS Misconfiguration",
                "high" if allow_credentials == "true" else "medium",
                "Wildcard Access-Control-Allow-Origin",
                "Server mengizinkan origin mana pun membaca response lintas-origin.",
                f"ACAO: *, ACAC: {allow_credentials or 'not set'}",
                "Batasi ACAO ke daftar origin tepercaya; jangan wildcard untuk data sensitif.",
                "https://portswigger.net/web-security/cors",
            )
        )

    try:
        probe = requests.get(
            url,
            headers={**REQUEST_HEADERS, "Origin": "https://scanner.invalid"},
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
            verify=True,
        )
        reflected = probe.headers.get("Access-Control-Allow-Origin", "")
        if reflected == "https://scanner.invalid":
            findings.append(
                finding(
                    "CORS Misconfiguration",
                    "high",
                    "Arbitrary Origin Reflected in CORS",
                    "Server memantulkan Origin arbitrer ke ACAO; data dapat dicuri dari browser korban.",
                    "Origin: https://scanner.invalid -> Access-Control-Allow-Origin dipantulkan.",
                    "Validasi Origin terhadap allow-list ketat.",
                    "https://portswigger.net/web-security/cors",
                )
            )
    except requests.RequestException:
        return findings

    return findings


def check_tls(url: str) -> list[Finding]:
    parsed = urllib.parse.urlparse(url)
    findings: list[Finding] = []

    if parsed.scheme != "https":
        return [
            finding(
                "Transport Security",
                "high",
                "Target Uses Plain HTTP",
                "URL memakai HTTP tanpa enkripsi TLS.",
                f"Scheme: {parsed.scheme}",
                "Gunakan HTTPS dan redirect semua HTTP ke HTTPS.",
                "https://portswigger.net/web-security/information-disclosure",
            )
        ]

    hostname = parsed.hostname
    if hostname is None:
        return findings
    port = parsed.port or 443

    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as secure_sock:
                cert = secure_sock.getpeercert()
                protocol = secure_sock.version() or "unknown"

                if protocol in ("TLSv1", "TLSv1.1"):
                    findings.append(
                        finding(
                            "Transport Security",
                            "high",
                            f"Deprecated TLS Protocol ({protocol})",
                            "Server menegosiasikan versi TLS lama.",
                            f"Negotiated protocol: {protocol}",
                            "Nonaktifkan TLS 1.0/1.1 dan gunakan TLS 1.2+.",
                            "https://portswigger.net/web-security/information-disclosure",
                        )
                    )

                not_after = cert.get("notAfter", "")
                if not_after:
                    expiry = parsedate_to_datetime(not_after)
                    days_left = (expiry - datetime.now(timezone.utc)).days
                    if days_left < 0:
                        findings.append(
                            finding(
                                "Transport Security",
                                "critical",
                                "TLS Certificate Expired",
                                "Sertifikat TLS sudah kedaluwarsa.",
                                f"notAfter: {not_after}",
                                "Perbarui sertifikat TLS segera.",
                                "https://portswigger.net/web-security/information-disclosure",
                            )
                        )
                    elif days_left < 30:
                        findings.append(
                            finding(
                                "Transport Security",
                                "medium",
                                "TLS Certificate Expires Soon",
                                f"Sertifikat TLS akan kedaluwarsa dalam {days_left} hari.",
                                f"notAfter: {not_after}",
                                "Jadwalkan perpanjangan sertifikat sebelum masa berlaku habis.",
                                "https://portswigger.net/web-security/information-disclosure",
                            )
                        )
    except ssl.SSLError as error:
        findings.append(
            finding(
                "Transport Security",
                "critical",
                "TLS Certificate Verification Failed",
                "Sertifikat TLS tidak dapat diverifikasi.",
                str(error)[:300],
                "Gunakan sertifikat dari CA tepercaya dan konfigurasi chain dengan benar.",
                "https://portswigger.net/web-security/information-disclosure",
            )
        )
    except OSError:
        return findings

    return findings


def check_html(response: requests.Response, url: str) -> list[Finding]:
    content_type = response.headers.get("Content-Type", "")
    if "html" not in content_type.lower():
        return []

    soup = BeautifulSoup(response.text, "lxml")
    findings: list[Finding] = []

    for form in soup.find_all("form"):
        action = str(form.get("action", ""))
        if action.startswith("http://"):
            findings.append(
                finding(
                    "Insecure Forms",
                    "high",
                    "Form Submits to Plain HTTP",
                    "Form mengirim data lewat HTTP sehingga input pengguna dapat disadap.",
                    f"<form action=\"{action[:200]}\">",
                    "Ubah action form ke HTTPS.",
                    "https://portswigger.net/web-security/csrf",
                )
            )

        password_input = form.find("input", {"type": "password"})
        if password_input is not None:
            autocomplete = str(password_input.get("autocomplete", "")).lower()
            if autocomplete not in ("current-password", "new-password", "off"):
                findings.append(
                    finding(
                        "Authentication",
                        "info",
                        "Password Field Missing Explicit Autocomplete Policy",
                        "Field password tidak menyatakan kebijakan autocomplete.",
                        str(password_input)[:220],
                        "Gunakan `autocomplete=current-password` atau `new-password` sesuai konteks.",
                        "https://portswigger.net/web-security/authentication",
                    )
                )

    if urllib.parse.urlparse(url).scheme == "https":
        mixed_resources: set[str] = set()
        for tag_name, attr_name in [("script", "src"), ("link", "href"), ("img", "src"), ("iframe", "src")]:
            for element in soup.find_all(tag_name):
                value = str(element.get(attr_name, ""))
                if value.startswith("http://"):
                    mixed_resources.add(value[:180])
        if mixed_resources:
            findings.append(
                finding(
                    "Mixed Content",
                    "medium",
                    "HTTP Resources Loaded on HTTPS Page",
                    "Halaman HTTPS memuat resource HTTP sehingga perlindungan TLS melemah.",
                    "; ".join(sorted(mixed_resources)[:6]),
                    "Gunakan HTTPS untuk semua script, gambar, stylesheet, dan iframe.",
                    "https://portswigger.net/web-security/information-disclosure",
                )
            )

    sensitive_comment_patterns = re.compile(r"todo|fixme|password|secret|api[_-]?key|token|admin|debug", re.I)
    for comment in soup.find_all(string=lambda text: isinstance(text, Comment)):
        comment_text = str(comment).strip()
        if sensitive_comment_patterns.search(comment_text):
            findings.append(
                finding(
                    "Information Disclosure",
                    "low",
                    "Potentially Sensitive HTML Comment",
                    "Komentar HTML berisi kata kunci sensitif.",
                    f"<!-- {comment_text[:180]} -->",
                    "Hapus komentar debug/sensitif dari HTML produksi.",
                    "https://portswigger.net/web-security/information-disclosure",
                )
            )

    redirect_pattern = re.compile(r"[?&](redirect|url|next|return|goto|dest)=", re.I)
    for anchor in soup.find_all("a", href=True):
        href = str(anchor["href"])
        if redirect_pattern.search(href):
            findings.append(
                finding(
                    "Open Redirect",
                    "low",
                    "Potential Redirect Parameter Found",
                    "Link memiliki parameter redirect-like; perlu validasi server-side.",
                    f"href=\"{href[:200]}\"",
                    "Whitelist destination dan tolak URL eksternal yang tidak dipercaya.",
                    "https://portswigger.net/web-security/dom-based/open-redirection",
                )
            )

    generator = soup.find("meta", attrs={"name": "generator"})
    if generator is not None and generator.get("content"):
        findings.append(
            finding(
                "Information Disclosure",
                "info",
                "Technology Generator Meta Tag Found",
                "Meta generator membocorkan platform/CMS yang digunakan.",
                f"meta generator: {str(generator.get('content'))[:180]}",
                "Hapus meta generator jika tidak diperlukan.",
                "https://portswigger.net/web-security/information-disclosure",
            )
        )

    return findings


def check_common_paths(url: str) -> list[Finding]:
    parsed = urllib.parse.urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    findings: list[Finding] = []
    path_checks = [
        ("/.env", "Environment File Exposed", "critical", "="),
        ("/.git/config", "Git Config Exposed", "critical", "[core]"),
        ("/phpinfo.php", "PHP Info Page Exposed", "high", "phpinfo"),
        ("/server-status", "Apache Server Status Exposed", "high", ""),
        ("/debug", "Debug Endpoint Accessible", "high", ""),
        ("/.DS_Store", "macOS .DS_Store Exposed", "medium", ""),
        ("/robots.txt", "Robots.txt Found", "info", ""),
        ("/sitemap.xml", "Sitemap Found", "info", ""),
        ("/.well-known/security.txt", "Security.txt Found", "info", ""),
    ]

    def probe(path_info: tuple[str, str, str, str]) -> Finding | None:
        path, title, severity, marker = path_info
        try:
            response = requests.get(
                origin + path,
                headers=REQUEST_HEADERS,
                timeout=REQUEST_TIMEOUT,
                allow_redirects=False,
                verify=True,
            )
        except requests.RequestException:
            return None

        body_sample = response.text[:1000].lower()
        marker_matches = not marker or marker.lower() in body_sample
        if response.status_code == 200 and response.content and marker_matches:
            return finding(
                "Sensitive File Exposure",
                severity,
                title,
                "Resource umum/sensitif dapat diakses via GET. Verifikasi apakah ini disengaja.",
                f"GET {origin}{path} -> HTTP 200 ({len(response.content)} bytes)",
                f"Hapus `{path}` dari web root atau batasi akses dengan autentikasi/ACL.",
                "https://portswigger.net/web-security/information-disclosure",
            )
        return None

    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = [executor.submit(probe, path_info) for path_info in path_checks]
        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                findings.append(result)

    return findings


def summarize(findings: list[Finding]) -> dict[str, int]:
    summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        summary[item["severity"]] += 1
    return summary


def run_scan(raw_url: str) -> ScanResult:
    started_at = time.time()
    url = normalize_url(raw_url)
    errors: list[str] = []

    try:
        response = fetch_url(url)
    except requests.exceptions.SSLError as error:
        return {
            "success": False,
            "url": url,
            "error": f"SSL verification failed: {error}",
            "findings": [],
            "summary": summarize([]),
            "scan_time": round(time.time() - started_at, 2),
        }
    except requests.RequestException as error:
        return {
            "success": False,
            "url": url,
            "error": f"Target tidak bisa diakses: {error}",
            "findings": [],
            "summary": summarize([]),
            "scan_time": round(time.time() - started_at, 2),
        }

    findings: list[Finding] = []
    findings.extend(check_security_headers(response))
    findings.extend(check_cookies(response))
    findings.extend(check_cors(response, response.url))
    findings.extend(check_tls(response.url))
    findings.extend(check_html(response, response.url))
    findings.extend(check_common_paths(response.url))
    findings.sort(key=lambda item: severity_rank(item["severity"]))

    return {
        "success": True,
        "url": response.url,
        "status_code": response.status_code,
        "findings": findings,
        "summary": summarize(findings),
        "total": len(findings),
        "scan_time": round(time.time() - started_at, 2),
        "errors": errors,
    }
