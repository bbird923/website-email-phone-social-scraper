"""零浏览器高速网页联系信息提取引擎。

功能涵盖：
- URL/域名规范化与同域判断
- 多页高价值内页自动发现（/contact, /about, /team, /imprint, /privacy, /support 等）
- 邮箱多源提取（mailto:、正文、Cloudflare data-cfemail 解码、JSON-LD、[at]/(at) 混淆）
- 严格垃圾/占位/系统邮箱过滤与主联系邮箱评分选择
- 基于 dnspython 的异步 MX 记录验证（带域名级缓存）
- 电话号码（tel:、JSON-LD、正文结构化正则去噪）提取
- 7 大主流社交媒体主页链接提取与分享链接过滤
"""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html import unescape
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlparse, urlunparse

import dns.asyncresolver
import dns.exception
import httpx
from bs4 import BeautifulSoup

# ---------------------------------------------------------------------------
# 常量与正则定义
# ---------------------------------------------------------------------------

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

DEFAULT_HEADERS = {
    "User-Agent": DEFAULT_USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Cache-Control": "no-cache",
}

# 标准邮箱正则（用于正文和解码后的文本）
EMAIL_REGEX = re.compile(
    r"(?<![A-Za-z0-9._%+\-/])"
    r"([A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@"
    r"[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*"
    r"\.[A-Za-z]{2,24})"
    r"(?![A-Za-z0-9._%+\-])"
)

# 轻度混淆邮箱正则：支持 [at] / (at) / {at} 以及可选的 [dot] / (dot) / {dot}
OBFUSCATED_EMAIL_REGEX = re.compile(
    r"(?<![A-Za-z0-9._%+\-])"
    r"([A-Za-z0-9][A-Za-z0-9._%+\-]{0,63})"
    r"\s*(?:\[\s*at\s*\]|\(\s*at\s*\)|\{\s*at\s*\})\s*"
    r"([A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"
    r"(?:\s*(?:\.|\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\})\s*"
    r"[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)+)",
    re.IGNORECASE,
)

# Cloudflare 邮箱保护 URL 片段
CF_EMAIL_HREF_REGEX = re.compile(r"/cdn-cgi/l/email-protection#([0-9a-fA-F]{4,})")

# 严格邮箱结构验证正则
STRICT_EMAIL_REGEX = re.compile(
    r"^[a-z0-9](?:[a-z0-9._%+\-]{0,62}[a-z0-9])?@"
    r"(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,24}$"
)

# 垃圾/静态资源后缀（避免将 retina 图片名或代码依赖误判为邮箱）
INVALID_EMAIL_EXTENSIONS = frozenset(
    {
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "webp",
        "ico",
        "bmp",
        "tiff",
        "avif",
        "css",
        "js",
        "mjs",
        "cjs",
        "ts",
        "map",
        "woff",
        "woff2",
        "ttf",
        "eot",
        "otf",
        "mp4",
        "mp3",
        "webm",
        "wav",
        "avi",
        "mov",
        "pdf",
        "zip",
        "tar",
        "gz",
        "rar",
        "7z",
        "xml",
        "json",
        "yaml",
        "yml",
        "html",
        "htm",
        "php",
        "asp",
        "aspx",
        "jsp",
    }
)

# 垃圾/占位/监控/框架域名黑名单
JUNK_EMAIL_DOMAINS = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "example.edu",
        "test.com",
        "test.org",
        "domain.com",
        "yourdomain.com",
        "yoursite.com",
        "company.com",
        "email.com",
        "placeholder.com",
        "sample.com",
        "sentry.io",
        "ingest.sentry.io",
        "ingest.us.sentry.io",
        "ingest.de.sentry.io",
        "wixpress.com",
        "sentry-next.wixpress.com",
        "sentry.wixpress.com",
        "w3.org",
        "schema.org",
        "googleapis.com",
        "gstatic.com",
        "gravatar.com",
        "wordpress.org",
        "jquery.com",
        "localhost",
        "invalid",
    }
)

# 垃圾域名后缀匹配（例如 *.sentry.io、*.wixpress.com）
JUNK_EMAIL_DOMAIN_SUFFIXES = (
    ".sentry.io",
    ".wixpress.com",
    ".example.com",
    ".example.org",
    ".example.net",
    ".w3.org",
)

# 系统自动发信/不可回复邮箱前缀黑名单
JUNK_EMAIL_LOCAL_PREFIXES = (
    "noreply",
    "no-reply",
    "no_reply",
    "no.reply",
    "donotreply",
    "do-not-reply",
    "do_not_reply",
    "do.not.reply",
    "mailer-daemon",
    "mailer_daemon",
    "postmaster",
    "bounce",
    "bounces",
    "autoreply",
    "auto-reply",
    "unsubscribe",
)

# 主联系邮箱高价值前缀（按优先级排序）
PRIMARY_EMAIL_PREFIX_RANK: dict[str, int] = {
    "contact": 1,
    "hello": 2,
    "info": 3,
    "sales": 4,
    "support": 5,
    "hi": 6,
    "team": 7,
    "help": 8,
    "business": 9,
    "partnerships": 10,
    "press": 11,
    "media": 12,
    "enquiries": 13,
    "inquiries": 14,
    "office": 15,
    "admin": 16,
}

# 结构化电话号码正则（用于正文，要求明确格式以降低误报）
BODY_PHONE_REGEX = re.compile(
    r"(?<!\d)"
    r"(?:"
    r"\+\d{1,3}[\s.\-]?(?:\(\d{1,4}\)[\s.\-]?)?\d{2,4}[\s.\-]?\d{2,4}(?:[\s.\-]?\d{2,5})?"
    r"|"
    r"\(\d{3}\)[\s.\-]?\d{3}[\s.\-]?\d{4}"
    r"|"
    r"(?:1[\s.\-])?\d{3}[\s.\-]\d{3}[\s.\-]\d{4}"
    r")"
    r"(?!\d)"
)

# 日期/版本号等常见非电话模式
DATE_LIKE_REGEX = re.compile(r"^\d{4}[\-./]\d{1,2}[\-./]\d{1,2}$")
VERSION_LIKE_REGEX = re.compile(r"^\d+\.\d+\.\d+(?:\.\d+)?$")

# 常见二级公共后缀（简化注册域名提取，避免依赖外部 PSL 包）
MULTI_PART_TLDS = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.nz",
        "co.jp",
        "or.jp",
        "ne.jp",
        "com.br",
        "com.cn",
        "com.hk",
        "com.tw",
        "com.sg",
        "co.in",
        "co.za",
        "com.mx",
        "com.ar",
        "co.kr",
        "co.il",
        "com.tr",
    }
)

# 高价值联系内页关键词与权重
CONTACT_PAGE_KEYWORDS: tuple[tuple[str, int], ...] = (
    ("contact-us", 100),
    ("contactus", 100),
    ("contact", 95),
    ("get-in-touch", 90),
    ("reach-us", 85),
    ("imprint", 80),
    ("impressum", 80),
    ("about-us", 75),
    ("aboutus", 75),
    ("about", 70),
    ("team", 65),
    ("company", 60),
    ("support", 55),
    ("sales", 55),
    ("help", 45),
    ("press", 45),
    ("legal", 40),
    ("privacy", 35),
)

# 常见静态资源后缀（内页发现时跳过）
STATIC_ASSET_EXTENSIONS = frozenset(
    {
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".svg",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".rar",
        ".mp4",
        ".mp3",
        ".mov",
        ".avi",
        ".css",
        ".js",
        ".json",
        ".xml",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".dmg",
        ".exe",
        ".apk",
    }
)

# 社交媒体平台域名映射
SOCIAL_PLATFORM_DOMAINS: dict[str, tuple[str, ...]] = {
    "linkedin": ("linkedin.com",),
    "twitter": ("twitter.com", "x.com"),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "youtube": ("youtube.com", "youtu.be"),
    "tiktok": ("tiktok.com",),
    "github": ("github.com",),
}

# 社交分享/追踪/非主页路径关键字
SOCIAL_IGNORE_PATH_FRAGMENTS = (
    "/sharer",
    "/share",
    "/sharearticle",
    "/intent/",
    "/dialog/",
    "/plugins/",
    "/widgets",
    "/tr",
    "/hashtag/",
    "/search",
    "/login",
    "/signup",
    "/sign_in",
    "/privacy",
    "/terms",
    "/policies",
    "/help",
    "/settings",
    "/home",
    "/explore",
    "/watch",
    "/embed/",
    "/feed",
    "/events/",
    "/marketplace",
    "/status/",
    "/statuses/",
    "/blob/",
    "/tree/",
    "/issues",
    "/pull/",
    "/pulls",
    "/commit/",
    "/releases",
    "/discussions",
    "/sponsors",
)

# 需要清理的追踪查询参数
TRACKING_QUERY_PREFIXES = ("utm_", "fbclid", "gclid", "ref", "src", "si", "s", "t")


# ---------------------------------------------------------------------------
# 数据模型
# ---------------------------------------------------------------------------


@dataclass
class ScraperConfig:
    """爬虫与提取配置。"""

    max_pages_per_domain: int = 3
    verify_mx: bool = True
    charge_only_if_contact_found: bool = True
    max_concurrency: int = 10
    request_timeout_secs: float = 12.0
    dns_timeout_secs: float = 4.0
    max_domains: int = 1000


@dataclass
class EmailDetail:
    """单条邮箱提取明细。"""

    email: str
    source_page: str
    mx_verified: bool | None = None
    is_domain_match: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "email": self.email,
            "sourcePage": self.source_page,
            "mxVerified": self.mx_verified,
            "isDomainMatch": self.is_domain_match,
        }


@dataclass
class SiteExtractionResult:
    """单个网站的完整联系信息提取结果。"""

    input_url: str
    normalized_url: str
    domain: str
    final_url: str = ""
    status: str = "ok"
    http_status: int | None = None
    error_message: str | None = None
    page_title: str = ""
    emails: list[str] = field(default_factory=list)
    email_details: list[EmailDetail] = field(default_factory=list)
    mx_verified_emails: list[str] = field(default_factory=list)
    primary_email: str | None = None
    primary_email_mx_verified: bool | None = None
    phones: list[str] = field(default_factory=list)
    socials: dict[str, list[str]] = field(
        default_factory=lambda: {k: [] for k in SOCIAL_PLATFORM_DOMAINS}
    )
    pages_crawled: list[str] = field(default_factory=list)
    extracted_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    @property
    def social_count(self) -> int:
        return sum(len(v) for v in self.socials.values())

    @property
    def contact_found(self) -> bool:
        return bool(self.emails or self.phones or self.social_count > 0)

    def to_dataset_item(self, charged: bool = False) -> dict[str, Any]:
        return {
            "inputUrl": self.input_url,
            "url": self.final_url or self.normalized_url,
            "domain": self.domain,
            "status": self.status,
            "httpStatus": self.http_status,
            "errorMessage": self.error_message,
            "pageTitle": self.page_title,
            "contactFound": self.contact_found,
            "charged": charged,
            "primaryEmail": self.primary_email,
            "primaryEmailMxVerified": self.primary_email_mx_verified,
            "emails": self.emails,
            "emailCount": len(self.emails),
            "mxVerifiedEmails": self.mx_verified_emails,
            "emailDetails": [d.to_dict() for d in self.email_details],
            "phones": self.phones,
            "phoneCount": len(self.phones),
            "socials": self.socials,
            "socialCount": self.social_count,
            "linkedin": self.socials.get("linkedin", []),
            "twitter": self.socials.get("twitter", []),
            "facebook": self.socials.get("facebook", []),
            "instagram": self.socials.get("instagram", []),
            "youtube": self.socials.get("youtube", []),
            "tiktok": self.socials.get("tiktok", []),
            "github": self.socials.get("github", []),
            "pagesCrawled": self.pages_crawled,
            "pagesCrawledCount": len(self.pages_crawled),
            "extractedAt": self.extracted_at,
        }


# ---------------------------------------------------------------------------
# URL / 域名规范化工具
# ---------------------------------------------------------------------------


def normalize_url(raw: str) -> str | None:
    """将用户输入的 URL 或纯域名规范化为标准 https:// URL。"""
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if not re.match(r"^https?://", cleaned, re.IGNORECASE):
        cleaned = f"https://{cleaned}"
    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or "." not in host or " " in host:
        return None
    # 过滤明显非法主机名字符
    if not re.match(r"^[a-z0-9.-]+$", host):
        return None

    scheme = parsed.scheme.lower() if parsed.scheme.lower() in ("http", "https") else "https"
    netloc = host
    if parsed.port and not (
        (scheme == "http" and parsed.port == 80)
        or (scheme == "https" and parsed.port == 443)
    ):
        netloc = f"{host}:{parsed.port}"
    path = parsed.path or "/"
    return urlunparse((scheme, netloc, path, "", parsed.query, ""))


def extract_domain(url_or_domain: str) -> str:
    """从 URL 或域名提取去 www. 后的小写主机名。"""
    norm = normalize_url(url_or_domain)
    if not norm:
        return ""
    host = (urlparse(norm).hostname or "").lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def get_base_domain(host: str) -> str:
    """提取简化注册主域（用于同域邮箱和同域链接匹配）。"""
    host = host.lower().strip().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


# ---------------------------------------------------------------------------
# Cloudflare 解码与邮箱清洗/提取
# ---------------------------------------------------------------------------


def decode_cfemail(hex_str: str) -> str | None:
    """解码 Cloudflare data-cfemail 十六进制 XOR 混淆字符串。"""
    if not hex_str or len(hex_str) < 4 or len(hex_str) % 2 != 0:
        return None
    try:
        key = int(hex_str[:2], 16)
        chars = [
            chr(int(hex_str[i : i + 2], 16) ^ key)
            for i in range(2, len(hex_str), 2)
        ]
        decoded = "".join(chars).strip()
        return decoded or None
    except ValueError:
        return None


def clean_email(raw: str) -> str | None:
    """清洗并校验单个候选邮箱，若属于垃圾/假邮箱则返回 None。"""
    if not raw or not isinstance(raw, str):
        return None
    candidate = unquote(unescape(raw)).strip()
    if candidate.lower().startswith("mailto:"):
        candidate = candidate[7:]
    # 去掉 query 参数（例如 ?subject=...）
    if "?" in candidate:
        candidate = candidate.split("?", 1)[0]
    # 去除首尾常见标点
    candidate = candidate.strip(" <>\"'()[]{},;:|\\/\t\r\n.")
    candidate = candidate.lower()

    if not candidate or "@" not in candidate or len(candidate) > 254:
        return None
    if not STRICT_EMAIL_REGEX.match(candidate):
        return None

    local, domain = candidate.rsplit("@", 1)
    if ".." in local or ".." in domain:
        return None

    tld = domain.rsplit(".", 1)[-1]
    if tld in INVALID_EMAIL_EXTENSIONS:
        return None

    # 过滤版本号/资源文件名误伤，例如 react@18.2.0 或 logo@2x.png
    if re.search(r"@\d+x\.", candidate):
        return None

    if domain in JUNK_EMAIL_DOMAINS:
        return None
    if any(domain.endswith(suffix) for suffix in JUNK_EMAIL_DOMAIN_SUFFIXES):
        return None

    # 过滤系统不可回复前缀（精确匹配或带分隔符前缀）
    for junk_prefix in JUNK_EMAIL_LOCAL_PREFIXES:
        if (
            local == junk_prefix
            or local.startswith(f"{junk_prefix}+")
            or local.startswith(f"{junk_prefix}.")
            or local.startswith(f"{junk_prefix}-")
            or local.startswith(f"{junk_prefix}_")
        ):
            return None

    return candidate


def extract_obfuscated_emails(text: str) -> list[str]:
    """从文本中提取 [at]/(at)/{at} 轻度混淆邮箱。"""
    results: list[str] = []
    for match in OBFUSCATED_EMAIL_REGEX.finditer(text):
        local = match.group(1)
        domain_raw = match.group(2)
        domain = re.sub(
            r"\s*(?:\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\})\s*",
            ".",
            domain_raw,
            flags=re.IGNORECASE,
        )
        domain = re.sub(r"\s*\.\s*", ".", domain)
        cleaned = clean_email(f"{local}@{domain}")
        if cleaned and cleaned not in results:
            results.append(cleaned)
    return results


def _iter_json_ld_objects(soup: BeautifulSoup) -> list[dict[str, Any]]:
    """安全解析页面中所有 JSON-LD 块并展开为字典列表。"""
    objects: list[dict[str, Any]] = []

    def _collect(node: Any) -> None:
        if isinstance(node, dict):
            objects.append(node)
            for value in node.values():
                _collect(value)
        elif isinstance(node, list):
            for item in node:
                _collect(item)

    for script in soup.find_all("script", attrs={"type": re.compile(r"ld\+json", re.I)}):
        raw_text = script.string or script.get_text() or ""
        raw_text = raw_text.strip()
        if not raw_text:
            continue
        try:
            data = json.loads(raw_text)
        except (json.JSONDecodeError, ValueError):
            continue
        _collect(data)
    return objects


def _extract_visible_text(soup: BeautifulSoup) -> str:
    """提取剔除 script/style/noscript/svg 后的可见正文文本。"""
    # 为避免修改调用方 soup，先复制一份轻量解析树或过滤标签
    text_parts: list[str] = []
    for element in soup.find_all(string=True):
        parent = element.parent
        if parent and parent.name in ("script", "style", "noscript", "svg", "template"):
            continue
        text = str(element).strip()
        if text:
            text_parts.append(text)
    return " ".join(text_parts)


def extract_emails_from_html(html: str, soup: BeautifulSoup | None = None) -> list[str]:
    """从 HTML 多源提取并去重清洗邮箱：mailto、Cloudflare cfemail、JSON-LD、正文与混淆。"""
    if soup is None:
        soup = BeautifulSoup(html, "lxml")

    found: list[str] = []

    def _add(raw_val: str | None) -> None:
        if not raw_val:
            return
        cleaned = clean_email(raw_val)
        if cleaned and cleaned not in found:
            found.append(cleaned)

    # 1. mailto: 链接与 Cloudflare email-protection 链接
    for a_tag in soup.find_all("a", href=True):
        href = str(a_tag.get("href") or "").strip()
        if href.lower().startswith("mailto:"):
            addr_part = href[7:].split("?", 1)[0]
            for piece in re.split(r"[,;]", addr_part):
                _add(piece)
        cf_match = CF_EMAIL_HREF_REGEX.search(href)
        if cf_match:
            decoded = decode_cfemail(cf_match.group(1))
            _add(decoded)

    # 2. Cloudflare data-cfemail 属性
    for cf_tag in soup.find_all(attrs={"data-cfemail": True}):
        hex_val = str(cf_tag.get("data-cfemail") or "").strip()
        decoded = decode_cfemail(hex_val)
        _add(decoded)

    # 3. JSON-LD email 字段
    for obj in _iter_json_ld_objects(soup):
        email_val = obj.get("email")
        if isinstance(email_val, str):
            _add(email_val)
        elif isinstance(email_val, list):
            for item in email_val:
                if isinstance(item, str):
                    _add(item)

    # 4. 页面可见正文中的标准邮箱与轻度混淆邮箱
    visible_text = _extract_visible_text(soup)
    for match in EMAIL_REGEX.finditer(visible_text):
        _add(match.group(1))
    for obf_email in extract_obfuscated_emails(visible_text):
        if obf_email not in found:
            found.append(obf_email)

    return found


def select_primary_email(
    details: list[EmailDetail],
    site_domain: str,
) -> EmailDetail | None:
    """根据同域优先、高价值前缀优先、MX 验证优先选择主联系邮箱。"""
    if not details:
        return None

    site_base = get_base_domain(site_domain) if site_domain else ""

    def _score(detail: EmailDetail) -> tuple[int, int, int]:
        local, domain = detail.email.rsplit("@", 1)
        # 1. MX 验证状态：True 优先于 None 优先于 False
        mx_rank = 0 if detail.mx_verified is True else (1 if detail.mx_verified is None else 2)
        # 2. 同域匹配优先
        is_same_domain = bool(site_base and get_base_domain(domain) == site_base)
        domain_rank = 0 if is_same_domain else 1
        # 3. 联系前缀优先级
        prefix_rank = PRIMARY_EMAIL_PREFIX_RANK.get(local, 50)
        return (mx_rank, domain_rank, prefix_rank)

    return min(details, key=_score)


# ---------------------------------------------------------------------------
# 电话号码提取与去噪
# ---------------------------------------------------------------------------


def clean_phone(raw: str, strict: bool = True) -> str | None:
    """清洗并验证电话号码，过滤日期、版本号、重复数字和过短/过长数字串。"""
    if not raw or not isinstance(raw, str):
        return None
    candidate = unquote(unescape(raw)).strip()
    if candidate.lower().startswith("tel:"):
        candidate = candidate[4:]
    # 去除分机号后缀（如 ext. 123）仅保留主号检查
    candidate = re.split(r"(?:ext\.?|x)\s*\d+", candidate, maxsplit=1, flags=re.I)[0]
    candidate = candidate.strip(" <>\"'[]{},;:|\\/\t\r\n")
    if not candidate:
        return None

    if DATE_LIKE_REGEX.match(candidate) or VERSION_LIKE_REGEX.match(candidate):
        return None

    has_plus = candidate.startswith("+")
    digits = re.sub(r"\D", "", candidate)
    if len(digits) < 7 or len(digits) > 15:
        return None

    # 过滤纯重复数字或明显假号
    if len(set(digits)) <= 2:
        return None
    if digits in ("1234567", "12345678", "123456789", "1234567890", "0123456789"):
        return None
    # 严格模式下（正文正则）过滤 8 位纯年份范围如 20202025
    if strict and len(digits) == 8 and digits.startswith(("19", "20")):
        return None

    # 保留原始清晰格式（折叠多余空白）
    formatted = re.sub(r"\s+", " ", candidate)
    if has_plus and not formatted.startswith("+"):
        formatted = f"+{formatted}"
    return formatted


def extract_phones_from_html(html: str, soup: BeautifulSoup | None = None) -> list[str]:
    """从 tel: 链接、JSON-LD 和正文结构化文本提取并去重电话号码。"""
    if soup is None:
        soup = BeautifulSoup(html, "lxml")

    phones: list[str] = []
    seen_digits: set[str] = set()

    def _add(raw_val: str | None, strict: bool = True) -> None:
        if not raw_val:
            return
        cleaned = clean_phone(raw_val, strict=strict)
        if not cleaned:
            return
        key = re.sub(r"\D", "", cleaned)
        if key not in seen_digits:
            seen_digits.add(key)
            phones.append(cleaned)

    # 1. tel: 链接（最高置信度）
    for a_tag in soup.find_all("a", href=True):
        href = str(a_tag.get("href") or "").strip()
        if href.lower().startswith("tel:"):
            _add(href, strict=False)

    # 2. JSON-LD telephone / phone 字段
    for obj in _iter_json_ld_objects(soup):
        for field_name in ("telephone", "phone"):
            val = obj.get(field_name)
            if isinstance(val, str):
                _add(val, strict=False)
            elif isinstance(val, list):
                for item in val:
                    if isinstance(item, str):
                        _add(item, strict=False)

    # 3. 可见正文中的结构化电话号码
    visible_text = _extract_visible_text(soup)
    for match in BODY_PHONE_REGEX.finditer(visible_text):
        _add(match.group(0), strict=True)

    return phones


# ---------------------------------------------------------------------------
# 社交媒体链接提取与去噪
# ---------------------------------------------------------------------------


def classify_and_clean_social_url(raw_url: str) -> tuple[str, str] | None:
    """识别并规范化社交媒体主页 URL，过滤分享链接和无效根路径。"""
    if not raw_url or not isinstance(raw_url, str):
        return None
    url = raw_url.strip()
    if url.startswith("//"):
        url = f"https:{url}"
    if not re.match(r"^https?://", url, re.IGNORECASE):
        return None

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return None

    matched_platform: str | None = None
    for platform, domains in SOCIAL_PLATFORM_DOMAINS.items():
        if any(host == d or host.endswith(f".{d}") for d in domains):
            matched_platform = platform
            break

    if not matched_platform:
        return None

    path = (parsed.path or "").strip()
    path_lower = path.lower()
    # 必须有具体路径（不能是平台首页）
    if not path or path == "/":
        return None
    # 过滤分享、登录、插件、追踪等非主页路径
    if any(frag in path_lower for frag in SOCIAL_IGNORE_PATH_FRAGMENTS):
        return None

    # 去掉追踪参数
    filtered_query = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=False)
        if not any(
            k.lower() == p or k.lower().startswith(p)
            for p in TRACKING_QUERY_PREFIXES
        )
    ]
    # 统一去除 www. 避免同一账号因 www 前缀不同产生重复
    clean_host = host[4:] if host.startswith("www.") else host
    clean_query = urlencode(filtered_query)
    clean_path = path.rstrip("/")
    normalized = urlunparse(("https", clean_host, clean_path, "", clean_query, ""))
    return matched_platform, normalized


def extract_socials_from_html(
    html: str, soup: BeautifulSoup | None = None
) -> dict[str, list[str]]:
    """从页面 <a href> 与 JSON-LD sameAs 中提取 7 大平台社媒链接。"""
    if soup is None:
        soup = BeautifulSoup(html, "lxml")

    socials: dict[str, list[str]] = {k: [] for k in SOCIAL_PLATFORM_DOMAINS}
    seen_lower: dict[str, set[str]] = {k: set() for k in SOCIAL_PLATFORM_DOMAINS}

    def _add(raw_url: str | None) -> None:
        if not raw_url:
            return
        res = classify_and_clean_social_url(raw_url)
        if not res:
            return
        platform, clean_url = res
        key = clean_url.lower()
        if key not in seen_lower[platform]:
            seen_lower[platform].add(key)
            socials[platform].append(clean_url)

    for a_tag in soup.find_all("a", href=True):
        _add(str(a_tag.get("href") or ""))

    for obj in _iter_json_ld_objects(soup):
        same_as = obj.get("sameAs")
        if isinstance(same_as, str):
            _add(same_as)
        elif isinstance(same_as, list):
            for item in same_as:
                if isinstance(item, str):
                    _add(item)

    return socials


def extract_page_title(soup: BeautifulSoup) -> str:
    """提取页面标题（优先 <title>，回退 og:title）。"""
    if soup.title and soup.title.string:
        title = re.sub(r"\s+", " ", soup.title.string).strip()
        if title:
            return title[:200]
    og_title = soup.find("meta", attrs={"property": "og:title"})
    if og_title and og_title.get("content"):
        title = re.sub(r"\s+", " ", str(og_title["content"])).strip()
        if title:
            return title[:200]
    return ""


# ---------------------------------------------------------------------------
# 高价值同域内页发现
# ---------------------------------------------------------------------------


def discover_contact_pages(
    base_url: str,
    html: str,
    max_additional_pages: int,
    soup: BeautifulSoup | None = None,
) -> list[str]:
    """从首页 HTML 自动发现最多 max_additional_pages 个高价值同域联系内页。"""
    if max_additional_pages <= 0:
        return []
    if soup is None:
        soup = BeautifulSoup(html, "lxml")

    base_parsed = urlparse(base_url)
    base_host = (base_parsed.hostname or "").lower()
    base_root = get_base_domain(base_host)
    base_norm_path = (base_parsed.path or "/").rstrip("/") or "/"

    scored_candidates: dict[str, int] = {}

    for a_tag in soup.find_all("a", href=True):
        href = str(a_tag.get("href") or "").strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue

        abs_url = urljoin(base_url, href)
        parsed = urlparse(abs_url)
        if parsed.scheme not in ("http", "https"):
            continue
        link_host = (parsed.hostname or "").lower()
        if not link_host:
            continue
        # 仅保留同主域链接（允许 www 与裸域互跳）
        if get_base_domain(link_host) != base_root:
            continue
        # 排除明显非网页子域（如 docs/blog/status 等不相关子域可保留主域与 www，其他子域降权或跳过）
        if link_host not in (base_host, f"www.{base_root}", base_root):
            continue

        path_clean = (parsed.path or "/").rstrip("/") or "/"
        if path_clean == base_norm_path:
            continue
        path_lower = path_clean.lower()
        if any(path_lower.endswith(ext) for ext in STATIC_ASSET_EXTENSIONS):
            continue
        # 避免过深路径（如文章页 /blog/2025/01/about-something）
        path_segments = [seg for seg in path_lower.split("/") if seg]
        if len(path_segments) > 3:
            continue

        anchor_text = re.sub(r"\s+", " ", a_tag.get_text(" ", strip=True)).lower()
        score = 0
        for kw, weight in CONTACT_PAGE_KEYWORDS:
            # 路径段精确命中得分最高
            if kw in path_segments:
                score = max(score, weight + 20)
            elif kw in path_lower:
                score = max(score, weight)
            elif kw in anchor_text and len(anchor_text) <= 40:
                score = max(score, weight - 10)

        if score <= 0:
            continue

        canonical = urlunparse((parsed.scheme, parsed.netloc, path_clean, "", "", ""))
        if canonical not in scored_candidates or score > scored_candidates[canonical]:
            scored_candidates[canonical] = score

    ranked = sorted(
        scored_candidates.items(),
        key=lambda kv: (-kv[1], len(kv[0]), kv[0]),
    )
    selected = [url for url, _ in ranked[:max_additional_pages]]

    # 若首页完全未发现联系内页链接，轻量补充 /contact 与 /about 作为探测候选
    if not selected and base_host:
        fallback_root = f"{base_parsed.scheme}://{base_parsed.netloc}"
        for fallback_path in ("/contact", "/about"):
            if len(selected) >= max_additional_pages:
                break
            candidate = f"{fallback_root}{fallback_path}"
            if candidate != base_url.rstrip("/"):
                selected.append(candidate)

    return selected


# ---------------------------------------------------------------------------
# 异步 MX 记录验证器
# ---------------------------------------------------------------------------


class AsyncMxVerifier:
    """基于 dnspython 的异步 MX 记录验证器，内置域名级内存缓存。"""

    def __init__(self, timeout_secs: float = 4.0) -> None:
        self._timeout_secs = timeout_secs
        self._cache: dict[str, bool] = {}
        self._lock = asyncio.Lock()
        self._resolver = dns.asyncresolver.Resolver()
        self._resolver.timeout = timeout_secs
        self._resolver.lifetime = timeout_secs

    async def has_valid_mx(self, domain: str) -> bool:
        """查询域名是否存在有效 MX 记录（排除 RFC 7505 Null MX '.'）。"""
        domain = domain.strip().lower().rstrip(".")
        if not domain:
            return False

        async with self._lock:
            if domain in self._cache:
                return self._cache[domain]

        is_valid = False
        try:
            answers = await self._resolver.resolve(domain, "MX")
            for rdata in answers:
                exchange = str(rdata.exchange).strip().rstrip(".")
                if exchange:
                    is_valid = True
                    break
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            dns.exception.DNSException,
            OSError,
        ):
            is_valid = False

        async with self._lock:
            self._cache[domain] = is_valid
        return is_valid


# ---------------------------------------------------------------------------
# 单站点多页异步抓取与汇总
# ---------------------------------------------------------------------------


async def _fetch_html(
    client: httpx.AsyncClient,
    url: str,
    timeout_secs: float,
) -> tuple[int | None, str, str | None, str | None]:
    """拉取单个页面 HTML，返回 (http_status, final_url, html_text, error_msg)。"""
    try:
        response = await client.get(
            url,
            headers=DEFAULT_HEADERS,
            timeout=timeout_secs,
            follow_redirects=True,
        )
        content_type = (response.headers.get("content-type") or "").lower()
        final_url = str(response.url)
        if response.status_code >= 400:
            return response.status_code, final_url, None, f"HTTP {response.status_code}"
        if content_type and not any(
            ct in content_type for ct in ("text/html", "application/xhtml", "text/plain")
        ):
            return response.status_code, final_url, None, f"Unsupported content-type: {content_type}"
        return response.status_code, final_url, response.text, None
    except httpx.TimeoutException:
        return None, url, None, "Request timed out"
    except httpx.HTTPError as exc:
        return None, url, None, f"HTTP error: {exc.__class__.__name__}"
    except Exception as exc:  # noqa: BLE001
        return None, url, None, f"Unexpected error: {exc.__class__.__name__}"


async def scrape_website(
    raw_url: str,
    http_client: httpx.AsyncClient,
    config: ScraperConfig,
    mx_verifier: AsyncMxVerifier | None = None,
) -> SiteExtractionResult:
    """对单个网站执行首页 + 高价值内页智能爬取，提取邮箱、电话、社媒并可选做 MX 验证。"""
    norm_url = normalize_url(raw_url)
    if not norm_url:
        return SiteExtractionResult(
            input_url=raw_url,
            normalized_url="",
            domain="",
            status="invalid_url",
            error_message="Invalid URL or domain format",
        )

    domain = extract_domain(norm_url)
    result = SiteExtractionResult(
        input_url=raw_url,
        normalized_url=norm_url,
        domain=domain,
    )

    # 1. 抓取首页
    http_status, final_url, home_html, error_msg = await _fetch_html(
        http_client, norm_url, config.request_timeout_secs
    )
    result.http_status = http_status
    result.final_url = final_url

    if not home_html:
        result.status = "error"
        result.error_message = error_msg or "Failed to fetch homepage"
        return result

    result.pages_crawled.append(final_url)
    # 若发生跨域重定向，更新主域以便正确识别同域邮箱
    final_domain = extract_domain(final_url)
    if final_domain:
        result.domain = final_domain

    home_soup = BeautifulSoup(home_html, "lxml")
    result.page_title = extract_page_title(home_soup)

    # 收集多页数据
    email_source_map: dict[str, str] = {}
    phone_seen_digits: set[str] = set()
    socials_seen: dict[str, set[str]] = {k: set() for k in SOCIAL_PLATFORM_DOMAINS}

    def _merge_page(page_url: str, html_text: str, soup: BeautifulSoup | None = None) -> None:
        if soup is None:
            soup = BeautifulSoup(html_text, "lxml")
        for email in extract_emails_from_html(html_text, soup=soup):
            if email not in email_source_map:
                email_source_map[email] = page_url
        for phone in extract_phones_from_html(html_text, soup=soup):
            digits = re.sub(r"\D", "", phone)
            if digits not in phone_seen_digits:
                phone_seen_digits.add(digits)
                result.phones.append(phone)
        page_socials = extract_socials_from_html(html_text, soup=soup)
        for platform, urls in page_socials.items():
            for s_url in urls:
                key = s_url.lower()
                if key not in socials_seen[platform]:
                    socials_seen[platform].add(key)
                    result.socials[platform].append(s_url)

    _merge_page(final_url, home_html, soup=home_soup)

    # 2. 发现并并发抓取高价值内页
    additional_budget = max(0, config.max_pages_per_domain - 1)
    if additional_budget > 0:
        subpage_urls = discover_contact_pages(
            final_url,
            home_html,
            max_additional_pages=additional_budget,
            soup=home_soup,
        )
        if subpage_urls:
            sub_results = await asyncio.gather(
                *(
                    _fetch_html(http_client, sub_url, config.request_timeout_secs)
                    for sub_url in subpage_urls
                )
            )
            for sub_status, sub_final_url, sub_html, _ in sub_results:
                if sub_html and sub_status and sub_status < 400:
                    if sub_final_url not in result.pages_crawled:
                        result.pages_crawled.append(sub_final_url)
                    _merge_page(sub_final_url, sub_html)

    # 3. 汇总邮箱与可选 MX 记录验证
    site_base = get_base_domain(result.domain)
    unique_email_domains = {e.rsplit("@", 1)[1] for e in email_source_map}
    mx_status_by_domain: dict[str, bool | None] = {}

    if config.verify_mx and unique_email_domains:
        verifier = mx_verifier or AsyncMxVerifier(timeout_secs=config.dns_timeout_secs)
        mx_checks = await asyncio.gather(
            *(verifier.has_valid_mx(d) for d in unique_email_domains)
        )
        for d, ok in zip(unique_email_domains, mx_checks):
            mx_status_by_domain[d] = ok

    for email, source_page in email_source_map.items():
        email_domain = email.rsplit("@", 1)[1]
        mx_ok = mx_status_by_domain.get(email_domain) if config.verify_mx else None
        is_match = bool(site_base and get_base_domain(email_domain) == site_base)
        detail = EmailDetail(
            email=email,
            source_page=source_page,
            mx_verified=mx_ok,
            is_domain_match=is_match,
        )
        result.email_details.append(detail)
        result.emails.append(email)
        if mx_ok is True:
            result.mx_verified_emails.append(email)

    primary = select_primary_email(result.email_details, result.domain)
    if primary:
        result.primary_email = primary.email
        result.primary_email_mx_verified = primary.mx_verified

    return result
