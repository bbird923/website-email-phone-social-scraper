"""网站联系信息提取引擎与公平 PPE 计费逻辑全量单元测试（unittest）。"""

from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import dns.resolver
import httpx

from src.extractor import (
    AsyncMxVerifier,
    EmailDetail,
    ScraperConfig,
    classify_and_clean_social_url,
    clean_email,
    clean_phone,
    decode_cfemail,
    discover_contact_pages,
    extract_domain,
    extract_emails_from_html,
    extract_obfuscated_emails,
    extract_phones_from_html,
    extract_socials_from_html,
    get_base_domain,
    normalize_url,
    scrape_website,
    select_primary_email,
)
from src.main import build_scraper_config, extract_unique_urls, run_extraction_batch


def _encode_cfemail(email: str, key: int = 0x2A) -> str:
    """辅助函数：生成 Cloudflare XOR 混淆十六进制字符串。"""
    return f"{key:02x}" + "".join(f"{ord(ch) ^ key:02x}" for ch in email)


class TestUrlAndDomainNormalization(unittest.TestCase):
    """URL 与域名规范化测试。"""

    def test_normalize_plain_domain(self) -> None:
        self.assertEqual(normalize_url("stripe.com"), "https://stripe.com/")

    def test_normalize_preserves_http_and_path(self) -> None:
        self.assertEqual(
            normalize_url("http://Example.ORG/contact?ref=1"),
            "http://example.org/contact?ref=1",
        )

    def test_normalize_invalid_inputs(self) -> None:
        self.assertIsNone(normalize_url(""))
        self.assertIsNone(normalize_url("not a domain"))
        self.assertIsNone(normalize_url("localhost"))

    def test_extract_domain_strips_www(self) -> None:
        self.assertEqual(extract_domain("https://www.Apify.com/contact"), "apify.com")

    def test_get_base_domain_handles_multi_part_tld(self) -> None:
        self.assertEqual(get_base_domain("www.sales.acme.co.uk"), "acme.co.uk")
        self.assertEqual(get_base_domain("blog.stripe.com"), "stripe.com")


class TestCloudflareAndEmailExtraction(unittest.TestCase):
    """Cloudflare 解码、混淆解码、多源提取与垃圾过滤测试。"""

    def test_decode_cfemail_valid(self) -> None:
        encoded = _encode_cfemail("hello@acme.io", key=0x3F)
        self.assertEqual(decode_cfemail(encoded), "hello@acme.io")

    def test_decode_cfemail_invalid_hex(self) -> None:
        self.assertIsNone(decode_cfemail(""))
        self.assertIsNone(decode_cfemail("zz12"))
        self.assertIsNone(decode_cfemail("abc"))

    def test_clean_email_strips_mailto_and_query(self) -> None:
        self.assertEqual(
            clean_email("mailto:Sales@Acme.io?subject=Hello%20Team"),
            "sales@acme.io",
        )

    def test_clean_email_filters_asset_extensions(self) -> None:
        for junk in (
            "hero@2x.png",
            "banner@3x.jpg",
            "icon@dark.svg",
            "photo@mobile.webp",
            "bundle@1.0.js",
            "font@v2.woff2",
        ):
            self.assertIsNone(clean_email(junk), f"Should filter asset email: {junk}")

    def test_clean_email_filters_junk_domains(self) -> None:
        for junk in (
            "abc123@sentry.io",
            "id@ingest.us.sentry.io",
            "user@example.com",
            "error@sentry-next.wixpress.com",
            "spec@w3.org",
            "test@schema.org",
        ):
            self.assertIsNone(clean_email(junk), f"Should filter junk domain: {junk}")

    def test_clean_email_filters_noreply_prefixes(self) -> None:
        for junk in (
            "noreply@acme.io",
            "no-reply@acme.io",
            "donotreply@acme.io",
            "do-not-reply@acme.io",
            "no-reply+alerts@acme.io",
            "mailer-daemon@acme.io",
        ):
            self.assertIsNone(clean_email(junk), f"Should filter system prefix: {junk}")

    def test_extract_obfuscated_emails(self) -> None:
        text = (
            "Reach us at founders [at] rocketlab [dot] io or "
            "support (at) rocketlab.io or press{at}rocketlab(dot)co.uk."
        )
        emails = extract_obfuscated_emails(text)
        self.assertEqual(
            emails,
            [
                "founders@rocketlab.io",
                "support@rocketlab.io",
                "press@rocketlab.co.uk",
            ],
        )

    def test_extract_emails_from_html_multi_source(self) -> None:
        cf_hex = _encode_cfemail("hidden@acme.io", key=0x55)
        cf_href_hex = _encode_cfemail("link@acme.io", key=0x19)
        html = f"""
        <html>
          <head>
            <script type="application/ld+json">
              {{
                "@context": "https://schema.org",
                "@type": "Organization",
                "name": "Acme",
                "contactPoint": [
                  {{"@type": "ContactPoint", "email": "mailto:jsonld@acme.io"}}
                ]
              }}
            </script>
          </head>
          <body>
            <a href="mailto:hello@acme.io, sales@acme.io?subject=Demo">Email us</a>
            <span class="__cf_email__" data-cfemail="{cf_hex}">[email protected]</span>
            <a href="/cdn-cgi/l/email-protection#{cf_href_hex}">Protected</a>
            <p>General inquiries: info [at] acme [dot] io or body@acme.io</p>
            <p>Junk: noreply@acme.io user@example.com logo@2x.png err@sentry.io</p>
          </body>
        </html>
        """
        emails = extract_emails_from_html(html)
        self.assertEqual(
            set(emails),
            {
                "hello@acme.io",
                "sales@acme.io",
                "link@acme.io",
                "hidden@acme.io",
                "jsonld@acme.io",
                "body@acme.io",
                "info@acme.io",
            },
        )

    def test_select_primary_email_prioritizes_mx_domain_and_prefix(self) -> None:
        details = [
            EmailDetail("random@gmail.com", "https://acme.io/", mx_verified=True, is_domain_match=False),
            EmailDetail("legal@acme.io", "https://acme.io/privacy", mx_verified=True, is_domain_match=True),
            EmailDetail("hello@acme.io", "https://acme.io/contact", mx_verified=True, is_domain_match=True),
            EmailDetail("contact@acme.io", "https://acme.io/contact", mx_verified=False, is_domain_match=True),
        ]
        primary = select_primary_email(details, "acme.io")
        self.assertIsNotNone(primary)
        assert primary is not None
        # contact@acme.io 虽然前缀更高，但 MX 未通过，因此应选 MX 通过的同域 hello@acme.io
        self.assertEqual(primary.email, "hello@acme.io")


class TestPhoneAndSocialExtraction(unittest.TestCase):
    """电话号码与社交媒体提取及去噪测试。"""

    def test_clean_phone_valid_and_invalid(self) -> None:
        self.assertEqual(clean_phone("tel:+1 (415) 555-0199", strict=False), "+1 (415) 555-0199")
        self.assertEqual(clean_phone("+44 20 7946 0958"), "+44 20 7946 0958")
        self.assertIsNone(clean_phone("2025-12-31"))
        self.assertIsNone(clean_phone("1.2.3.4"))
        self.assertIsNone(clean_phone("0000000000"))
        self.assertIsNone(clean_phone("12345"))

    def test_extract_phones_from_html_multi_source_and_dedup(self) -> None:
        html = """
        <html>
          <head>
            <script type="application/ld+json">
              {"@type": "LocalBusiness", "telephone": "+1-415-555-0199"}
            </script>
          </head>
          <body>
            <a href="tel:+1 (415) 555-0199">Call HQ</a>
            <p>UK Office: +44 20 7946 0958 | Date: 2026-04-15 | Version: 3.13.1.0</p>
            <p>US Support: (800) 555-2345</p>
          </body>
        </html>
        """
        phones = extract_phones_from_html(html)
        self.assertEqual(len(phones), 3)
        self.assertIn("+1 (415) 555-0199", phones)
        self.assertIn("+44 20 7946 0958", phones)
        self.assertIn("(800) 555-2345", phones)

    def test_classify_and_clean_social_url_filters_noise(self) -> None:
        self.assertEqual(
            classify_and_clean_social_url("https://www.linkedin.com/company/acme/?utm_source=web"),
            ("linkedin", "https://linkedin.com/company/acme"),
        )
        self.assertEqual(
            classify_and_clean_social_url("https://x.com/acme_hq?s=20"),
            ("twitter", "https://x.com/acme_hq"),
        )
        # 分享弹窗、单条推文、代码文件、平台根路径均应过滤
        self.assertIsNone(classify_and_clean_social_url("https://twitter.com/intent/tweet?text=hi"))
        self.assertIsNone(classify_and_clean_social_url("https://x.com/someone/status/123456789"))
        self.assertIsNone(classify_and_clean_social_url("https://www.facebook.com/sharer/sharer.php?u=x"))
        self.assertIsNone(classify_and_clean_social_url("https://github.com/acme/repo/blob/main/README.md"))
        self.assertIsNone(classify_and_clean_social_url("https://instagram.com/"))

    def test_extract_socials_all_seven_platforms_and_json_ld(self) -> None:
        html = """
        <html>
          <head>
            <script type="application/ld+json">
              {
                "@type": "Organization",
                "sameAs": [
                  "https://www.tiktok.com/@acmeofficial",
                  "https://www.linkedin.com/company/acme/"
                ]
              }
            </script>
          </head>
          <body>
            <a href="https://linkedin.com/company/acme">LI</a>
            <a href="https://x.com/acme">X</a>
            <a href="https://facebook.com/acmehq">FB</a>
            <a href="https://instagram.com/acmehq">IG</a>
            <a href="https://youtube.com/@acmehq">YT</a>
            <a href="https://github.com/acme">GH</a>
          </body>
        </html>
        """
        socials = extract_socials_from_html(html)
        self.assertEqual(socials["linkedin"], ["https://linkedin.com/company/acme"])
        self.assertEqual(socials["twitter"], ["https://x.com/acme"])
        self.assertEqual(socials["facebook"], ["https://facebook.com/acmehq"])
        self.assertEqual(socials["instagram"], ["https://instagram.com/acmehq"])
        self.assertEqual(socials["youtube"], ["https://youtube.com/@acmehq"])
        self.assertEqual(socials["tiktok"], ["https://tiktok.com/@acmeofficial"])
        self.assertEqual(socials["github"], ["https://github.com/acme"])


class TestSubpageDiscovery(unittest.TestCase):
    """高价值同域内页发现测试。"""

    def test_discover_contact_pages_ranks_priority_and_filters_external(self) -> None:
        html = """
        <html><body>
          <a href="/privacy">Privacy Policy</a>
          <a href="/about-us">About Us</a>
          <a href="/contact-us">Contact Us</a>
          <a href="/team">Team</a>
          <a href="/brochure.pdf">Contact PDF</a>
          <a href="https://external.com/contact">External Contact</a>
          <a href="/blog/2025/01/02/about-our-launch">Deep Blog Post</a>
        </body></html>
        """
        pages = discover_contact_pages("https://acme.io/", html, max_additional_pages=2)
        self.assertEqual(pages, ["https://acme.io/contact-us", "https://acme.io/about-us"])

    def test_discover_contact_pages_fallback_when_none_found(self) -> None:
        html = "<html><body><a href='/pricing'>Pricing</a></body></html>"
        pages = discover_contact_pages("https://acme.io/", html, max_additional_pages=2)
        self.assertEqual(pages, ["https://acme.io/contact", "https://acme.io/about"])

    def test_discover_contact_pages_zero_budget(self) -> None:
        html = "<html><body><a href='/contact'>Contact</a></body></html>"
        self.assertEqual(discover_contact_pages("https://acme.io/", html, 0), [])


class TestAsyncMxVerifier(unittest.IsolatedAsyncioTestCase):
    """异步 MX 验证器 mock 与缓存测试。"""

    async def test_mx_valid_and_cached(self) -> None:
        verifier = AsyncMxVerifier(timeout_secs=2.0)
        fake_rdata = SimpleNamespace(exchange="aspmx.l.google.com.")
        verifier._resolver.resolve = AsyncMock(return_value=[fake_rdata])

        first = await verifier.has_valid_mx("acme.io")
        second = await verifier.has_valid_mx("ACME.IO")
        self.assertTrue(first)
        self.assertTrue(second)
        # 命中缓存，只调用一次 DNS 解析
        self.assertEqual(verifier._resolver.resolve.await_count, 1)

    async def test_mx_null_record_returns_false(self) -> None:
        verifier = AsyncMxVerifier(timeout_secs=2.0)
        verifier._resolver.resolve = AsyncMock(return_value=[SimpleNamespace(exchange=".")])
        self.assertFalse(await verifier.has_valid_mx("parked.io"))

    async def test_mx_nxdomain_returns_false(self) -> None:
        verifier = AsyncMxVerifier(timeout_secs=2.0)
        verifier._resolver.resolve = AsyncMock(side_effect=dns.resolver.NXDOMAIN())
        self.assertFalse(await verifier.has_valid_mx("nonexistent.invalid"))


class TestScrapeWebsiteAndFairBilling(unittest.IsolatedAsyncioTestCase):
    """多页端到端抓取与公平 PPE 计费逻辑测试。"""

    async def test_scrape_website_merges_homepage_and_contact_subpage(self) -> None:
        pages = {
            "https://acme.io/": (
                200,
                "<html><head><title>Acme Corp</title></head><body>"
                "<a href='/contact'>Contact</a>"
                "<a href='https://x.com/acme'>X</a>"
                "</body></html>",
            ),
            "https://acme.io/contact": (
                200,
                "<html><body>"
                "<a href='mailto:hello@acme.io'>Hello</a>"
                "<a href='tel:+1 415 555 0100'>Call</a>"
                "</body></html>",
            ),
        }

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url in pages:
                status, body = pages[url]
                return httpx.Response(status, text=body, headers={"content-type": "text/html"})
            return httpx.Response(404, text="Not Found", headers={"content-type": "text/html"})

        verifier = MagicMock(spec=AsyncMxVerifier)
        verifier.has_valid_mx = AsyncMock(return_value=True)

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            res = await scrape_website(
                "acme.io",
                http_client=client,
                config=ScraperConfig(max_pages_per_domain=3, verify_mx=True),
                mx_verifier=verifier,
            )

        self.assertEqual(res.status, "ok")
        self.assertEqual(res.http_status, 200)
        self.assertEqual(res.page_title, "Acme Corp")
        self.assertEqual(res.primary_email, "hello@acme.io")
        self.assertTrue(res.primary_email_mx_verified)
        self.assertEqual(res.phones, ["+1 415 555 0100"])
        self.assertEqual(res.socials["twitter"], ["https://x.com/acme"])
        self.assertEqual(len(res.pages_crawled), 2)

    async def test_fair_billing_does_not_charge_empty_results(self) -> None:
        """核心卖点测试：空结果站点绝不调用 Actor.charge，抓到联系信息才扣费。"""

        def handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            if host == "hascontact.io":
                return httpx.Response(
                    200,
                    text="<html><body><a href='mailto:info@hascontact.io'>Mail</a></body></html>",
                    headers={"content-type": "text/html"},
                )
            if host == "empty.io":
                return httpx.Response(
                    200,
                    text="<html><body><p>Nothing here at all.</p></body></html>",
                    headers={"content-type": "text/html"},
                )
            return httpx.Response(500, text="Server Error", headers={"content-type": "text/html"})

        verifier = MagicMock(spec=AsyncMxVerifier)
        verifier.has_valid_mx = AsyncMock(return_value=True)

        pushed_items: list[dict] = []
        charge_mock = AsyncMock(return_value=SimpleNamespace(event_charge_limit_reached=False))
        push_mock = AsyncMock(side_effect=lambda item: pushed_items.append(item))
        set_value_mock = AsyncMock()

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            with (
                patch("src.main.Actor.charge", charge_mock),
                patch("src.main.Actor.push_data", push_mock),
                patch("src.main.Actor.set_value", set_value_mock),
            ):
                stats = await run_extraction_batch(
                    {
                        "startUrls": [
                            {"url": "https://hascontact.io"},
                            {"url": "https://empty.io"},
                            {"url": "https://broken.io"},
                        ],
                        "maxPagesPerDomain": 1,
                        "verifyMx": True,
                        "chargeOnlyIfContactFound": True,
                    },
                    http_client=client,
                    mx_verifier=verifier,
                )

        # 只有 hascontact.io 触发了 1 次 contact-extracted 计费事件
        self.assertEqual(charge_mock.await_count, 1)
        charge_mock.assert_awaited_once_with(event_name="contact-extracted", count=1)
        self.assertEqual(stats["chargedCount"], 1)
        self.assertEqual(stats["contactFoundCount"], 1)
        self.assertEqual(stats["emptyContactCount"], 2)

        by_domain = {item["domain"]: item for item in pushed_items}
        self.assertTrue(by_domain["hascontact.io"]["charged"])
        self.assertFalse(by_domain["empty.io"]["charged"])
        self.assertFalse(by_domain["broken.io"]["charged"])

    async def test_billing_when_charge_only_if_contact_found_disabled(self) -> None:
        """关闭 chargeOnlyIfContactFound 时，HTTP 200 成功抓取即计费，错误页仍不计费。"""

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "empty.io":
                return httpx.Response(200, text="<html><body>Empty</body></html>", headers={"content-type": "text/html"})
            return httpx.Response(404, text="Missing", headers={"content-type": "text/html"})

        charge_mock = AsyncMock(return_value=SimpleNamespace(event_charge_limit_reached=False))
        push_mock = AsyncMock()
        set_value_mock = AsyncMock()

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            with (
                patch("src.main.Actor.charge", charge_mock),
                patch("src.main.Actor.push_data", push_mock),
                patch("src.main.Actor.set_value", set_value_mock),
            ):
                stats = await run_extraction_batch(
                    {
                        "domains": ["empty.io", "missing.io"],
                        "maxPagesPerDomain": 1,
                        "verifyMx": False,
                        "chargeOnlyIfContactFound": False,
                    },
                    http_client=client,
                )

        self.assertEqual(charge_mock.await_count, 1)
        self.assertEqual(stats["chargedCount"], 1)

    async def test_billing_stops_gracefully_on_charge_limit(self) -> None:
        """达到 maxTotalChargeUsd 熔断上限时，停止继续计费。"""

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                text="<html><body><a href='mailto:hi@site.io'>Hi</a></body></html>",
                headers={"content-type": "text/html"},
            )

        charge_mock = AsyncMock(return_value=SimpleNamespace(event_charge_limit_reached=True))
        push_mock = AsyncMock()
        set_value_mock = AsyncMock()

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            with (
                patch("src.main.Actor.charge", charge_mock),
                patch("src.main.Actor.push_data", push_mock),
                patch("src.main.Actor.set_value", set_value_mock),
            ):
                stats = await run_extraction_batch(
                    {
                        "domains": ["a.io", "b.io", "c.io"],
                        "maxPagesPerDomain": 1,
                        "verifyMx": False,
                        "maxConcurrency": 1,
                    },
                    http_client=client,
                )

        self.assertTrue(stats["chargeLimitReached"])
        self.assertEqual(charge_mock.await_count, 1)


class TestInputParsing(unittest.TestCase):
    """输入解析与去重测试。"""

    def test_extract_unique_urls_merges_and_deduplicates_by_domain(self) -> None:
        urls = extract_unique_urls(
            {
                "startUrls": [
                    {"url": "https://apify.com"},
                    {"url": "https://www.apify.com/contact"},
                ],
                "domains": ["supabase.com", "https://cal.com, stripe.com"],
            }
        )
        self.assertEqual(
            urls,
            ["https://apify.com", "supabase.com", "https://cal.com", "stripe.com"],
        )

    def test_build_scraper_config_clamps_bounds(self) -> None:
        cfg = build_scraper_config(
            {
                "maxPagesPerDomain": 99,
                "maxConcurrency": 100,
                "requestTimeoutSecs": 1,
                "verifyMx": False,
                "chargeOnlyIfContactFound": False,
            }
        )
        self.assertEqual(cfg.max_pages_per_domain, 10)
        self.assertEqual(cfg.max_concurrency, 30)
        self.assertEqual(cfg.request_timeout_secs, 3.0)
        self.assertFalse(cfg.verify_mx)
        self.assertFalse(cfg.charge_only_if_contact_found)


if __name__ == "__main__":
    unittest.main()
