"""Apify Actor 主入口：输入规范化去重、零浏览器高并发多页提取与公平 PPE 计费。"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import httpx
from apify import Actor

from .extractor import (
    AsyncMxVerifier,
    ScraperConfig,
    extract_domain,
    normalize_url,
    scrape_website,
)

PPE_EVENT_NAME = "contact-extracted"
MAX_DOMAINS_HARD_LIMIT = 5000


def _split_raw_string(value: str) -> list[str]:
    parts: list[str] = []
    for line in value.replace(",", "\n").splitlines():
        item = line.strip()
        if item:
            parts.append(item)
    return parts


def extract_unique_urls(actor_input: dict[str, Any]) -> list[str]:
    """兼容 startUrls、urls 与 domains 多种输入格式，按规范化主机+路径保序去重。"""
    raw_items: list[str] = []

    for field_name in ("startUrls", "urls", "domains"):
        field_val = actor_input.get(field_name)
        if isinstance(field_val, list):
            for entry in field_val:
                if isinstance(entry, dict) and entry.get("url"):
                    raw_items.append(str(entry["url"]).strip())
                elif isinstance(entry, str):
                    raw_items.extend(_split_raw_string(entry))
        elif isinstance(field_val, str):
            raw_items.extend(_split_raw_string(field_val))

    unique_targets: list[str] = []
    seen_keys: set[str] = set()
    for raw in raw_items:
        norm = normalize_url(raw)
        if norm:
            # 按规范化域名去重，避免同一网站重复抓取计费
            key = extract_domain(norm) or norm.lower()
        else:
            key = raw.strip().lower()
        if not key or key in seen_keys:
            continue
        seen_keys.add(key)
        unique_targets.append(raw.strip())

    return unique_targets


def build_scraper_config(actor_input: dict[str, Any]) -> ScraperConfig:
    """解析并校验 Actor 输入参数，约束在安全边界内。"""
    max_pages = int(actor_input.get("maxPagesPerDomain", 3) or 3)
    max_pages = max(1, min(10, max_pages))

    verify_mx = bool(actor_input.get("verifyMx", True))
    charge_only_if_contact_found = bool(
        actor_input.get("chargeOnlyIfContactFound", True)
    )

    max_concurrency = int(actor_input.get("maxConcurrency", 10) or 10)
    max_concurrency = max(1, min(30, max_concurrency))

    request_timeout = float(actor_input.get("requestTimeoutSecs", 12.0) or 12.0)
    request_timeout = max(3.0, min(30.0, request_timeout))

    dns_timeout = float(actor_input.get("dnsTimeoutSecs", 4.0) or 4.0)
    dns_timeout = max(1.0, min(15.0, dns_timeout))

    max_domains = int(actor_input.get("maxDomains", 1000) or 1000)
    max_domains = max(1, min(MAX_DOMAINS_HARD_LIMIT, max_domains))

    return ScraperConfig(
        max_pages_per_domain=max_pages,
        verify_mx=verify_mx,
        charge_only_if_contact_found=charge_only_if_contact_found,
        max_concurrency=max_concurrency,
        request_timeout_secs=request_timeout,
        dns_timeout_secs=dns_timeout,
        max_domains=max_domains,
    )


async def run_extraction_batch(
    actor_input: dict[str, Any],
    http_client: httpx.AsyncClient | None = None,
    mx_verifier: AsyncMxVerifier | None = None,
) -> dict[str, Any]:
    """执行整批网站联系信息提取，按公平 PPE 规则计费并输出 SUMMARY。"""
    started_at = time.monotonic()
    config = build_scraper_config(actor_input)
    targets = extract_unique_urls(actor_input)

    if len(targets) > config.max_domains:
        Actor.log.info(
            f"Truncating target list from {len(targets)} to maxDomains={config.max_domains}."
        )
        targets = targets[: config.max_domains]

    stats: dict[str, Any] = {
        "totalTargets": len(targets),
        "processedCount": 0,
        "successCount": 0,
        "errorCount": 0,
        "contactFoundCount": 0,
        "emptyContactCount": 0,
        "chargedCount": 0,
        "totalEmailsFound": 0,
        "totalPhonesFound": 0,
        "totalSocialsFound": 0,
        "chargeLimitReached": False,
        "durationSecs": 0.0,
    }

    if not targets:
        Actor.log.warning("No valid URLs or domains provided in input.")
        stats["durationSecs"] = round(time.monotonic() - started_at, 2)
        await Actor.set_value("SUMMARY", stats)
        return stats

    Actor.log.info(
        f"Starting contact extraction for {len(targets)} target(s) "
        f"[maxPagesPerDomain={config.max_pages_per_domain}, "
        f"verifyMx={config.verify_mx}, "
        f"chargeOnlyIfContactFound={config.charge_only_if_contact_found}, "
        f"concurrency={config.max_concurrency}]."
    )

    owns_http = http_client is None
    if http_client is None:
        limits = httpx.Limits(
            max_connections=config.max_concurrency * 4,
            max_keepalive_connections=config.max_concurrency * 2,
        )
        http_client = httpx.AsyncClient(
            limits=limits,
            http2=True,
            verify=True,
            follow_redirects=True,
        )

    verifier = mx_verifier or AsyncMxVerifier(timeout_secs=config.dns_timeout_secs)

    semaphore = asyncio.Semaphore(config.max_concurrency)
    push_lock = asyncio.Lock()
    stop_event = asyncio.Event()

    async def _worker(raw_target: str) -> None:
        if stop_event.is_set():
            return
        async with semaphore:
            if stop_event.is_set():
                return
            result = await scrape_website(
                raw_url=raw_target,
                http_client=http_client,
                config=config,
                mx_verifier=verifier,
            )

        async with push_lock:
            if stop_event.is_set():
                return

            stats["processedCount"] += 1
            if result.status == "ok":
                stats["successCount"] += 1
            else:
                stats["errorCount"] += 1

            if result.contact_found:
                stats["contactFoundCount"] += 1
            else:
                stats["emptyContactCount"] += 1

            stats["totalEmailsFound"] += len(result.emails)
            stats["totalPhonesFound"] += len(result.phones)
            stats["totalSocialsFound"] += result.social_count

            # 公平 PPE 计费逻辑：默认仅当抓到至少 1 个邮箱、电话或社交链接时才计费
            should_charge = (
                result.contact_found
                if config.charge_only_if_contact_found
                else result.status == "ok"
            )

            charged = False
            charge_limit_reached = False
            if should_charge:
                charge_result = await Actor.charge(
                    event_name=PPE_EVENT_NAME,
                    count=1,
                )
                charged = True
                stats["chargedCount"] += 1
                charge_limit_reached = bool(
                    getattr(charge_result, "event_charge_limit_reached", False)
                )

            await Actor.push_data(result.to_dataset_item(charged=charged))

            if charge_limit_reached:
                stats["chargeLimitReached"] = True
                stop_event.set()
                Actor.log.info(
                    "Spending limit (maxTotalChargeUsd) reached. Stopping gracefully."
                )

    try:
        tasks = [asyncio.create_task(_worker(target)) for target in targets]
        await asyncio.gather(*tasks)
    finally:
        if owns_http:
            await http_client.aclose()

    stats["durationSecs"] = round(time.monotonic() - started_at, 2)
    await Actor.set_value("SUMMARY", stats)
    Actor.log.info(
        f"Extraction finished in {stats['durationSecs']}s: "
        f"processed={stats['processedCount']}, "
        f"contactFound={stats['contactFoundCount']}, "
        f"charged={stats['chargedCount']}, "
        f"emails={stats['totalEmailsFound']}, "
        f"phones={stats['totalPhonesFound']}, "
        f"socials={stats['totalSocialsFound']}."
    )
    return stats


async def main() -> None:
    """Apify Actor 标准异步生命周期入口。"""
    async with Actor:
        actor_input = await Actor.get_input() or {}
        await run_extraction_batch(actor_input)
