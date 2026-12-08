# Website Email, Phone & Social Media Scraper

Extract MX-verified business emails, phone numbers, and social media profiles from any list of websites in seconds without launching a browser. You only pay when a website actually yields a contact: empty results and unreachable pages are never charged.

## Why This Contact Scraper Beats Browser-Based Extractors

Most email extractors on Apify Store spin up heavy headless browsers, burn through compute units, and charge you per page crawled even when a site returns zero contacts. This Actor is engineered from the ground up for lead generation teams, cold outreach agencies, and B2B enrichment pipelines:

- **Fair Pay-Per-Event billing (`contact-extracted`)**: With `chargeOnlyIfContactFound: true` (default), a charge event fires only if at least one email, phone number, or social profile is found for a domain. Zero contacts found means zero charge.
- **Zero-browser speed at 512 MB RAM**: Built on async `httpx` (HTTP/2) and `lxml`, crawling hundreds of domains in parallel with minimal memory and platform cost.
- **Smart multi-page discovery**: Automatically crawls the homepage plus up to `maxPagesPerDomain` (default `3`, configurable `1-10`) high-value same-domain subpages such as `/contact`, `/contact-us`, `/about`, `/about-us`, `/team`, `/imprint`, `/privacy`, and `/support`.
- **De-obfuscated, noise-free email extraction**: Captures `mailto:` links, visible body text, Cloudflare `data-cfemail` and `/cdn-cgi/l/email-protection` strings, JSON-LD `email` fields, and `[at]` / `(at)` obfuscations. Automatically strips junk and system addresses (`.png`, `.jpg`, `.svg`, `.webp`, `@sentry.io`, `@example.com`, `@wixpress.com`, `@w3.org`, `noreply@`, `no-reply@`).
- **Built-in DNS MX verification**: Uses `dnspython` to check whether every extracted email domain has valid MX records (`mxVerified: true/false`) and ranks the best `primaryEmail` (prioritizing MX-valid, same-domain `contact@`, `hello@`, `info@`, `sales@`, and `support@` addresses).
- **Phone numbers and 7 social platforms**: Extracts `tel:` links, JSON-LD phone fields, and structured body numbers with date/version filtering, plus clean profile URLs for LinkedIn, X/Twitter, Facebook, Instagram, YouTube, TikTok, and GitHub (filtering out share dialogs, tweets, and tracking parameters).

## Input Configuration

```json
{
    "startUrls": [
        { "url": "https://apify.com" },
        { "url": "https://supabase.com" },
        { "url": "https://cal.com" }
    ],
    "maxPagesPerDomain": 3,
    "verifyMx": true,
    "chargeOnlyIfContactFound": true,
    "maxConcurrency": 10,
    "requestTimeoutSecs": 12
}
```

### Input Parameters

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `startUrls` | Array | 3 sample sites | List of website URLs to crawl (Apify request list format). |
| `domains` | Array | `[]` | Optional simple list of plain domains or URLs (e.g. `stripe.com`). |
| `maxPagesPerDomain` | Integer | `3` | Total pages to crawl per domain (`1` to `10`), including homepage and contact/about subpages. |
| `verifyMx` | Boolean | `true` | Perform async DNS MX lookup for each extracted email domain. |
| `chargeOnlyIfContactFound` | Boolean | `true` | Only trigger the `contact-extracted` billing event if at least one email, phone, or social link is found. |
| `maxConcurrency` | Integer | `10` | Number of domains processed concurrently (`1` to `30`). |
| `requestTimeoutSecs` | Number | `12` | Per-page HTTP request timeout in seconds (`3` to `30`). |
| `maxDomains` | Integer | `1000` | Maximum unique domains to process per run (`1` to `5000`). |

## Output Example

Each domain produces one clean, CRM-ready JSON record (exportable to CSV, Excel, JSON, or webhooks for Clay, Make, n8n, HubSpot, and Smartlead):

```json
{
    "inputUrl": "https://apify.com",
    "url": "https://apify.com/",
    "domain": "apify.com",
    "status": "ok",
    "httpStatus": 200,
    "errorMessage": null,
    "pageTitle": "Apify: Full-stack web scraping and data extraction platform",
    "contactFound": true,
    "charged": true,
    "primaryEmail": "hello@apify.com",
    "primaryEmailMxVerified": true,
    "emails": [
        "support@apify.com",
        "hello@apify.com"
    ],
    "emailCount": 2,
    "mxVerifiedEmails": [
        "support@apify.com",
        "hello@apify.com"
    ],
    "emailDetails": [
        {
            "email": "support@apify.com",
            "sourcePage": "https://apify.com/contact",
            "mxVerified": true,
            "isDomainMatch": true
        },
        {
            "email": "hello@apify.com",
            "sourcePage": "https://apify.com/contact",
            "mxVerified": true,
            "isDomainMatch": true
        }
    ],
    "phones": [],
    "phoneCount": 0,
    "socials": {
        "linkedin": [
            "https://linkedin.com/company/apify"
        ],
        "twitter": [
            "https://x.com/apify"
        ],
        "facebook": [],
        "instagram": [],
        "youtube": [
            "https://youtube.com/apify"
        ],
        "tiktok": [
            "https://tiktok.com/@apifytech",
            "https://tiktok.com/@apifyoffice"
        ],
        "github": [
            "https://github.com/apify/agent-skills",
            "https://github.com/apify/crawlee",
            "https://github.com/apify"
        ]
    },
    "socialCount": 8,
    "linkedin": [
        "https://linkedin.com/company/apify"
    ],
    "twitter": [
        "https://x.com/apify"
    ],
    "facebook": [],
    "instagram": [],
    "youtube": [
        "https://youtube.com/apify"
    ],
    "tiktok": [
        "https://tiktok.com/@apifytech",
        "https://tiktok.com/@apifyoffice"
    ],
    "github": [
        "https://github.com/apify/agent-skills",
        "https://github.com/apify/crawlee",
        "https://github.com/apify"
    ],
    "pagesCrawled": [
        "https://apify.com/",
        "https://apify.com/contact",
        "https://apify.com/contact-sales"
    ],
    "pagesCrawledCount": 3,
    "extractedAt": "2026-12-08T02:58:00+00:00"
}
```

A run-level summary is also saved to the default Key-Value Store under the `SUMMARY` key, reporting total processed domains, contacts found, charged events, and total emails/phones/socials extracted.

## Local Development & Testing

```bash
pip install -r requirements.txt
python -m unittest discover -s tests -v
```
