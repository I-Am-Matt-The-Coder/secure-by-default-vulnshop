# VulnShop threat model

Living document, built in chapter 1 ("Threat modeling in 30 minutes") and updated by every chapter that fixes a threat.
`tests/VulnShop.Tests/Ch01ThreatModelTests.cs` reads the table below: every row marked `mitigated` must name a test
that exists, so the model cannot claim a fix that nobody verifies.

## 1. What are we working on?

- **Browser / mobile app** (untrusted): sends JSON to the API with a bearer token.
- **VulnShop API** (ASP.NET Core 10 minimal API): `/auth/token`, orders, checkout, admin, product image import.
- **SQLite database**: users (password hashes), orders (addresses), products (prices).
- **Receipt links**: anonymous "share your receipt" URLs that carry a token instead of a login.
- **External image hosts**: fetched by the server when a manager imports a product image.
- **Configuration**: `appsettings*.json` and environment variables, including the JWT signing key.

- **Fraud provider and warehouse** (chapter 11): external systems that checkout and cancellation call, and that can fail, refuse or time out.
- **Logs and metrics** (chapter 10): structured logs and security event counters, shipped to a log platform that many people and tools can read.

Trust boundaries: (B1) internet to API, (B2) API to database, (B3) API to external hosts, (B4) API to configuration and secrets, (B5) API to logs and monitoring.

## 2-3. What can go wrong, and what are we going to do about it?

Status values: `mitigated` (fix and test in VulnShop), `open` (planned, chapter named in Notes), `accepted` (risk accepted, reason in Notes).

| ID | STRIDE | Element | Threat | Mitigation | Status | Test | Notes |
|----|--------|---------|--------|------------|--------|------|-------|
| T1 | Tampering | Checkout (B1) | The client sends the unit price and pays whatever it wants | Prices come from the catalog; the request carries only product id and quantity | mitigated | Ch01CheckoutTests.Fixed_checkout_prices_items_from_the_catalog | ch01 |
| T2 | Tampering | Checkout (B1) | Negative or huge quantities lower the total or exhaust stock | Quantity 1-10, at most 20 lines, validated before use | mitigated | Ch01CheckoutTests.Fixed_checkout_rejects_out_of_range_quantities | ch01 |
| T3 | Spoofing | Checkout (B1) | An order is placed on behalf of another customer | The buyer comes from the token, never from the body | mitigated | Ch01CheckoutTests.Fixed_checkout_assigns_the_order_to_the_caller | ch01 |
| T4 | Information disclosure | Orders (B1) | A customer reads another customer's order by changing the id (IDOR) | Resource-based authorization, 404 to non-owners | mitigated | Ch02BrokenAccessControlTests.Fixed_customer_gets_404_for_another_customers_order | ch02 |
| T5 | Elevation of privilege | Admin (B1) | A customer calls admin endpoints directly | `AdminOnly` policy on the server | mitigated | Ch02BrokenAccessControlTests.Fixed_customer_is_forbidden_on_admin_endpoint | ch02 |
| T6 | Information disclosure | Image import (B3) | SSRF reaches internal endpoints or cloud metadata | Host allowlist, https only, no redirects, connect-time address check | mitigated | Ch02BrokenAccessControlTests.Fixed_image_import_rejects_disallowed_urls_before_any_request | ch02 |
| T7 | Spoofing | Token issuing (B4) | The JWT signing key leaks from configuration and anyone can mint admin tokens | Key from a secret store (user secrets, environment, Key Vault); startup refuses missing, short or published keys outside Development | mitigated | Ch05SigningKeyTests.Fixed_app_refuses_to_start_with_the_published_development_key | ch03, ch05 |
| T8 | Information disclosure | API errors (B1) | Stack traces, Swagger or detailed errors are exposed in production | Per-environment configuration; outside Development `UseExceptionHandler` writes a generic ProblemDetails with a trace id, and an `IExceptionHandler` counts every unhandled exception as a security event | mitigated | Ch11ExceptionalConditionsTests.Fixed_unhandled_exception_is_a_generic_problem_and_a_counted_event | ch03, ch11 |
| T9 | Spoofing | `/auth/token` (B1) | Password guessing and credential stuffing against the login endpoint, helped by different answers for unknown users and wrong passwords | One 401 for every failure (same hashing cost for unknown users), lockout after 5 failures for 5 minutes, sliding-window rate limit per client address | mitigated | Ch08AuthenticationFailuresTests.Fixed_login_locks_the_account_after_five_failures | ch08 (MFA or passkeys need Identity; see section 8.5) |
| T10 | Denial of service | Checkout (B1) | A script creates thousands of orders | Sliding-window rate limit per user, 429 with Retry-After | mitigated | Ch07InsecureDesignTests.Fixed_checkout_is_rate_limited_per_user | ch07 |
| T11 | Repudiation | Orders, admin (B2) | A customer or admin denies an action and nobody can prove it | Append-only audit trail (actor, action, target, time, trace id) saved in the same transaction as the change; security events with stable event ids | mitigated | Ch10LoggingAlertingTests.Fixed_role_change_is_recorded_in_the_audit_trail | ch10 (role changes today; every new privileged action adds its audit record) |
| T12 | Tampering | Dependencies | A compromised NuGet package runs inside the API | NuGet audit as build errors, lock files, package source mapping | mitigated | Ch04SupplyChainTests.Fixed_config_restores_the_internal_package | ch04 |
| T13 | Information disclosure | Users table (B2) | A leaked database reveals passwords, because they are stored as fast unsalted hashes | Identity PasswordHasher (salted PBKDF2); legacy hashes upgraded at login | mitigated | Ch05CryptographicFailuresTests.Fixed_registration_stores_salted_pbkdf2_hashes | ch05 |
| T14 | Information disclosure | Receipt links (B1) | A shared receipt link is edited to open another customer's receipt and address | Data Protection time-limited tokens with a purpose string | mitigated | Ch05CryptographicFailuresTests.Fixed_forged_receipt_token_returns_404 | ch05 |
| T15 | Information disclosure | Product search (B2) | Search text or sort column is pasted into SQL and returns or changes other tables | `FromSql` with parameters, sort column from an allowlist, length limit | mitigated | Ch06InjectionTests.Fixed_search_treats_the_payload_as_text | ch06 |
| T16 | Tampering | Review page (B1) | A review containing markup runs script in other customers' browsers (stored XSS) | Razor component output encoding, CSP from chapter 3 | mitigated | Ch06InjectionTests.Fixed_review_page_encodes_the_script | ch06 |
| T17 | Elevation of privilege | Order export (B4) | The archive name runs a shell command on the server | No shell: strict name pattern, archive built in-process | mitigated | Ch06InjectionTests.Fixed_export_rejects_a_name_with_shell_characters | ch06 |
| T18 | Tampering | Checkout coupons (B1, B2) | A once-per-customer coupon is stacked or reused (also by concurrent requests) until the order is free | One coupon per order; redemptions stored with a unique index on (coupon, customer) | mitigated | Ch07InsecureDesignTests.Fixed_concurrent_checkouts_redeem_a_coupon_only_once | ch07 |
| T19 | Information disclosure | Coupons (B1) | Personal coupon codes are guessed through an unlimited "is this code valid?" endpoint and used by other customers | Personal coupons bound to their customer, same 404 for "not yours" and "does not exist", per-user rate limit on the check | mitigated | Ch07InsecureDesignTests.Fixed_checkout_rejects_another_customers_personal_coupon | ch07 |
| T20 | Spoofing | Token validation (B1) | A forged, unsigned, expired or other-audience JWT is accepted and its role claim trusted | Explicit TokenValidationParameters: one algorithm, issuer, audience, required lifetime, 30-second clock skew | mitigated | Ch08AuthenticationFailuresTests.Fixed_scheme_rejects_an_unsigned_admin_token | ch08 |
| T21 | Tampering | Saved cart (B1) | A saved cart returned by the client names .NET types, and deserializing it runs their constructors and setters (insecure deserialization) | Cart protected with Data Protection (encrypted, authenticated, expiring, bound to the customer); System.Text.Json with an allowlist of derived types; CA2326-CA2330 as build errors | mitigated | Ch09IntegrityFailuresTests.Fixed_restore_rejects_a_cart_the_server_did_not_issue | ch09 |
| T22 | Spoofing | Payment webhook (B1) | Anyone who finds the webhook URL marks an order as paid, or replays a genuine delivery | HMAC-SHA256 signature over timestamp and raw body, constant-time comparison, 5-minute tolerance, event id processed once, amount checked against the order | mitigated | Ch09IntegrityFailuresTests.Fixed_webhook_rejects_an_unsigned_event | ch09 |
| T23 | Tampering | Build pipeline | A compromised third-party action, or a pull request run with secrets, changes what is built and shipped | Actions pinned to commit SHAs, read-only GITHUB_TOKEN by default, no pull_request_target with PR code, no untrusted expressions in scripts, signed build provenance | mitigated | Ch09IntegrityFailuresTests.Fixed_sample_workflow_passes_the_pipeline_policy | ch09 (VulnShop has no workflow of its own yet; the policy test checks any that is added) |
| T24 | Information disclosure | Logs (B5) | Passwords, tokens or customers' personal data are written to the logs, where many more people and systems can read them than the database | Named security events with constant templates; personal data classified and pseudonymized (HMAC), secrets erased; never log request objects or tokens | mitigated | Ch10LoggingAlertingTests.Fixed_login_never_logs_the_password_the_token_or_the_user_name | ch10 |
| T25 | Tampering | Logs (B5) | User input with line breaks forges log entries that mislead an investigation | Constant message templates (CA2254 as an error), values as structured parameters, JSON console logs outside Development | mitigated | Ch10LoggingAlertingTests.Fixed_login_keeps_the_template_constant_and_the_forged_text_out_of_the_log | ch10 |
| T26 | Tampering | Checkout fraud check (B3) | A request the fraud provider can't process (or a provider that is down or slow) skips the fraud check, because any exception approves the order (failing open) | Fail closed: specific exceptions and a timeout hold the order for review; the enum's zero value is Review; every failure is a security event | mitigated | Ch11ExceptionalConditionsTests.Fixed_checkout_holds_the_order_when_the_provider_refuses_the_request | ch11 |
| T27 | Tampering | Order cancellation (B2, B3) | A cancellation that fails halfway keeps the refund but not the cancellation, so a shipped order is refunded again on every attempt | Expected failures checked up front (409); the external call first; cancellation and refund in one transaction with a conditional update | mitigated | Ch11ExceptionalConditionsTests.Fixed_cancelling_a_shipped_order_changes_nothing | ch11 |
| T28 | Denial of service | Invoice rendering (B1) | Requests that make the PDF engine throw leak its two licensed slots, until every customer's invoice is refused | Language validated at the edge (400); slot released in `finally`; bounded wait with 503 and Retry-After | mitigated | Ch11ExceptionalConditionsTests.Fixed_failing_renders_still_release_their_slots | ch11 |

## 4. Did we do a good enough job?

- Every `mitigated` row has a test (enforced by `Ch01ThreatModelTests`).
- Every `open` row names the chapter, or the sprint in a real project, that will close it.
- Review this file when a feature crosses a trust boundary: new endpoint that takes ids or money, new outbound call, new secret, new role.
