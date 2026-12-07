# VulnShop

Companion code for the book **[Secure by Default, 2027 Edition: the OWASP Top 10 in ASP.NET Core 10](https://leanpub.com/securebydefaultdotnet)**.

VulnShop is a small ASP.NET Core 10 minimal API shop (EF Core on SQLite, JWT bearer authentication) that is
**deliberately insecure**. Every chapter of the book adds one vulnerability, shows the attack step by step, fixes it,
and adds a test that fails on the vulnerable code and passes on the fix.

> **Never deploy VulnShop.** Not to a server, not to a demo environment, not "just for the weekend".
> Run the attacks only against your own local copy.

## Run it
Requirements: the [.NET 10 SDK](https://dotnet.microsoft.com/download).

```bash
cd src/VulnShop
dotnet run --urls http://localhost:5075
```

On startup it creates `vulnshop.db` and seeds three users (`alice`, `bob`, `admin`, password `<name>-password`).
Each chapter's requests are in `src/VulnShop/chNN.http`, ready for Visual Studio, Rider or the VS Code REST Client.

## Run the tests
```bash
dotnet test
```

## Find the code for a chapter
- `// VULNERABLE (chNN)` marks the bug from chapter NN, served under `/vulnerable/chNN/...`.
- `// FIX (chNN)` marks the fix, served under `/api/...`.
- Chapter 3 is about configuration, so both versions can't run side by side: set `Hardening:Enabled` to `false`
  (for example `dotnet run --Hardening:Enabled=false`) to start the misconfigured app, `true` (the default) for the fix.
- Chapter 4 is about the build, so its fix lives in the repository's `nuget.config` and `Directory.Build.props`.
  Run the dependency confusion demo offline with `samples/ch04-supply-chain/attack.sh vulnerable` (or `fixed`).

| Chapter | OWASP Top 10 2025 | Status |
|---|---|---|
| 1 | Threat modeling in 30 minutes (`docs/threat-model.md`) | available |
| 2 | A01 Broken Access Control | available |
| 3 | A02 Security Misconfiguration | available |
| 4 | A03 Software Supply Chain Failures (`nuget.config`, `Directory.Build.props`, `samples/ch04-supply-chain`) | available |
| 5 | A04 Cryptographic Failures (`samples/ch05-crypto`: forged token and cracking scripts) | available |
| 6 | A05 Injection (`src/VulnShop/ch06.http`: SQL injection, stored XSS, command injection) | available |
| 7 | A06 Insecure Design (`src/VulnShop/ch07.http`: coupon stacking, race conditions, rate limits) | available |
| 8 | A07 Authentication Failures (`src/VulnShop/ch08.http`: user enumeration, lockout, forged JWTs) | available |
| 9 | A08 Software or Data Integrity Failures (`src/VulnShop/ch09.http`, `samples/ch09-integrity`, `samples/ch09-pipeline`: deserialization gadget, unsigned webhooks, CI pipeline policy) | available |
| 10 | A09 Security Logging & Alerting Failures (`src/VulnShop/ch10.http`: secrets in logs, forged log lines, audit trail, security events) | available |
| 11 | A10 Mishandling of Exceptional Conditions (`src/VulnShop/ch11.http`: fail-open fraud check, half a transaction, leaked render slots, exception events) | available |
| 12 | Bonus: Securing AI Features (`src/VulnShop/ch12.http`: a tool with the server's hands, prompt injection from a review, a secret in the system prompt, a budget per question) | available |
| 13 | Case study: closing a pentest report (`docs/pentest-report.md`, `src/VulnShop/ch13.http`: address book BOLA, mass assignment, limits, internal fields) | available |
| B | Appendix B: Security in CI (`samples/appendix-b`: security analyzers, NuGet audit, ZAP API scan workflow) | available |

The explanations, the attacks walked through step by step and the checklists are in the book.
Follow [@matt_the_coder](https://x.com/matt_the_coder) for new chapters.

## License
The code is released under the MIT License (see `LICENSE`). The book text is not included and is not licensed here.
