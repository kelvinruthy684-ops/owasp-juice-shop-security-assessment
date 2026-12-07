# Security Assessment Report
## OWASP Juice Shop 20.5.0 — Local Deliberately Vulnerable Lab

**Date:** 7 December 2026  
**Target:** `http://localhost:3000`  
**Version:** 20.5.0  
**Docker image digest:** `sha256:bf5cb00387fe6dee800d8171cd99ede78a9096d59aa88875d39ad48e9558148f`  
**Evidence format:** Text-only; no screenshots included.

## 1. Executive summary

Testing confirmed three distinct issues: SQL injection that completed the Login Admin challenge; an authenticated `/api/Users` request returning HTTP 200 and multiple user records (an earlier ordinary-customer test also returned HTTP 200 with 25 records); and an unauthenticated `/ftp/` directory listing exposing potentially sensitive filenames.

The tests were performed sequentially in the same local lab. The evidence does not establish that `/api/Users` data revealed the FTP path or credentials, or that SQL injection was technically required for the FTP exposure. Accordingly, this report describes a sequence of confirmed observations and a combined-risk scenario, not a fully proven dependent exploit chain.

## 2. Scope and evidence limitations

In scope: login flow, `/rest/user/whoami`, `/api/Users`, and `/ftp/` on the local Juice Shop instance.

Testing used Chrome and manual browser requests. No third-party systems were tested. No screenshots are included, as requested. An administrator bearer token and cookie were inadvertently exposed during testing and are intentionally omitted here. Actual user records and sensitive file contents are not reproduced. Source code was not inspected; code-level fixes below are recommendations, not verified descriptions of the exact vulnerable implementation.

## 3. Findings

### F-01 — SQL injection enables administrator login

**OWASP Top 10:2021:** A03 — Injection  
**Severity:** Critical (provisional)  
**CVSS v3.1:** 9.8 Critical  
**Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`

**Description and reproduction:** While logged out, the tester entered the following value in the login email field and submitted the form with a test password:

```text
' OR 1=1--
```

The application displayed the Login Admin challenge success message. A subsequent identity request returned HTTP 200 and identified the authenticated account as `admin@juice-sh.op`.

**HTTP evidence:**

```http
GET /rest/user/whoami HTTP/1.1
Host: localhost:3000
```

Observed: `HTTP/1.1 200 OK`. The identity corresponded to the administrator account. A second observed request, `GET /rest/user/whoami?fields=email`, also returned `200 OK`. The bearer token and cookie are deliberately excluded.

**Impact:** An unauthenticated remote attacker may bypass login and obtain an administrator session, potentially gaining access to privileged functions and data.

**CVSS rationale:** The provisional vector assumes network reachability, low complexity, no privileges or user interaction, unchanged scope, and high confidentiality, integrity, and availability impact. Validate the high-impact assumptions against actual administrative capabilities before finalizing the score.

**Remediation:**
- Use parameterized database queries or ORM methods with bound values; never concatenate user input into SQL.
- For Sequelize, use a lookup such as `User.findOne({ where: { email } })`.
- Verify the supplied password separately using bcrypt (or an appropriately configured password-hashing library).
- Add regression tests for SQL injection payloads and log suspicious login attempts without recording passwords or tokens.

### F-02 — User API returns multiple user records

**OWASP Top 10:2021:** A01 — Broken Access Control  
**Severity:** High (provisional)  
**CVSS v3.1:** 6.5 High  
**Vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`

**Description and reproduction:** During an earlier test using an ordinary customer session, `/api/Users` returned HTTP 200. A safe summary of that response showed 25 records and 11 field names. During the later administrator-session test, the same endpoint returned HTTP 200 and a `data` array containing multiple records.

**HTTP evidence:**

```http
GET /api/Users HTTP/1.1
Host: localhost:3000
```

Observed status: `HTTP/1.1 200 OK`.

Safe summary from the earlier ordinary-customer test:

```text
HTTP status: 200
Number of records: 25
Field count: 11
Field names included: id, username, email, role, deluxeToken,
lastLoginIp, profileImage, isActive, createdAt, updatedAt, deletedAt
```

Actual record values are not included. The later administrator-session response also contained multiple records.

**Impact:** If ordinary users can retrieve other users' records, the endpoint may expose account information beyond what is needed for the request. Field names such as `deluxeToken` and `lastLoginIp` warrant review; this report does not claim usable token or IP values were extracted.

**CVSS rationale:** The provisional vector assumes a network attacker with low-level authenticated access, low complexity, no user interaction, unchanged scope, high confidentiality impact, and no demonstrated integrity or availability impact. Recalculate if the actual exposed fields have a different sensitivity.

**Remediation:**
- Enforce authorization on the server for every `/api/Users` request.
- Add role-checking middleware before returning an administrative user listing.
- For ordinary users, return only the authenticated user's own record, based on the verified server-side identity.
- Use response DTOs/allowlists to omit password hashes, tokens, internal IP data, and other sensitive fields.
- Add automated tests for anonymous, ordinary-user, and administrator roles.

### F-03 — Public FTP directory exposes files

**OWASP Top 10:2021:** A05 — Security Misconfiguration  
**Severity:** Medium (provisional)  
**CVSS v3.1:** 5.3 Medium  
**Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`

**Description and reproduction:** Visiting `/ftp/` displayed a directory listing without authentication. The listing included `acquisitions.md`, `incident-support.kdbx`, `package.json.bak`, `coupons_2013.md.bak`, `suspicious_errors.yml`, and `announcement_encrypted.md`. The tester reported that `acquisitions.md` opened and contained confidential business information. Its contents are not reproduced.

**HTTP evidence:**

```http
GET /ftp/ HTTP/1.1
Host: localhost:3000
```

Observed result: an unauthenticated browser session displayed the directory listing and filenames above.

**Impact:** Public backup, incident-support, and business files may reveal internal information useful in later attacks. The contents of the `.kdbx` and backup files were not inspected or verified for secrets.

**CVSS rationale:** The provisional vector assumes unauthenticated network access, low complexity, no user interaction, unchanged scope, and low confidentiality impact. A higher score may be warranted if sensitive secrets or high-impact data are verified.

**Remediation:**
- Remove backup and operational files from public web directories.
- Disable directory indexing.
- Review and remove the `/ftp` static route from the server configuration (including the relevant static-file configuration in `server.ts`, if present).
- Store operational files outside the web root and serve only through authenticated, authorized handlers.
- Rotate any secrets found in exposed files and add deployment checks that prevent sensitive artifacts entering public assets.

## 4. Combined risk and attack-chain assessment

The following observations were made sequentially:

1. SQL injection completed the Login Admin challenge and established an administrator identity.
2. While authenticated as administrator, `/api/Users` returned HTTP 200 and multiple records. An earlier ordinary-customer test also returned HTTP 200 with 25 records.
3. `/ftp/` was accessible without authentication and displayed potentially sensitive filenames.

Together, authentication bypass, user-record exposure, and public file disclosure create a credible combined business risk. However, testing did not show that a specific value from `/api/Users` was used to discover `/ftp/`, or that the SQL injection was a prerequisite for accessing the FTP directory. The FTP path was directly visited. This is therefore a sequence of confirmed findings with combined risk, **not a fully demonstrated dependent exploit chain**.

## 5. Prioritized remediation

| Priority | Action | Expected result |
|---|---|---|
| 1 | Parameterized login queries and bcrypt password verification | Prevent SQL injection authentication bypass |
| 2 | Server-side role checks and response-field allowlists for `/api/Users` | Prevent unauthorized user-data access |
| 3 | Remove public FTP/static file exposure and disable directory indexing | Prevent public access to backup and operational files |
| 4 | Rotate secrets found in exposed files | Reduce risk from previously exposed credentials |
| 5 | Add automated authorization and deployment security tests | Prevent regressions |

## 6. Conclusion

The local assessment confirmed three findings mapped to OWASP Top 10:2021 A03, A01, and A05. The report distinguishes observed behaviour from assumptions, omits credentials and personal data, and labels CVSS scores provisional. A strict dependent attack chain remains unproven and would require additional evidence showing that one finding directly enabled the next.
