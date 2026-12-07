# OWASP Juice Shop – Web Application Security Assessment

**Assessment date:** 7 December 2026  
**Application:** OWASP Juice Shop 20.5.0  
**Target:** `http://localhost:3000`  
**Environment:** Windows, Docker, Chrome / Chrome Developer Tools  
**Docker image digest:** `sha256:bf5cb00387fe6dee800d8171cd99ede78a9096d59aa88875d39ad48e9558148f`

## 1. Executive summary

I assessed a local OWASP Juice Shop instance to practise identifying web application security weaknesses. I observed three security issues: a login injection that completed the Login Admin challenge, an ordinary customer session retrieving a collection of user records from `/api/Users`, and a publicly accessible `/ftp/` directory containing a document that I confirmed displayed business-confidential information.

Testing was limited to my local training application. The findings were reproduced individually. I did not demonstrate that one exploit technically depends on the previous one, so the combined attack narrative below is a risk scenario rather than a fully demonstrated end-to-end chain.

## 2. Scope and methodology

The only target was `http://localhost:3000`. I used the application UI and Chrome Developer Tools to inspect requests and responses. No external systems were tested.

## 3. Findings summary

| ID | Finding | OWASP Top 10:2021 | Preliminary severity |
|---|---|---|---|
| F-01 | SQL injection login bypass | A03 – Injection | Critical (provisional) |
| F-02 | Ordinary customer can retrieve user records | A01 – Broken Access Control | High (provisional) |
| F-03 | Public directory listing exposes business-confidential file | A05 – Security Misconfiguration | High (provisional) |

Severity labels are preliminary. Formal CVSS v3.1 vectors require validation of the full impact, privilege requirements, and affected deployment context. I have not invented CVSS vectors where the evidence is insufficient.

## 4. Detailed findings

### F-01 – SQL injection authentication bypass

**OWASP:** A03 – Injection (2021)  
**Preliminary severity:** Critical

**Description and result:** I entered the SQL injection-style value `' OR 1=1--` into the email field of the local Juice Shop login form and submitted the form with a test password. The application displayed the green success message: “You successfully solved a challenge: Login Admin (Log in with the administrator's user account).” This confirms completion of the Login Admin challenge in the deliberately vulnerable lab.

**Reproduction steps**
1. Open `http://localhost:3000`.
2. Open the login form.
3. Enter `' OR 1=1--` in the email field.
4. Enter a test value in the password field.
5. Submit and observe the Login Admin success notification.

**Evidence:** `evidence/01-sqli-login-admin-success.jpg`.

**Impact:** An attacker may bypass normal authentication and obtain administrator-level access, increasing the potential impact of other application weaknesses.

**Likely root cause:** Unsafe handling of user-controlled input in an authentication query. The source code was not inspected, so the exact code-level cause remains unverified.

**Remediation:** Use parameterised database queries; with Sequelize, use bind parameters or replacements rather than concatenating user input into SQL. Verify passwords with a suitable password-hashing function after retrieving the intended account. Add regression tests using SQL metacharacters.

### F-02 – Broken Access Control: customer session retrieves user records

**OWASP:** A01 – Broken Access Control (2021)  
**Preliminary severity:** High  
**Endpoint:** `GET /api/Users`

**Description and result:** While signed in as an ordinary customer, I sent a request to `/api/Users` using that account's token. The response was HTTP `200`. A follow-up check reported 25 records and these 11 field names: `id`, `username`, `email`, `role`, `deluxeToken`, `lastLoginIp`, `profileImage`, `isActive`, `createdAt`, `updatedAt`, `deletedAt`.

**Reproduction steps**
1. Sign in with an ordinary customer account.
2. Open Chrome Developer Tools → Console.
3. Run this status-only check:
   ```javascript
   fetch('/api/Users', {
     headers: { Authorization: 'Bearer ' + localStorage.getItem('token') }
   }).then(r => console.log('HTTP Status:', r.status));
   ```
4. Observe `HTTP Status: 200`.
5. Run this count-and-field-name-only check:
   ```javascript
   fetch('/api/Users', {
     headers: { Authorization: 'Bearer ' + localStorage.getItem('token') }
   }).then(r => r.json()).then(d => {
     console.log('Number of records:', d.data?.length);
     console.log('Fields returned:', Object.keys(d.data?.[0] || {}));
   });
   ```
6. Observe 25 records and the field names listed above.

**Evidence:** The tester reported the Console output in the assessment session: `HTTP Status: 200`, `Number of records: 25`, and the 11 field names listed above. A screenshot showing those output lines was not captured, so this evidence is recorded as tester-provided console output rather than a screenshot.

**Impact:** A customer session may enumerate user records and obtain account-related information such as usernames, email addresses, roles, and login IP addresses. This may support targeted phishing or further account attacks. Actual records and tokens are deliberately not reproduced here.

**Likely root cause:** Insufficient server-side role/function authorization and/or an overly broad response object. The route implementation was not inspected, so the precise code defect remains unverified.

**Remediation:** Enforce role-based authorization on `/api/Users`; restrict it to roles that require user administration; apply authorization checks on every request; return an explicit allowlist of fields; and add tests confirming that ordinary customers receive `403 Forbidden`.

### F-03 – Public directory listing and business information exposure

**OWASP:** A05 – Security Misconfiguration (2021)  
**Preliminary severity:** High  
**Affected path:** `/ftp/`

**Description and result:** Opening `http://localhost:3000/ftp/` without an authentication header displayed a directory listing. Visible entries included `acquisitions.md`, `incident-support.kdbx`, `package.json.bak`, `coupons_2013.md.bak`, and `suspicious_errors.yml`. I opened `acquisitions.md` and confirmed that it displayed business-confidential information. The contents are not reproduced in this report.

**Reproduction steps**
1. Open a new browser tab.
2. Navigate to `http://localhost:3000/ftp/`.
3. Observe the public directory listing.
4. Select `acquisitions.md`.
5. Confirm that the document opens and displays business-confidential information.

**Evidence:** `evidence/03-public-ftp-directory-listing.jpg`. The document-open result was confirmed by the tester; a screenshot of the document contents is intentionally omitted to avoid disclosing confidential material.

**Impact:** Public access to internal business documents may reveal plans or operational information. Depending on the contents, this could support competitive intelligence, targeted social engineering, or further attacks.

**Likely root cause:** Internal files appear to be stored in a publicly served directory, with directory indexing enabled and inadequate access restrictions.

**Remediation:** Remove internal documents, backups, and configuration files from the web root; disable directory indexing; store sensitive files outside publicly served directories; require authentication and authorization for protected documents; and scan deployments for backup files and confidential documents.

## 5. Combined business impact

Taken together, these weaknesses could create a serious risk. The login injection test demonstrated administrator authentication bypass in the training application. Separately, the ordinary customer API test showed that a customer session could retrieve 25 user records. The public FTP directory also exposed a business-confidential document without authentication.

An attacker might use authentication bypass to gain elevated access, exploit weak API authorization to obtain user information, and use publicly exposed internal documents to improve further targeting. These issues increase the potential for privacy breaches, account compromise, and loss of business confidentiality. The tests confirmed the three behaviours individually; they did not prove that each exploit is technically required to perform the next.

## 6. Remediation priorities

1. Fix the login injection using parameterised queries and secure password verification.
2. Restrict `/api/Users` with server-side role checks and response-field allowlisting.
3. Remove confidential files from the public directory and disable directory indexing.
4. Review logs for unexpected access to the affected endpoint and directory.
5. Add regression tests and retest after fixes.

## 7. AI-assisted review – five scoring considerations

1. **Evidence quality:** Are findings supported by screenshots and HTTP results, with secrets redacted?
2. **Reproducibility:** Can another tester repeat the steps on the same application version?
3. **OWASP mapping:** Is each finding mapped to the correct OWASP category?
4. **Business impact:** Does the report explain realistic consequences for customers and the organisation?
5. **Remediation:** Do recommendations address the technical weakness and include a way to retest?

## 8. Limitations

- Testing was limited to the local, deliberately vulnerable Juice Shop instance.
- Application source code was not inspected; root causes are described as likely causes.
- No customer records, tokens, or confidential document contents are included.
- Severity ratings are preliminary; formal CVSS v3.1 vectors have not been assigned because all scoring inputs were not fully validated.
- The findings were reproduced individually, not as a complete end-to-end exploit chain.

## 9. Conclusion

This assessment demonstrated a login injection challenge, an ordinary-customer API response containing 25 user records, and a public directory containing a business-confidential document. The results highlight the importance of safe query handling, server-side authorization, and keeping internal files outside publicly served locations. The recommended fixes should be implemented and retested before deployment.
