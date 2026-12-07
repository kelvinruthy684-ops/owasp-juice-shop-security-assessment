# OWASP Juice Shop – Practical Security Assessment

## 1. Introduction

For this assignment, I used OWASP Juice Shop, a deliberately vulnerable web application designed for cybersecurity practice. My goal was to learn how to inspect web requests, understand access-control behaviour, and document security observations.

I deployed the application locally using Docker and accessed it through Google Chrome.

## 2. Testing environment

- **Application:** OWASP Juice Shop
- **Version:** 20.5.0
- **Target:** http://localhost:3000
- **Operating system:** Windows
- **Deployment:** Docker
- **Tools:** Google Chrome and Chrome Developer Tools

**Docker image digest:**

`sha256:bf5cb00387fe6dee800d8171cd99ede78a9096d59aa88875d39ad48e9558148f`

## 3. Testing process and evidence

I created a test account, signed in, and opened the shopping basket. I then used Chrome Developer Tools and the Network tab to inspect the requests made by the application.

I identified this request:

`GET http://localhost:3000/rest/basket/6`

The server returned **200 OK**. The JSON response showed:

- Basket ID: `6`
- User ID: `26`
- Products: empty
- Coupon: null

This confirms that the signed-in test account could retrieve its own basket. It is baseline evidence only; it does not prove that another user's basket can be accessed.

> **Evidence note:** The original request details included an authentication token. Do not publish or commit tokens, cookies, passwords, or password hashes. If a screenshot contains these values, redact them before uploading.

## 4. Finding 1 – Broken Access Control (investigation not confirmed)

**OWASP mapping:** A01 – Broken Access Control (OWASP Top 10:2021)

I began investigating whether one user could access another user's basket by changing or requesting a different basket identifier. I successfully retrieved my own basket, but I did not complete the second-account authorization test.

**Status:** Not confirmed. The available evidence does not establish an IDOR vulnerability.

**Potential impact if confirmed:** An authorization weakness could expose another customer's basket information, affect privacy, and reduce customer trust.

**Recommendation:** The server should verify that the authenticated user owns the requested basket on every request. Knowing or guessing a basket ID must not grant access.

## 5. Further testing required

The assignment requires at least three distinct OWASP Top 10 vulnerabilities and a demonstrated vulnerability chain. The available evidence does not yet confirm three findings. Further authorized testing in the local Juice Shop lab is required before those findings can be reported.

For each additional finding, record:
- OWASP category and finding title
- Severity and reason for the rating
- Exact reproduction steps
- Redacted request/response or screenshot evidence
- Root cause
- Business impact
- Recommended remediation

## 6. General recommendations

1. Enforce authorization checks on the server for every protected resource.
2. Validate and safely handle user input.
3. Use secure authentication and session management.
4. Log and monitor suspicious access attempts.
5. Retest fixes to confirm that unauthorized access is prevented.

## 7. How AI-assisted review can score the report

1. **Evidence quality:** Are the findings supported by clear, redacted screenshots and HTTP responses?
2. **Reproducibility:** Can another tester repeat the steps and observe the same result?
3. **OWASP mapping:** Is each finding mapped to the correct OWASP category?
4. **Business impact:** Does the report explain realistic consequences for users or the organisation?
5. **Remediation:** Do the proposed fixes address the underlying cause?

## 8. Conclusion

This exercise gave me practical experience deploying OWASP Juice Shop with Docker and using Chrome Developer Tools to inspect API requests and responses. I confirmed that my signed-in test account could retrieve its own basket. I did not establish cross-account access or complete the three-vulnerability chain, so those items remain outstanding rather than being presented as confirmed findings.

The next step is to complete and document the remaining tests in the local lab, then update this report with verified findings and redacted evidence.
