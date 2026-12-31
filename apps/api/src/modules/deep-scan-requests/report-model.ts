/**
 * Professional report model: turns raw assessment findings into the structured,
 * pentest-grade metadata a developer-facing report needs — an attacker narrative
 * ("what a hacker can actually do"), concrete reproduction steps, developer
 * remediation, CWE/OWASP references, and a CVSS vector — plus an executive
 * summary and overall risk rating.
 *
 * It is deterministic and dependency-free. The optional SLM narrative layer
 * (see report-narrative.ts) sits on top of this and always falls back here.
 */

export type ReportSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
export type ReportClassification = 'CONFIRMED' | 'POTENTIAL' | 'INFORMATIONAL' | 'NOT_TESTED' | 'ERROR';

export interface FindingKnowledge {
  cwe?: string;
  owasp?: string;
  /** Representative CVSS 3.1 base vector for the worst-case of this class. */
  cvssVector?: string;
  /** Plain-language "what an attacker can do with this" — the hacker's-eye view. */
  attackerNarrative: string;
  /** Developer-facing fix guidance (augments the finding's own recommendation). */
  developerRemediation: string;
}

/**
 * Exact-code knowledge base for the highest-value finding classes (payment,
 * authorization/IDOR, injection). Codes not listed fall back to KB_BY_PREFIX.
 */
const FINDING_KB: Record<string, FindingKnowledge> = {
  // ─────────── Payment & price integrity ───────────
  PAYMENT_CLIENT_SUBMITTED_PRICE_FIELD: {
    cwe: 'CWE-602: Client-Side Enforcement of Server-Side Security',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'An attacker who sees the checkout/cart request carries a client-controlled price or amount field can replay that request with a lower (or zero) value. If the server trusts it instead of recomputing from its own catalog, the attacker buys goods for a price they choose — or for nothing.',
    developerRemediation:
      'Never accept price, amount, discount or total from the client. Recompute every monetary value server-side from authoritative catalog/promotion records at order time, and reject requests that carry client-supplied amounts.',
  },
  PAYMENT_CART_SUBTOTAL_MISMATCH: {
    cwe: 'CWE-840: Business Logic Errors',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'The cart total does not equal the sum of its line items. An attacker can exploit the same weak server-side arithmetic to assemble a cart that charges far less than the goods are worth, or stack quantities/discounts the server fails to reconcile.',
    developerRemediation:
      'Recompute subtotal, discounts, tax and grand total on the server for every cart mutation and before charging. Treat any client-submitted total as display-only and validate it against the server figure.',
  },
  PAYMENT_ACTIVE_QUANTITY_TAMPERING_ACCEPTED: {
    cwe: 'CWE-20: Improper Input Validation',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'An authorized active probe resent a real cart request with quantity set to a negative/invalid value, and the server accepted and reflected it. An attacker can exploit this to receive refunds/credits on checkout, invert totals, or bypass stock and pricing logic that assumes quantity is positive.',
    developerRemediation:
      'Validate quantity server-side as a positive integer within a sane bound on every cart mutation, independent of any client-submitted value, and reject the request outright if it fails validation.',
  },
  PAYMENT_ACTIVE_QUANTITY_TAMPERING_REJECTED: {
    cwe: 'CWE-20: Improper Input Validation',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    attackerNarrative:
      'An authorized active probe resent a cart request with an invalid quantity; the server did not accept or reflect the tampered value in this probe, which is the expected, secure behavior.',
    developerRemediation:
      'No action required from this probe alone; continue to validate quantity server-side on every code path that accepts it.',
  },
  PAYMENT_ACTIVE_PRICE_TAMPERING_ACCEPTED: {
    cwe: 'CWE-602: Client-Side Enforcement of Server-Side Security',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'An authorized active probe resent a real cart request with its unit price field lowered to a near-zero value, and the server accepted and reflected it. An attacker can buy goods for a price they choose.',
    developerRemediation:
      'Never accept unit price from the client. Recompute every monetary value server-side from authoritative catalog records on every cart mutation, and reject requests carrying a client-supplied price.',
  },
  PAYMENT_ACTIVE_PRICE_TAMPERING_REJECTED: {
    cwe: 'CWE-602: Client-Side Enforcement of Server-Side Security',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    attackerNarrative:
      'An authorized active probe resent a cart request with a tampered unit price; the server did not accept or reflect the tampered value in this probe, which is the expected, secure behavior.',
    developerRemediation:
      'No action required from this probe alone; continue to recompute price server-side on every code path that accepts it.',
  },
  PAYMENT_ACTIVE_DISCOUNT_TAMPERING_ACCEPTED: {
    cwe: 'CWE-840: Business Logic Errors',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'An authorized active probe resent a real cart request with its discount amount inflated far beyond any legitimate coupon value, and the server accepted and reflected it. An attacker can forge arbitrary discounts to drive the payable total to near zero.',
    developerRemediation:
      'Validate and apply every discount server-side against authoritative promotion records with sane bounds, and reject a cart mutation whose discount exceeds what a valid coupon/promotion allows.',
  },
  PAYMENT_ACTIVE_DISCOUNT_TAMPERING_REJECTED: {
    cwe: 'CWE-840: Business Logic Errors',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    attackerNarrative:
      'An authorized active probe resent a cart request with an inflated discount amount; the server did not accept or reflect the tampered value in this probe, which is the expected, secure behavior.',
    developerRemediation:
      'No action required from this probe alone; continue to validate discount amounts server-side on every code path that accepts them.',
  },
  PAYMENT_CART_DISCOUNT_CALCULATION_MISMATCH: {
    cwe: 'CWE-840: Business Logic Errors',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'Discount arithmetic does not reconcile with the stated total, suggesting discounts are applied client-side or unchecked. An attacker may stack coupons or forge discount amounts to drive the payable total down.',
    developerRemediation:
      'Validate and apply every discount/coupon server-side against authoritative promotion rules, enforce stacking/eligibility limits, and recompute the final total server-side.',
  },
  PAYMENT_CART_INVALID_QUANTITY_ACCEPTED: {
    cwe: 'CWE-20: Improper Input Validation',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N',
    attackerNarrative:
      'A non-positive or non-integer quantity was accepted. Negative quantities can produce negative line totals (a credit to the attacker) or break inventory/refund accounting.',
    developerRemediation:
      'Reject non-positive and non-integer quantities server-side before pricing. Clamp quantities to stock and per-order limits.',
  },
  PAYMENT_CART_CURRENCY_INCONSISTENCY: {
    cwe: 'CWE-840: Business Logic Errors',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    attackerNarrative:
      'Multiple currencies appear in one cart. An attacker may get items priced in a weak currency but charged as if a strong one (or vice versa), exploiting mixed-currency handling.',
    developerRemediation:
      'Pin a single currency per cart/order server-side and reject or convert line items with a different currency using an authoritative rate at order time.',
  },
  PAYMENT_ORDER_STATUS_INCONSISTENCY: {
    cwe: 'CWE-840: Business Logic Errors',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'An order is marked paid/fulfilled while its payment is unpaid, failed, or for a different amount. If this reflects the real state machine, an attacker can get orders fulfilled without a settled payment of the correct amount.',
    developerRemediation:
      'Make order state transitions atomic and server-verified: an order may only become PAID/CONFIRMED/FULFILLED after the payment provider confirms a settled payment of the exact order amount and currency.',
  },
  PAYMENT_CLIENT_SIDE_PRICE_INDICATOR: {
    cwe: 'CWE-602: Client-Side Enforcement of Server-Side Security',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    attackerNarrative:
      'Frontend code references price/discount fields, hinting pricing logic may live client-side. If the server trusts those values, an attacker can tamper with them to change what they pay.',
    developerRemediation:
      'Confirm all pricing is computed and enforced server-side; the client reference alone is not proof, but verify the checkout API ignores client-supplied unit prices and totals.',
  },
  PAYMENT_CLIENT_STATUS_INDICATOR: {
    cwe: 'CWE-807: Reliance on Untrusted Inputs in a Security Decision',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    attackerNarrative:
      'Frontend code references an explicit payment/order "paid" status. If the backend trusts a client-sent status flag, an attacker can mark an unpaid order as paid.',
    developerRemediation:
      'Derive payment status only from server-to-server provider verification or a signed webhook; never from a client-submitted status field.',
  },
  PAYMENT_WEBHOOK_OR_REFUND_ROUTE_DISCOVERED: {
    cwe: 'CWE-345: Insufficient Verification of Data Authenticity',
    owasp: 'OWASP API8:2023 Security Misconfiguration',
    attackerNarrative:
      'A webhook or refund route is exposed. If it does not verify provider signatures and replay protection, an attacker could forge a "payment succeeded" event or trigger unauthorized refunds.',
    developerRemediation:
      'Verify provider webhook signatures against the raw request body, enforce timestamp/event-ID replay protection, and restrict refund endpoints to authorized roles.',
  },
  PAYMENT_IDEMPOTENCY_FIELD_OBSERVED: {
    cwe: 'CWE-837: Improper Enforcement of a Single, Unique Action',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    attackerNarrative:
      'Idempotency/event-ID fields are present on payment traffic. If the server does not enforce them, a replayed webhook or payment event could double-fulfil or double-credit an order.',
    developerRemediation:
      'Persist and check idempotency keys/event IDs server-side and reject duplicates before processing any payment event.',
  },
  PAYMENT_ROUTING_DETECTED_PROVIDER_UNCONFIRMED: {
    owasp: 'OWASP API9:2023 Improper Inventory Management',
    attackerNarrative:
      'A payment routing/checkout endpoint exists but the provider SDK was not observed; the payment integration surface should be reviewed for amount/signature validation.',
    developerRemediation:
      'Review server-side payment routing and provider amount/signature validation in staging or source.',
  },

  // ─────────── Authorization / IDOR / API ───────────
  API_CROSS_TENANT_OBJECT_ACCESS: {
    cwe: 'CWE-639: Authorization Bypass Through User-Controlled Key',
    owasp: 'OWASP API1:2023 Broken Object Level Authorization',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
    attackerNarrative:
      "One authorized account could read another tenant's object by changing an ID/reference. An attacker with any account can enumerate IDs and harvest other customers' orders, invoices or personal data.",
    developerRemediation:
      'Enforce object-level authorization on every request: check the authenticated principal owns (or is granted) the requested object server-side, not just that they are logged in.',
  },
  API_UNAUTHENTICATED_SENSITIVE_ENDPOINT: {
    cwe: 'CWE-306: Missing Authentication for Critical Function',
    owasp: 'OWASP API2:2023 Broken Authentication',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    attackerNarrative:
      'A sensitive endpoint returned data without authentication. Anyone on the internet can read it directly — no account needed.',
    developerRemediation:
      'Require authentication and authorization on every non-public endpoint; default-deny and allow-list public routes explicitly.',
  },
  API_TOKEN_BROAD_SENSITIVE_READ: {
    cwe: 'CWE-269: Improper Privilege Management',
    owasp: 'OWASP API3:2023 Broken Object Property Level Authorization',
    attackerNarrative:
      'If this token is stolen (via XSS, a leaked log, or a phished session) the attacker immediately inherits read access to every sensitive endpoint listed — orders, invoices, accounts, payment data. The breadth of what one token unlocks is the blast radius of a single token compromise.',
    developerRemediation:
      'Scope tokens to least privilege, shorten token lifetime, bind tokens to narrow audiences/scopes, and alert on anomalous breadth of access per token.',
  },
  API_PERMISSIVE_CORS_CREDENTIALS: {
    cwe: 'CWE-942: Permissive Cross-domain Policy with Untrusted Domains',
    owasp: 'OWASP API8:2023 Security Misconfiguration',
    attackerNarrative:
      'CORS reflects arbitrary origins while allowing credentials. A malicious site a victim visits can make authenticated requests to this API and read the responses using the victim’s session.',
    developerRemediation:
      'Allow-list exact trusted origins; never reflect the Origin header while Access-Control-Allow-Credentials is true.',
  },

  // ─────────── Injection ───────────
  SQLI_ERROR_DISCLOSURE: {
    cwe: 'CWE-89: SQL Injection',
    owasp: 'OWASP A03:2021 Injection',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    attackerNarrative:
      'A crafted parameter produced a database error, indicating the input reaches SQL unsafely. An attacker can likely extract or modify the entire database and, on many stacks, run commands.',
    developerRemediation:
      'Use parameterized queries / prepared statements everywhere; never concatenate user input into SQL. Add least-privilege DB accounts and suppress raw error output.',
  },
  SQLI_BOOLEAN_DIFFERENTIAL: {
    cwe: 'CWE-89: SQL Injection',
    owasp: 'OWASP A03:2021 Injection',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    attackerNarrative:
      'The response changed between a true and false SQL condition, a strong blind-SQL-injection signal. An attacker can extract data byte-by-byte even with no visible errors.',
    developerRemediation:
      'Use parameterized queries; validate/whitelist input types; apply least-privilege DB accounts.',
  },
  SQLI_TIME_DIFFERENTIAL: {
    cwe: 'CWE-89: SQL Injection',
    owasp: 'OWASP A03:2021 Injection',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    attackerNarrative:
      'A time-based payload measurably delayed the response, indicating injectable SQL. An attacker can extract data via timing even with no error or content difference.',
    developerRemediation: 'Use parameterized queries and least-privilege DB accounts; do not build SQL from user input.',
  },
  XSS_RAW_HTML_REFLECTION: {
    cwe: 'CWE-79: Cross-site Scripting',
    owasp: 'OWASP A03:2021 Injection',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N',
    attackerNarrative:
      'Input was reflected into HTML without encoding. An attacker can craft a link that runs script in a victim’s browser to steal sessions, tokens, or perform actions as the victim.',
    developerRemediation:
      'Context-encode all output, use a strict CSP, and prefer framework auto-escaping; validate/sanitize on input as defense in depth.',
  },
  SSRF_CALLBACK_CONFIRMED: {
    cwe: 'CWE-918: Server-Side Request Forgery',
    owasp: 'OWASP A10:2021 Server-Side Request Forgery',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:L',
    attackerNarrative:
      'The server fetched an attacker-controlled URL (confirmed via out-of-band callback). An attacker can reach internal services and cloud metadata endpoints to steal credentials and pivot inside the network.',
    developerRemediation:
      'Validate and allow-list outbound destinations, block private/link-local/metadata ranges, and re-validate on every redirect hop.',
  },
  DOM_XSS_SINK_CONFIRMED: {
    cwe: 'CWE-79: Cross-site Scripting (DOM-based)',
    owasp: 'OWASP A03:2021 Injection',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N',
    attackerNarrative:
      'Data from the page URL flows unescaped into a dangerous DOM sink (innerHTML/document.write/eval). An attacker sends a victim a crafted link whose fragment/query carries a script payload; when the victim opens it, the script runs in their session — stealing tokens or acting as them.',
    developerRemediation:
      'Never pass URL-derived data to innerHTML/outerHTML/document.write/insertAdjacentHTML/eval. Use textContent/setAttribute, context-encode output, and deploy a strict CSP without unsafe-inline/unsafe-eval.',
  },
  CSRF_TOKEN_STATIC_ACROSS_SESSIONS: {
    cwe: 'CWE-352: Cross-Site Request Forgery (CSRF)',
    owasp: 'OWASP A01:2021 Broken Access Control',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'The anti-CSRF token on a state-changing form was proven to stay identical across two independent, unrelated page loads. An attacker can harvest that same fixed token from a public page load and embed it in a forged cross-site request, since the token never actually changes per session or request.',
    developerRemediation:
      'Generate a fresh, cryptographically random anti-CSRF token per session (or per request), bind it to the session server-side, and reject any submission whose token does not match.',
  },
  CSRF_TOKEN_MISSING_ON_FORM: {
    cwe: 'CWE-352: Cross-Site Request Forgery (CSRF)',
    owasp: 'OWASP A01:2021 Broken Access Control',
    attackerNarrative:
      'A state-changing POST form has no recognizable anti-CSRF token field. If the server does not validate CSRF some other way (SameSite cookie, custom header, Origin check), an attacker can submit this form from another site using the victim\'s existing session.',
    developerRemediation:
      'Protect every state-changing request with a synchronizer token, double-submit cookie, or a strict SameSite session cookie plus Origin/Referer verification.',
  },
  OPEN_REDIRECT_CONFIRMED: {
    cwe: 'CWE-601: URL Redirection to Untrusted Site',
    owasp: 'OWASP A01:2021 Broken Access Control',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N',
    attackerNarrative:
      'A redirect parameter was actively proven to send users to an attacker-chosen destination: the server echoed a crafted value straight into its Location header. An attacker can send a victim a link on the trusted domain that silently forwards them to a phishing page.',
    developerRemediation:
      'Restrict redirect targets to relative paths or an explicit server-side allow-list of destination hosts; never redirect to a client-supplied absolute URL.',
  },
  SSTI_EVALUATED: {
    cwe: 'CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine',
    owasp: 'OWASP A03:2021 Injection',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    attackerNarrative:
      'A harmless arithmetic template expression was evaluated by the server and its result reflected back. Template engines that evaluate attacker input this way are typically also exploitable for full remote code execution, not just data disclosure.',
    developerRemediation:
      'Never pass user input into a template string that is itself re-parsed as a template; treat user input only as data inside a template\'s rendering context. Use a logic-less/sandboxed templating mode if the engine offers one.',
  },
  CMDI_OUTPUT_REFLECTED: {
    cwe: 'CWE-78: OS Command Injection',
    owasp: 'OWASP A03:2021 Injection',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    attackerNarrative:
      'A harmless "echo" command appended with shell metacharacters was executed and its output reflected directly in the response. An attacker can run arbitrary operating-system commands with the privileges of the web application.',
    developerRemediation:
      'Never build shell commands from user input. Use APIs that invoke a program directly with an argument array (no shell interpretation), and strictly validate/allow-list any input that must reach a command line.',
  },
  CMDI_TIME_DIFFERENTIAL: {
    cwe: 'CWE-78: OS Command Injection',
    owasp: 'OWASP A03:2021 Injection',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    attackerNarrative:
      'A bounded two-second "sleep" shell payload measurably delayed the response, a strong blind command-injection signal. An attacker can likely run arbitrary commands even with no visible output difference.',
    developerRemediation: 'Never build shell commands from user input; verify the suspected code path in a staging environment before treating this as fully confirmed.',
  },
  XXE_OOB_CONFIRMED: {
    cwe: 'CWE-611: Improper Restriction of XML External Entity Reference',
    owasp: 'OWASP A05:2021 Security Misconfiguration',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    attackerNarrative:
      'The XML parser resolved an attacker-declared external entity out-of-band. The same mechanism typically also lets an attacker read local files, reach internal-only services, or cause denial of service via entity expansion.',
    developerRemediation:
      'Disable external entity and DTD processing in every XML parser used by the application; prefer a data format with no entity concept (JSON) where the integration allows it.',
  },
  UPLOAD_DANGEROUS_EXTENSION_ACCEPTED: {
    cwe: 'CWE-434: Unrestricted Upload of File with Dangerous Type',
    owasp: 'OWASP A04:2021 Insecure Design',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'A file with a double extension and a mismatched declared content type was accepted and is reachable at a predictable public URL. If the server (or a misconfigured handler) ever executes files by extension, an attacker who can control the content of a future upload could achieve remote code execution.',
    developerRemediation:
      'Validate uploads by server-side content inspection rather than filename or declared MIME type, store uploads outside the web root (or with execution disabled), normalize/strip extensions, and serve user uploads from a separate origin with a restrictive Content-Type and Content-Disposition.',
  },
  UPLOAD_CONTENT_TYPE_NOT_VALIDATED: {
    cwe: 'CWE-434: Unrestricted Upload of File with Dangerous Type',
    owasp: 'OWASP A04:2021 Insecure Design',
    attackerNarrative:
      'An upload endpoint accepted a file whose filename and declared content type were inconsistent and included a dangerous secondary extension. This alone does not prove the file is web-accessible or executable, but it shows the server is not validating upload type.',
    developerRemediation:
      'Validate uploaded file content server-side (magic bytes/real parsing), reject dangerous extensions wherever they appear in the filename, and confirm uploaded files are stored outside the web root or are otherwise non-executable.',
  },
  API_CROSS_TENANT_WRITE_CONFIRMED: {
    cwe: 'CWE-639: Authorization Bypass Through User-Controlled Key',
    owasp: 'OWASP API1:2023 Broken Object Level Authorization',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      "One authorized account was able to WRITE to another tenant's object, confirmed by an independent read-back as the victim account. An attacker with any account can modify, corrupt, or deface other customers' orders, invoices, or profile data by changing an ID/reference in a write request.",
    developerRemediation:
      'Enforce object-level authorization on every write: verify the authenticated principal owns (or is granted) the target object server-side before applying any mutation, independent of the object-level checks already applied to reads.',
  },
  API_CROSS_TENANT_WRITE_POTENTIAL: {
    cwe: 'CWE-639: Authorization Bypass Through User-Controlled Key',
    owasp: 'OWASP API1:2023 Broken Object Level Authorization',
    attackerNarrative:
      "A write to another tenant's object returned a success status, which is itself a warning sign even though the specific field change could not be independently confirmed via read-back.",
    developerRemediation:
      'Manually verify whether this write endpoint enforces object-level authorization; a 2xx response to an unauthorized write should not occur regardless of whether this specific probe could confirm persistence.',
  },
  API_PRIVILEGE_ESCALATION_CONFIRMED: {
    cwe: 'CWE-269: Improper Privilege Management',
    owasp: 'OWASP API3:2023 Broken Object Property Level Authorization',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
    attackerNarrative:
      'A normal account escalated its own privileges by adding undocumented fields (role/admin/permission flags) to a write request it was already authorized to send, confirmed by an independent read-back. Any registered user can become an administrator this way.',
    developerRemediation:
      'Allow-list the exact fields each write endpoint accepts server-side; never bind request bodies directly to internal models. Require a separate, admin-only, re-authorized flow for any role or permission change.',
  },
  API_MASS_ASSIGNMENT_FIELD_ACCEPTED: {
    cwe: 'CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes',
    owasp: 'OWASP API3:2023 Broken Object Property Level Authorization',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'The backend accepted and persisted undocumented fields sent alongside a legitimate write request, confirmed by an independent read-back. An attacker can set internal properties (balances, verification flags, prices) that the client UI never exposes.',
    developerRemediation:
      'Allow-list the exact fields each write endpoint accepts server-side instead of binding the full request body to an internal model or entity.',
  },
  API_BFLA_CONFIRMED: {
    cwe: 'CWE-285: Improper Authorization',
    owasp: 'OWASP API5:2023 Broken Function Level Authorization',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
    attackerNarrative:
      'A lower-privileged account reached an admin/elevated-function-only endpoint and received real data. Any registered user can reach administrative functionality simply by requesting the right URL.',
    developerRemediation:
      "Enforce function-level authorization on every privileged endpoint by checking the authenticated principal's role/permission server-side, independent of any object-level authorization already in place.",
  },
  GRAPHQL_CROSS_TENANT_OBJECT_ACCESS: {
    cwe: 'CWE-639: Authorization Bypass Through User-Controlled Key',
    owasp: 'OWASP API1:2023 Broken Object Level Authorization',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
    attackerNarrative:
      "An authorized account executed a GraphQL query or mutation targeting another tenant's resource and received a non-null data payload with no errors. An attacker with any account can read or modify other customers' data by changing the identifying argument in a GraphQL operation.",
    developerRemediation:
      'Enforce object-level authorization inside every GraphQL resolver, verifying the authenticated principal owns the requested resource server-side, independent of how the client supplied the identifying argument.',
  },
  GRAPHQL_CROSS_TENANT_ACCESS_POTENTIAL: {
    cwe: 'CWE-639: Authorization Bypass Through User-Controlled Key',
    owasp: 'OWASP API1:2023 Broken Object Level Authorization',
    attackerNarrative:
      'A cross-tenant GraphQL operation returned a non-null data payload alongside an errors array, making the result ambiguous between a genuine authorization bypass and an unrelated partial field failure.',
    developerRemediation:
      'Manually inspect the response: if the non-null data genuinely belongs to the other tenant, treat this as a confirmed cross-tenant authorization bypass and remediate the resolver.',
  },
  GRAPHQL_BFLA_CONFIRMED: {
    cwe: 'CWE-285: Improper Authorization',
    owasp: 'OWASP API5:2023 Broken Function Level Authorization',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
    attackerNarrative:
      'A lower-privileged account executed an admin/elevated-function-only GraphQL operation and received real data. Any registered user can reach administrative functionality through the GraphQL API simply by sending the right operation.',
    developerRemediation:
      "Enforce function-level authorization inside the resolver by checking the authenticated principal's role/permission server-side before executing any admin/elevated operation.",
  },
  GRAPHQL_BFLA_POTENTIAL: {
    cwe: 'CWE-285: Improper Authorization',
    owasp: 'OWASP API5:2023 Broken Function Level Authorization',
    attackerNarrative:
      'An admin-only GraphQL operation returned a non-null data payload alongside an errors array when executed by a lower-privileged account, making the result ambiguous.',
    developerRemediation:
      'Manually inspect the response to determine whether the returned data reflects a genuine function-level authorization bypass.',
  },
  GRAPHQL_MUTATING_CHECK_NOT_AUTHORIZED: {
    cwe: 'CWE-285: Improper Authorization',
    owasp: 'OWASP API5:2023 Broken Function Level Authorization',
    attackerNarrative:
      'No attack was attempted; the configured GraphQL operation is a mutation and mutating authorization-boundary checks were not authorized for this website.',
    developerRemediation:
      'No action required unless mutating GraphQL authorization checks are intentionally desired; grant mutatingAuthzTestsAuthorized in a non-production environment to enable them.',
  },
  GRAPHQL_AUTHZ_OPERATION_MISSING: {
    cwe: 'CWE-285: Improper Authorization',
    owasp: 'OWASP API5:2023 Broken Function Level Authorization',
    attackerNarrative:
      'No attack was attempted; no admin-supplied GraphQL operation was configured for this authorization-boundary check.',
    developerRemediation:
      'Configure an admin-supplied GraphQL operation to enable this check; this assessment never guesses or generates a GraphQL query/mutation body.',
  },
  API_NO_RATE_LIMITING_OBSERVED: {
    cwe: 'CWE-307: Improper Restriction of Excessive Authentication Attempts',
    owasp: 'OWASP API4:2023 Unrestricted Resource Consumption',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    attackerNarrative:
      'A bounded burst of requests to a sensitive endpoint (login, account, or similar) produced no 429 or Retry-After signal. Without rate limiting, an attacker can attempt credential stuffing, enumeration, or scraping at high volume.',
    developerRemediation:
      'Apply rate limiting to authentication, account, and other sensitive endpoints, confirming the limit activates well below a level that would affect legitimate users.',
  },
  API_RATE_LIMITING_OBSERVED: {
    cwe: 'CWE-307: Improper Restriction of Excessive Authentication Attempts',
    owasp: 'OWASP API4:2023 Unrestricted Resource Consumption',
    attackerNarrative: 'No attack was successful; a bounded request burst triggered a 429 response or Retry-After header, indicating rate limiting is active.',
    developerRemediation: 'No action required for this endpoint; rate limiting is functioning.',
  },
  PASSWORD_RESET_USER_ENUMERATION: {
    cwe: 'CWE-203: Observable Discrepancy',
    owasp: 'OWASP A07:2021 Identification and Authentication Failures',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    attackerNarrative:
      'The password-reset endpoint responds differently depending on whether the submitted email belongs to a real account. An attacker can enumerate the full set of registered customer emails, which then feeds credential-stuffing and phishing campaigns.',
    developerRemediation:
      'Always return an identical response (status, body, and approximate timing) regardless of whether the submitted email exists; perform the enumeration-sensitive lookup asynchronously after responding.',
  },
  PASSWORD_RESET_HOST_HEADER_INJECTION: {
    cwe: 'CWE-640: Weak Password Recovery Mechanism for Forgotten Password',
    owasp: 'OWASP A07:2021 Identification and Authentication Failures',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N',
    attackerNarrative:
      "The application builds the password-reset link from the request's Host header. An attacker sends a victim a password-reset request with a spoofed Host header, and the real reset email the victim receives links to an attacker-controlled domain carrying a valid reset token, letting the attacker take over the account.",
    developerRemediation:
      'Build every reset/verification link from a fixed, server-side-configured base URL. Never derive it from the incoming Host or X-Forwarded-Host request header.',
  },
  PASSWORD_RESET_TOKEN_WEAK_FORMAT: {
    cwe: 'CWE-640: Weak Password Recovery Mechanism for Forgotten Password',
    owasp: 'OWASP A07:2021 Identification and Authentication Failures',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'The reset token is short and/or numerically sequential. An attacker who knows (or enumerates, see above) a victim email can brute-force or guess a valid reset token and take over the account without ever receiving the reset email.',
    developerRemediation:
      'Use a cryptographically random reset token of at least 128 bits of entropy, never return it in an API response body, and invalidate it after a short expiry or first use.',
  },
  WEBHOOK_NO_SIGNATURE_ACCEPTED: {
    cwe: 'CWE-345: Insufficient Verification of Data Authenticity',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'The webhook endpoint accepted a request carrying no signature header at all. Anyone who finds the webhook URL can forge arbitrary payment/order events -- marking orders paid, triggering fulfillment, or issuing refunds -- without ever possessing the provider secret.',
    developerRemediation:
      "Reject any webhook request missing its provider's signature header before any business logic runs, returning 400/401 immediately.",
  },
  WEBHOOK_INVALID_SIGNATURE_ACCEPTED: {
    cwe: 'CWE-347: Improper Verification of Cryptographic Signature',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'The webhook endpoint accepted a request with a forged signature value instead of rejecting it. The provider signature is the only thing distinguishing a legitimate event from an attacker-crafted one; without real verification, anyone can forge events.',
    developerRemediation:
      "Verify the webhook provider's HMAC/signature over the raw request body server-side using a constant-time comparison before processing any event.",
  },
  WEBHOOK_REPLAY_ACCEPTED: {
    cwe: 'CWE-294: Authentication Bypass by Capture-replay',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'The same event payload was accepted twice. An attacker who intercepts or guesses one valid webhook call could resend it repeatedly, double-processing a payment confirmation or fulfillment event.',
    developerRemediation:
      'Persist processed event IDs and reject duplicates, and reject timestamps outside a short tolerance window, independent of signature validity.',
  },
  COUPON_DOUBLE_REDEMPTION_CONFIRMED: {
    cwe: 'CWE-841: Improper Enforcement of Behavioral Workflow',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'The same coupon/promo code was applied more than once to a single cart. An attacker can stack unlimited discounts onto a single order, or apply a single-use code repeatedly across many orders.',
    developerRemediation:
      'Track coupon redemptions per cart/order server-side (not just client UI state) and reject a second application of the same code.',
  },
  COUPON_DOUBLE_REDEMPTION_POTENTIAL: {
    cwe: 'CWE-841: Improper Enforcement of Behavioral Workflow',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    attackerNarrative:
      'Reapplying the same coupon code returned a success response, which is itself a warning sign even though the resulting discount amount could not be independently confirmed.',
    developerRemediation:
      'Manually verify the cart total after resubmitting the same coupon code; a 2xx response to a repeat application should not occur regardless.',
  },
  COUPON_RACE_CONDITION_CONFIRMED: {
    cwe: 'CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition)',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'Firing a small number of simultaneous requests let the same one-time-use coupon be applied more than once. An attacker can script concurrent requests to bypass any single-use or quantity limit the application believes it enforces.',
    developerRemediation:
      'Serialize redemption of one-time-use resources with a database-level lock, unique constraint, or atomic check-and-set so only one concurrent request can succeed.',
  },
  BROWSER_SENSITIVE_STORAGE_KEYS: {
    cwe: 'CWE-922: Insecure Storage of Sensitive Information',
    owasp: 'OWASP A05:2021 Security Misconfiguration',
    attackerNarrative:
      'Session/token-like keys are stored in Web Storage. If any XSS exists, scripts can read these tokens directly and hijack sessions.',
    developerRemediation:
      'Store session credentials in HttpOnly, Secure, SameSite cookies rather than localStorage/sessionStorage.',
  },
  SRI_MISSING_ON_CROSS_ORIGIN_RESOURCE: {
    cwe: 'CWE-353: Missing Support for Integrity Check',
    owasp: 'OWASP A08:2021 Software and Data Integrity Failures',
    cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
    attackerNarrative:
      'A cross-origin script or stylesheet loads with no Subresource Integrity hash. If that third-party host (or its CDN/DNS) is ever compromised, the attacker-controlled content is executed on this site with no browser-side check — the standard delivery path for a Magecart-style skimmer.',
    developerRemediation:
      'Add a matching integrity="sha384-..." attribute and crossorigin="anonymous" to every cross-origin <script>/<link> tag, or self-host the resource instead.',
  },
  SCRIPT_NEW_THIRD_PARTY_SCRIPT: {
    cwe: 'CWE-829: Inclusion of Functionality from Untrusted Control Sphere',
    owasp: 'OWASP A08:2021 Software and Data Integrity Failures',
    attackerNarrative:
      'A third-party script that was not present in the previous scan has appeared. This is routine after a legitimate vendor change, but it is also exactly what a planted card-skimmer looks like from the outside — a new, unreviewed script now runs on the page.',
    developerRemediation:
      'Confirm with the team that this script was added intentionally. If unrecognized, treat it as a possible compromise and investigate immediately, especially if it loads on or near checkout.',
  },
  SCRIPT_CONTENT_CHANGED: {
    cwe: 'CWE-829: Inclusion of Functionality from Untrusted Control Sphere',
    owasp: 'OWASP A08:2021 Software and Data Integrity Failures',
    attackerNarrative:
      'A same-origin script\'s content changed since the previous scan. Expected after a normal deploy, but an unexplained change to a checkout/payment-adjacent script is also how skimming code gets planted on an already-compromised host.',
    developerRemediation:
      'Confirm the change matches a known deploy/release. If unexplained, especially on a payment-adjacent script, treat it as a possible compromise.',
  },
  DEPENDENCY_KNOWN_CVE: {
    cwe: 'CWE-1104: Use of Unmaintained Third Party Components',
    owasp: 'OWASP A06:2021 Vulnerable and Outdated Components',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:L',
    attackerNarrative:
      'A client-side library with a publicly known, already-disclosed vulnerability is loaded on the page. An attacker can look up the exact same advisory and use its documented exploit technique against any visitor.',
    developerRemediation:
      'Upgrade the affected library past the vulnerable version range and review each listed advisory for exploitability in this application\'s specific usage.',
  },
  NO_DKIM: {
    cwe: 'CWE-345: Insufficient Verification of Data Authenticity',
    owasp: 'OWASP A07:2021 Identification and Authentication Failures',
    cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N',
    attackerNarrative:
      'No DKIM key was found at the common selectors probed, so receivers cannot cryptographically verify that mail claiming to be from this domain actually originated from it. Combined with weak SPF/DMARC, this makes convincing spoofed email (phishing of customers/staff) easier.',
    developerRemediation:
      'Publish a DKIM key and sign all outbound mail, then align it under DMARC. If DKIM already exists under a custom selector, confirm it and disregard this finding.',
  },
  TECH_STACK_FINGERPRINT: {
    cwe: 'CWE-200: Exposure of Sensitive Information to an Unauthorized Actor',
    owasp: 'OWASP A05:2021 Security Misconfiguration',
    attackerNarrative:
      'The site reveals which frameworks, servers and platforms it runs. This is reconnaissance: it tells an attacker exactly which known-vulnerability classes and default-credential/known-path attacks to try first.',
    developerRemediation:
      'Review whether each identifying signal needs to be externally visible; suppress unnecessary identifying headers, markers and generator tags.',
  },
  VERSION_BANNER_DISCLOSED: {
    cwe: 'CWE-200: Exposure of Sensitive Information to an Unauthorized Actor',
    owasp: 'OWASP A05:2021 Security Misconfiguration',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    attackerNarrative:
      'A response header discloses the exact software version. An attacker can match that precise build straight against published CVEs with no further probing, going directly to a known-working exploit.',
    developerRemediation:
      'Suppress or genericize version banners (e.g. nginx server_tokens off, remove X-Powered-By, unset X-AspNet-Version).',
  },
  SUBDOMAIN_INVENTORY: {
    cwe: 'CWE-200: Exposure of Sensitive Information to an Unauthorized Actor',
    owasp: 'OWASP A05:2021 Security Misconfiguration',
    attackerNarrative:
      'Certificate Transparency logs expose the domain\'s subdomains. Each one (staging, admin, legacy, dev) widens the attack surface — forgotten or unpatched hosts are a classic initial foothold, discoverable here with no traffic sent to the target.',
    developerRemediation:
      'Confirm every externally-resolvable subdomain is intentional and maintained; decommission or firewall off staging/legacy hosts that should not be internet-facing.',
  },
  // ─────────── Stored (persistent) XSS ───────────
  STORED_XSS_PERSISTED_REFLECTION: {
    cwe: 'CWE-79: Improper Neutralization of Input During Web Page Generation (Cross-site Scripting)',
    owasp: 'OWASP A03:2021 Injection',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N',
    attackerNarrative:
      'A value an attacker stores once (in a profile, comment, review or other persisted field) is later rendered into HTML without output encoding and served to every visitor who views it. Unlike reflected XSS, no per-victim link is needed — the payload fires automatically for anyone who loads the page, enabling session/token theft, account takeover and silent order tampering at scale.',
    developerRemediation:
      'Context-encode all stored user input on output (HTML-entity-encode <, >, ", \', &) for every surface that renders it, and deploy a strict Content-Security-Policy. Output encoding is the authoritative fix; input filtering alone is insufficient.',
  },
  STORED_XSS_PERSISTED_UNCONFIRMED: {
    cwe: 'CWE-79: Improper Neutralization of Input During Web Page Generation (Cross-site Scripting)',
    owasp: 'OWASP A03:2021 Injection',
    attackerNarrative:
      'A submitted canary persisted and reappeared on a later page, but unescaped HTML rendering could not be independently confirmed. If any surface renders the stored value without encoding, it becomes a persistent XSS sink reaching every viewer.',
    developerRemediation:
      'Manually confirm how the stored value is rendered in every HTML context it reaches, and ensure output encoding is applied uniformly.',
  },
  // ─────────── Clickjacking (active framing confirmation) ───────────
  CLICKJACKING_FRAMING_CONFIRMED: {
    cwe: 'CWE-1021: Improper Restriction of Rendered UI Layers or Frames',
    owasp: 'OWASP A05:2021 Security Misconfiguration',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N',
    attackerNarrative:
      'A real browser successfully rendered the page inside a cross-origin iframe, proving neither X-Frame-Options nor a CSP frame-ancestors directive is enforced. An attacker can overlay the framed page with deceptive UI and trick a logged-in victim into clicking actions (add-to-cart, change address, confirm a purchase) they never intended — classic clickjacking.',
    developerRemediation:
      'Send "X-Frame-Options: DENY" (or SAMEORIGIN) and a Content-Security-Policy "frame-ancestors \'none\'" (or an explicit allow-list) on every HTML response.',
  },
  // ─────────── SQL injection (POST body) ───────────
  SQLI_POST_ERROR_DISCLOSURE: {
    cwe: 'CWE-89: Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)',
    owasp: 'OWASP A03:2021 Injection',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    attackerNarrative:
      'A POST body parameter was injected with a SQL metacharacter and the server returned a database error string, revealing the parameter reaches an unparameterized query. An attacker can escalate to extracting or modifying arbitrary database contents.',
    developerRemediation:
      'Use parameterized queries / prepared statements for every database call; never concatenate request input into SQL. Disable verbose DB errors in production.',
  },
  SQLI_POST_BOOLEAN_DIFFERENTIAL: {
    cwe: 'CWE-89: Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)',
    owasp: 'OWASP A03:2021 Injection',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    attackerNarrative:
      'A TRUE vs FALSE boolean condition injected into a POST parameter produced reliably different responses, confirming the input alters the SQL query logic. An attacker can read out the database one inferred bit at a time (blind SQL injection).',
    developerRemediation:
      'Use parameterized queries / prepared statements; validate and type-constrain inputs server-side.',
  },
  SQLI_POST_TIME_DIFFERENTIAL: {
    cwe: 'CWE-89: Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)',
    owasp: 'OWASP A03:2021 Injection',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    attackerNarrative:
      'A time-delay payload injected into a POST parameter made the server respond measurably slower, confirming injected SQL executes (blind time-based SQL injection) even when no data or error is reflected.',
    developerRemediation:
      'Use parameterized queries / prepared statements; validate and type-constrain inputs server-side.',
  },
  // ─────────── Refund-logic abuse ───────────
  REFUND_AMOUNT_NOT_VALIDATED: {
    cwe: 'CWE-840: Business Logic Errors',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'A refund request carrying an amount greater than (or otherwise inconsistent with) the original order total was accepted by the server. An attacker can request refunds exceeding what they paid, draining funds directly.',
    developerRemediation:
      'Recompute the maximum refundable amount server-side from the authoritative captured-payment record; reject any refund request whose amount exceeds the remaining refundable balance.',
  },
  REFUND_DOUBLE_REQUEST_ACCEPTED: {
    cwe: 'CWE-841: Improper Enforcement of Behavioral Workflow',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'The same refund request was accepted more than once for one order, indicating no server-side idempotency on refunds. An attacker can replay a single legitimate refund to be paid out repeatedly.',
    developerRemediation:
      'Enforce refund idempotency keyed by order/payment and a client idempotency key; track issued refunds against the captured amount and reject duplicates atomically.',
  },
  REFUND_REQUEST_ACCEPTED_POTENTIAL: {
    cwe: 'CWE-840: Business Logic Errors',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    attackerNarrative:
      'A refund-request probe returned a success-like response, which warrants manual review even though the monetary effect could not be independently confirmed from the HTTP layer alone.',
    developerRemediation:
      'Manually verify refund authorization, amount validation and idempotency against the authoritative payment record.',
  },
  // ─────────── Workflow / step-order bypass ───────────
  WORKFLOW_STEP_ORDER_NOT_ENFORCED: {
    cwe: 'CWE-841: Improper Enforcement of Behavioral Workflow',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'A later workflow step was accepted without its required prerequisite steps having been completed, proving the server does not enforce step order. An attacker can skip validation, payment-prerequisite or approval steps and reach a privileged state directly.',
    developerRemediation:
      'Track workflow state server-side and verify, on every step, that all required prior steps for that session/order are complete before proceeding; reject out-of-order requests.',
  },
  WORKFLOW_STEP_ORDER_POTENTIAL: {
    cwe: 'CWE-841: Improper Enforcement of Behavioral Workflow',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    attackerNarrative:
      'A later workflow step returned a success-like response when invoked out of order, which warrants manual review even though a resulting state change could not be independently confirmed.',
    developerRemediation:
      'Manually verify the server rejects this step when its prerequisites are incomplete; enforce server-side workflow state.',
  },
};

/** Prefix fallbacks so every finding class still gets professional framing. */
const KB_BY_PREFIX: Array<{ prefix: string; kb: FindingKnowledge }> = [
  { prefix: 'PP-', kb: {
    cwe: 'CWE-840: Business Logic Errors',
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    attackerNarrative:
      'A payment/order-logic flaw was reproduced against the mock merchant lab. The same class of flaw in the real backend would let an attacker get an order marked paid, fulfilled, or reconciled without a correct settled payment.',
    developerRemediation:
      'Verify payment state server-to-server with the provider, make order transitions atomic and amount-bound, verify webhook signatures, and enforce idempotency.',
  } },
  { prefix: 'PAYMENT_', kb: {
    owasp: 'OWASP API6:2023 Unrestricted Access to Sensitive Business Flows',
    attackerNarrative: 'A payment/pricing weakness was observed that could let an attacker influence what they are charged or whether an order is honored.',
    developerRemediation: 'Enforce all pricing and payment-state decisions server-side against authoritative records and verified provider signals.',
  } },
  { prefix: 'API_', kb: {
    owasp: 'OWASP API8:2023 Security Misconfiguration',
    attackerNarrative: 'An API weakness was observed that may let an attacker reach data or functionality beyond their authorization.',
    developerRemediation: 'Enforce authentication and per-object authorization on every endpoint and minimize exposed data and versions.',
  } },
  { prefix: 'GRAPHQL_', kb: {
    cwe: 'CWE-200: Exposure of Sensitive Information',
    owasp: 'OWASP API8:2023 Security Misconfiguration',
    attackerNarrative: 'GraphQL introspection/suggestions/batching expose the schema and ease attacks, helping an attacker map and abuse hidden operations.',
    developerRemediation: 'Disable introspection and field suggestions in production, cap query depth/complexity, and disable query batching unless required.',
  } },
  { prefix: 'DB_', kb: {
    cwe: 'CWE-250: Execution with Unnecessary Privileges',
    owasp: 'OWASP A05:2021 Security Misconfiguration',
    attackerNarrative: 'A database configuration weakness means a compromised app or injection flaw would have more power than it should (e.g. superuser, no row-level security, plaintext transport).',
    developerRemediation: 'Apply least-privilege DB roles, enable TLS and row-level security, and use strong password encryption.',
  } },
  { prefix: 'CSP_', kb: {
    cwe: 'CWE-1021: Improper Restriction of Rendered UI Layers',
    owasp: 'OWASP A05:2021 Security Misconfiguration',
    attackerNarrative: 'A weak or missing Content-Security-Policy makes cross-site scripting far easier to exploit if any injection point exists.',
    developerRemediation: 'Deploy a strict CSP (no unsafe-inline/unsafe-eval), use nonces/hashes for scripts, and tighten frame-ancestors.',
  } },
  { prefix: 'COOKIE_', kb: {
    cwe: 'CWE-1004: Sensitive Cookie Without HttpOnly Flag',
    owasp: 'OWASP A05:2021 Security Misconfiguration',
    attackerNarrative: 'A session/sensitive cookie is missing protective flags, making it easier to steal (via XSS) or send over insecure channels.',
    developerRemediation: 'Set HttpOnly, Secure and an appropriate SameSite on all session cookies.',
  } },
  { prefix: 'MISSING_', kb: {
    owasp: 'OWASP A05:2021 Security Misconfiguration',
    attackerNarrative: 'A protective security header is missing, weakening the browser-side defenses that mitigate clickjacking, MIME sniffing, or transport downgrade.',
    developerRemediation: 'Add the missing security header with a secure value across all responses.',
  } },
];

const GENERIC_KB: FindingKnowledge = {
  attackerNarrative: 'This observation weakens the target’s security posture and should be reviewed by a developer.',
  developerRemediation: 'Review the affected component and apply the recommended fix below.',
};

export function knowledgeForCode(code: string): FindingKnowledge {
  if (FINDING_KB[code]) return FINDING_KB[code];
  const prefixed = KB_BY_PREFIX.find((entry) => code.startsWith(entry.prefix));
  return prefixed ? prefixed.kb : GENERIC_KB;
}

export interface EnrichedFinding {
  code: string;
  title: string;
  severity: ReportSeverity;
  confidence: string;
  classification: ReportClassification;
  endpoint?: string;
  method?: string;
  description: string;
  attackerNarrative: string;
  reproductionSteps: string[];
  developerRemediation: string;
  cwe?: string;
  owasp?: string;
  cvssVector?: string;
  evidence?: Record<string, unknown>;
  evidenceRecord?: Record<string, unknown> | null;
  occurrenceCount: number;
}

function normalizeReproduction(finding: Record<string, unknown>, evRec: Record<string, unknown> | null): string[] {
  const raw =
    (evRec && typeof evRec.reproductionSteps === 'string' && evRec.reproductionSteps) ||
    (typeof finding.reproduction === 'string' && finding.reproduction) ||
    '';
  if (!raw) {
    const ep = typeof finding.endpoint === 'string' ? `${String(finding.method ?? 'GET')} ${finding.endpoint}` : 'the affected component';
    return [`Re-run the authorized assessment against ${ep} and observe the finding evidence below.`];
  }
  // Split numbered or sentence-style guidance into discrete steps.
  return raw
    .split(/\s*(?:\d+\.\s+|\n|\.\s+(?=[A-Z]))/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
    .slice(0, 6);
}

/** Normalizes a raw deep-scan finding object into the professional report shape. */
export function enrichFinding(finding: Record<string, unknown>): EnrichedFinding {
  const code = String(finding.code ?? 'UNKNOWN');
  const kb = knowledgeForCode(code);
  const evRec = finding.evidenceRecord && typeof finding.evidenceRecord === 'object'
    ? (finding.evidenceRecord as Record<string, unknown>)
    : null;
  const severity = String(finding.severity ?? 'INFORMATIONAL').toUpperCase() as ReportSeverity;
  const classification = String(finding.classification ?? (severity === 'INFORMATIONAL' ? 'INFORMATIONAL' : 'POTENTIAL')).toUpperCase() as ReportClassification;
  return {
    code,
    title: String(finding.title ?? code),
    severity,
    confidence: String(finding.confidence ?? 'MEDIUM').toUpperCase(),
    classification,
    endpoint: typeof finding.endpoint === 'string' ? finding.endpoint : undefined,
    method: typeof finding.method === 'string' ? finding.method : undefined,
    description: String(finding.description ?? ''),
    attackerNarrative: (typeof finding.attackerNarrative === 'string' && finding.attackerNarrative) || kb.attackerNarrative,
    reproductionSteps: normalizeReproduction(finding, evRec),
    developerRemediation: String(finding.recommendation ?? kb.developerRemediation),
    cwe: kb.cwe,
    owasp: kb.owasp,
    cvssVector: kb.cvssVector,
    evidence: finding.evidence && typeof finding.evidence === 'object' ? (finding.evidence as Record<string, unknown>) : undefined,
    evidenceRecord: evRec,
    occurrenceCount: Number(finding.occurrenceCount ?? 1),
  };
}

const SEVERITY_ORDER: Record<ReportSeverity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFORMATIONAL: 4 };
const SEVERITY_RISK_WEIGHT: Record<ReportSeverity, number> = { CRITICAL: 40, HIGH: 20, MEDIUM: 8, LOW: 3, INFORMATIONAL: 0 };

export type RiskRating = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'MINIMAL';

export interface ReportSummary {
  riskRating: RiskRating;
  postureScore: number; // 0 (worst) – 100 (best)
  counts: { confirmed: number; potential: number; informational: number; bySeverity: Record<ReportSeverity, number> };
  executiveSummary: string;
  topRisks: string[];
  /** Most intrusive tier the scan was permitted to perform (safety constraint #3). */
  runMode?: 'PASSIVE' | 'SAFE_ACTIVE' | 'FULL';
}

/** Confirmed findings weigh full; potential weighs half; informational contributes nothing to risk. */
function riskContribution(f: EnrichedFinding): number {
  const base = SEVERITY_RISK_WEIGHT[f.severity] ?? 0;
  if (f.classification === 'CONFIRMED') return base;
  if (f.classification === 'POTENTIAL') return base * 0.5;
  return 0;
}

export function buildReportSummary(enriched: EnrichedFinding[], context: { host: string; environment?: string; runMode?: 'PASSIVE' | 'SAFE_ACTIVE' | 'FULL' }): ReportSummary {
  const bySeverity: Record<ReportSeverity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFORMATIONAL: 0 };
  let confirmed = 0;
  let potential = 0;
  let informational = 0;
  for (const f of enriched) {
    bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
    if (f.classification === 'CONFIRMED') confirmed += 1;
    else if (f.classification === 'INFORMATIONAL' || f.severity === 'INFORMATIONAL') informational += 1;
    else potential += 1;
  }
  const penalty = enriched.reduce((sum, f) => sum + riskContribution(f), 0);
  const postureScore = Math.max(0, 100 - Math.min(100, Math.round(penalty)));

  const confirmedCritHigh = enriched.filter((f) => f.classification === 'CONFIRMED' && (f.severity === 'CRITICAL' || f.severity === 'HIGH'));
  const riskRating: RiskRating =
    confirmedCritHigh.some((f) => f.severity === 'CRITICAL') || bySeverity.CRITICAL > 0 ? 'CRITICAL'
    : confirmedCritHigh.length > 0 || bySeverity.HIGH > 0 ? 'HIGH'
    : bySeverity.MEDIUM > 0 ? 'MEDIUM'
    : bySeverity.LOW > 0 ? 'LOW'
    : 'MINIMAL';

  const topRisks = [...enriched]
    .filter((f) => f.classification !== 'INFORMATIONAL' && f.severity !== 'INFORMATIONAL')
    .sort((a, b) => {
      const byClass = (a.classification === 'CONFIRMED' ? 0 : 1) - (b.classification === 'CONFIRMED' ? 0 : 1);
      if (byClass !== 0) return byClass;
      return SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    })
    .slice(0, 5)
    .map((f) => `[${f.severity}/${f.classification}] ${f.title}${f.endpoint ? ` (${f.endpoint})` : ''}`);

  const envNote = context.environment ? ` (${context.environment})` : '';
  const executiveSummary =
    `This automated authorized assessment of ${context.host}${envNote} identified ` +
    `${confirmed} confirmed, ${potential} potential, and ${informational} informational finding(s). ` +
    `The overall residual risk rating is ${riskRating} and the security posture score is ${postureScore}/100. ` +
    (confirmed > 0
      ? 'Confirmed findings were directly reproduced during testing and should be remediated first. '
      : 'No findings were confirmed by active exploitation; potential findings require developer/source confirmation. ') +
    'Each finding below includes an attacker narrative, reproduction steps, sanitized evidence, and developer remediation.';

  return {
    riskRating,
    postureScore,
    counts: { confirmed, potential, informational, bySeverity },
    executiveSummary,
    topRisks,
    runMode: context.runMode,
  };
}

/** Orders enriched findings for presentation: confirmed first, then by severity. */
export function sortFindingsForReport(enriched: EnrichedFinding[]): EnrichedFinding[] {
  return [...enriched].sort((a, b) => {
    const aConfirmed = a.classification === 'CONFIRMED' ? 0 : 1;
    const bConfirmed = b.classification === 'CONFIRMED' ? 0 : 1;
    if (aConfirmed !== bConfirmed) return aConfirmed - bConfirmed;
    return SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
  });
}
