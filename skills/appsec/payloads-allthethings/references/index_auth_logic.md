# PayloadsAllTheThings index: Authentication, Authorization and Logic

Pinned commit `b3b51d7238064826a70892bbc25cd91b971b9765`. Ranges are `start-end` line numbers in that commit; build a link as
`https://github.com/swisskyrepo/PayloadsAllTheThings/blob/b3b51d7238064826a70892bbc25cd91b971b9765/<path>#L<start>-L<end>` or run
`scripts/patt_lookup.py show "<path>" <start>-<end>`. Headings are level 2 and 3 only.

## Account Takeover

CWE: CWE-640, CWE-287 | OWASP 2021: A07 | aliases: ato, password reset, mfa bypass, 2fa

### `Account Takeover/README.md` (188 lines)

- 22-121 Password Reset Feature
  - 24-32 Password Reset Token Leak via Referrer
  - 33-47 Account Takeover Through Password Reset Poisoning
  - 48-66 Password Reset via Email Parameter
  - 67-78 IDOR on API Parameters
  - 79-94 Weak Password Reset Token
  - 95-100 Leaking Password Reset Token
  - 101-110 Password Reset via Username Collision
  - 111-121 Account Takeover Due To Unicode Normalization Issue
- 122-180 Account Takeover via Web Vulnerabilities
  - 124-129 Account Takeover via Cross Site Scripting
  - 130-168 Account Takeover via HTTP Request Smuggling
  - 169-173 Account Takeover via CSRF
  - 174-180 Account Takeover via JWT

### `Account Takeover/mfa-bypass.md` (100 lines)

- 24-100 2FA Bypasses
  - 26-30 Response Manipulation
  - 31-35 Status Code Manipulation
  - 36-39 2FA Code Leakage in Response
  - 40-43 JS File Analysis
  - 44-47 2FA Code Reusability
  - 48-51 Lack of Brute-Force Protection
  - 52-55 Missing 2FA Code Integrity Validation
  - 56-59 CSRF on 2FA Disabling
  - 60-63 Password Reset Disable 2FA
  - 64-68 Backup Code Abuse
  - 69-72 Clickjacking on 2FA Disabling Page
  - 73-76 Enabling 2FA doesn't expire Previously active Sessions
  - 77-80 Bypass 2FA by Force Browsing
  - 81-84 Bypass 2FA with null or 000000
  - 85-100 Bypass 2FA with array

## Brute Force Rate Limit

CWE: CWE-307 | OWASP 2021: A07 | aliases: rate limit, brute force

### `Brute Force Rate Limit/README.md` (148 lines)

- 15-22 Tools
- 23-86 Bruteforce
  - 31-75 Burp Suite Intruder
  - 76-86 FFUF
- 87-141 Rate Limit
  - 89-92 HTTP Pipelining
  - 93-107 TLS Stack - JA3
  - 108-137 Network IPv4
  - 138-141 Network IPv6

## Business Logic Errors

CWE: CWE-840 | OWASP 2021: A04 | aliases: logic

### `Business Logic Errors/README.md` (96 lines)

- 19-89 Methodology
  - 25-33 Review Feature Testing
  - 34-41 Discount Code Feature Testing
  - 42-46 Delivery Fee Manipulation
  - 47-50 Currency Arbitrage
  - 51-57 Premium Feature Exploitation
  - 58-63 Refund Feature Exploitation
  - 64-69 Cart/Wishlist Exploitation
  - 70-76 Thread Comment Testing
  - 77-89 Rounding Error

## Insecure Direct Object References

CWE: CWE-639 | OWASP 2021: A01 | aliases: idor, bola

### `Insecure Direct Object References/README.md` (130 lines)

- 18-23 Tools
- 24-113 Methodology
  - 47-59 Numeric Value Parameter
  - 60-71 Common Identifiers Parameter
  - 72-85 Weak Pseudo Random Number Generator
  - 86-97 Hashed Parameter
  - 98-106 Wildcard Parameter
  - 107-113 IDOR Tips
- 114-117 Labs

## Insecure Randomness

CWE: CWE-330 | OWASP 2021: A02 | aliases: prng, uuid, token prediction

### `Insecure Randomness/README.md` (210 lines)

- 17-20 Methodology
- 21-48 Time-Based Seeds
- 49-82 GUID / UUID
  - 53-66 GUID Versions
  - 67-82 Tools
- 83-133 Mongo ObjectId
  - 96-133 Tools
- 134-168 Uniqid
  - 146-168 Tools
- 169-181 mt_rand
- 182-199 Custom Algorithms
  - 189-199 Tools

## JSON Web Token

CWE: CWE-347, CWE-345 | OWASP 2021: A02 | aliases: jwt, alg none, kid

### `JSON Web Token/README.md` (542 lines)

- 27-33 Tools
- 34-119 JWT Format
  - 48-96 Header
  - 97-119 Payload
- 120-297 JWT Signature
  - 122-138 JWT Signature - Null Signature Attack (CVE-2020-28042)
  - 139-150 JWT Signature - Disclosure of a correct signature (CVE-2019-7644)
  - 151-185 JWT Signature - None Algorithm (CVE-2015-9235)
  - 186-249 JWT Signature - Key Confusion Attack RS256 to HS256 (CVE-2016-5431)
  - 250-284 JWT Signature - Key Injection Attack (CVE-2018-0114)
  - 285-297 JWT Signature - Recover Public Key From Signed JWTs
- 298-393 JWT Secret
  - 302-325 Encode and Decode JWT with the secret
  - 326-393 Break JWT secret
- 394-506 JWT Claims
  - 398-455 JWT kid Claim Misuse
  - 456-506 JWKS - jku header injection
- 507-522 Labs

## Mass Assignment

CWE: CWE-915 | OWASP 2021: A08 | aliases: auto binding, over-posting

### `Mass Assignment/README.md` (40 lines)

- 11-29 Methodology
- 30-35 Labs

## OAuth Misconfiguration

CWE: CWE-601, CWE-352 | OWASP 2021: A07 | aliases: oauth, redirect_uri

### `OAuth Misconfiguration/README.md` (82 lines)

- 16-19 Stealing OAuth Token via referer
- 20-43 Grabbing OAuth Token via redirect_uri
- 44-49 Executing XSS via redirect_uri
- 50-53 OAuth Private Key Disclosure
- 54-60 Authorization Code Rule Violation
- 61-66 Cross-Site Request Forgery
- 67-74 Labs

## Race Condition

CWE: CWE-362 | OWASP 2021: A04 | aliases: toctou, single packet

### `Race Condition/README.md` (166 lines)

- 20-25 Tools
- 26-45 Methodology
  - 28-37 Limit-overrun
  - 38-45 Rate-limit Bypass
- 46-78 Techniques
  - 48-63 HTTP/1.1 Last-byte Synchronization
  - 64-78 HTTP/2 Single-packet Attack
- 79-145 Turbo Intruder
  - 81-111 Example 1
  - 112-145 Example 2
- 146-155 Labs

## SAML Injection

CWE: CWE-347, CWE-611 | OWASP 2021: A07 | aliases: saml, xml signature wrapping

### `SAML Injection/README.md` (201 lines)

- 17-22 Tools
- 23-187 Methodology
  - 27-30 Invalid Signature
  - 31-67 Signature Stripping
  - 68-103 XML Signature Wrapping Attacks
  - 104-126 XML Comment Handling
  - 127-160 XML External Entity
  - 161-187 Extensible Stylesheet Language Transformation

## Type Juggling

CWE: CWE-697, CWE-843 | OWASP 2021: A07 | aliases: php loose comparison, magic hash

### `Type Juggling/README.md` (161 lines)

- 16-62 Loose Comparison
  - 23-55 True Statements
  - 56-62 NULL Statements
- 63-92 Magic Hashes
- 93-148 Methodology
- 149-153 Labs
