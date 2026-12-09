# PayloadsAllTheThings index: Client-Side

Pinned commit `b3b51d7238064826a70892bbc25cd91b971b9765`. Ranges are `start-end` line numbers in that commit; build a link as
`https://github.com/swisskyrepo/PayloadsAllTheThings/blob/b3b51d7238064826a70892bbc25cd91b971b9765/<path>#L<start>-L<end>` or run
`scripts/patt_lookup.py show "<path>" <start>-<end>`. Headings are level 2 and 3 only.

## CORS Misconfiguration

CWE: CWE-942 | OWASP 2021: A05 | aliases: cors, origin

### `CORS Misconfiguration/README.md` (275 lines)

- 18-25 Tools
- 26-31 Requirements
- 32-254 Methodology
  - 36-95 Origin Reflection
  - 96-136 Null Origin
  - 137-147 XSS on Trusted Origin
  - 148-186 Wildcard Origin without Credentials
  - 187-254 Expanding the Origin
- 255-261 Labs

## CSS Injection

CWE: CWE-74 | OWASP 2021: A03 | aliases: css exfiltration

### `CSS Injection/README.md` (200 lines)

- 18-25 Tools
- 26-181 Methodology
  - 28-73 CSS Selectors
  - 74-93 CSS Import at-rule
  - 94-105 CSS Conditionals
  - 106-130 CSS Font-face at-rule
  - 131-163 Attribute Extraction via attr()
  - 164-181 Ligatures
- 182-185 Labs

## Clickjacking

CWE: CWE-1021 | OWASP 2021: A04 | aliases: ui redressing, frame

### `Clickjacking/README.md` (257 lines)

- 25-30 Tools
- 31-119 Methodology
  - 33-50 UI Redressing
  - 51-67 Invisible Frames
  - 68-100 Button/Form Hijacking
  - 101-119 Execution Methods
- 120-155 Preventive Measures
  - 122-129 Implement X-Frame-Options Header
  - 130-139 Content Security Policy (CSP)
  - 140-155 Disabling JavaScript
- 156-201 OnBeforeUnload Event
- 202-232 XSS Filter
  - 204-222 IE8 XSS filter
  - 223-232 Chrome 4.0 XSSAuditor filter
- 233-245 Challenge
- 246-250 Labs

## Client Side Path Traversal

CWE: CWE-22 | OWASP 2021: A01 | aliases: cspt

### `Client Side Path Traversal/README.md` (73 lines)

- 16-19 Tools
- 20-56 Methodology
  - 22-34 CSPT to XSS
  - 35-56 CSPT to CSRF
- 57-61 Labs

## Cross-Site Request Forgery

CWE: CWE-352 | OWASP 2021: A01 | aliases: csrf, xsrf

### `Cross-Site Request Forgery/README.md` (163 lines)

- 20-23 Tools
- 24-135 Methodology
  - 30-35 HTML GET - Requiring User Interaction
  - 36-41 HTML GET - No User Interaction
  - 42-50 HTML POST - Requiring User Interaction
  - 51-63 HTML POST - AutoSubmit - No User Interaction
  - 64-84 HTML POST - multipart/form-data With File Upload - Requiring User Interaction
  - 85-94 JSON GET - Simple Request
  - 95-123 JSON POST - Simple Request
  - 124-135 JSON POST - Complex Request
- 136-146 Labs

## DNS Rebinding

CWE: CWE-346 | OWASP 2021: A01 | aliases: rebinding

### `DNS Rebinding/README.md` (97 lines)

- 15-21 Tools
- 22-58 Methodology
- 59-93 Protection Bypasses
  - 65-68 0.0.0.0
  - 69-82 CNAME
  - 83-93 localhost

## DOM Clobbering

CWE: CWE-79 | OWASP 2021: A03 | aliases: dom, clobbering

### `DOM Clobbering/README.md` (146 lines)

- 12-17 Tools
- 18-128 Methodology
- 129-132 Tricks
- 133-138 Labs

## Open Redirect

CWE: CWE-601 | OWASP 2021: A01 | aliases: redirect

### `Open Redirect/README.md` (186 lines)

- 17-30 Methodology
- 31-43 HTTP Redirection Status Code
- 44-91 Redirect Methods
  - 46-52 Path-based Redirects
  - 53-65 JavaScript-based Redirects
  - 66-91 Common Query Parameters
- 92-172 Filter Bypass
- 173-177 Labs

## Prototype Pollution

CWE: CWE-1321 | OWASP 2021: A03 | aliases: __proto__, constructor

### `Prototype Pollution/README.md` (192 lines)

- 18-26 Tools
- 27-169 Methodology
  - 47-62 Examples
  - 63-71 Manual Testing
  - 72-109 Prototype Pollution via JSON Input
  - 110-121 Prototype Pollution in URL
  - 122-147 Prototype Pollution Exploitation
  - 148-163 Prototype Pollution Payloads
  - 164-169 Prototype Pollution Gadgets
- 170-174 Labs

## Tabnabbing

CWE: CWE-1022 | OWASP 2021: - | aliases: window.opener

### `Tabnabbing/README.md` (42 lines)

- 13-16 Tools
- 17-20 Methodology
- 21-28 Exploit
- 29-37 Discover

## Web Sockets

CWE: CWE-1385 | OWASP 2021: A01 | aliases: websocket, cswsh

### `Web Sockets/README.md` (172 lines)

- 17-23 Tools
- 24-127 Methodology
  - 26-49 Web Socket Protocol
  - 50-53 SocketIO
  - 54-104 Using wsrepl
  - 105-127 Using ws-harness.py
- 128-155 Cross-Site WebSocket Hijacking (CSWSH)
- 156-162 Labs

## XS-Leak

CWE: CWE-203 | OWASP 2021: - | aliases: xsleaks, side channel

### `XS-Leak/README.md` (130 lines)

- 19-23 Tools
- 24-46 Methodology
  - 26-38 Attack Primitives
  - 39-46 XS-Search
- 47-114 Cross-site Oracles
  - 49-52 Timing Attacks
  - 53-67 Frame Counting
  - 68-71 Cache Probing
  - 72-114 Known Oracles
- 115-118 Labs

## XSS Injection

CWE: CWE-79 | OWASP 2021: A03 | aliases: xss, csp bypass, waf bypass, polyglot

### `XSS Injection/1 - XSS Filter Bypass.md` (579 lines)

- 43-53 Bypass Case Sensitive
- 54-60 Bypass Tag Blacklist
- 61-72 Bypass Word Blacklist with Code Evaluation
- 73-80 Bypass with Incomplete HTML Tag
- 81-86 Bypass Quotes for String
- 87-97 Bypass Quotes in Script Tag
- 98-105 Bypass Quotes in Mousedown Event
- 106-119 Bypass Dot Filter
- 120-126 Bypass Parenthesis for String
- 127-148 Bypass Parenthesis and Semi Colon
- 149-172 Bypass onxxxx Blacklist
- 173-192 Bypass Space Filter
- 193-206 Bypass Email Filter
- 207-217 Bypass Tel URI Filter
- 218-224 Bypass Document Blacklist
- 225-232 Bypass document.cookie Blacklist
- 233-240 Bypass using Javascript Inside a String
- 241-250 Bypass using an Alternate Way to Redirect
- 251-360 Bypass using an Alternate Way to Execute an Alert
- 361-368 Bypass ">" using Nothing
- 369-376 Bypass "<" and ">" using ＜ and ＞
- 377-396 Bypass ";" using Another Character
- 397-426 Bypass using Missing Charset Header
  - 403-426 ISO-2022-JP
- 427-434 Bypass using HTML Encoding
- 435-442 Bypass using Katakana
- 443-451 Bypass using Cuneiform
- 452-459 Bypass using Lontara
- 460-465 Bypass using ECMAScript6
- 466-471 Bypass using Octal encoding
- 472-520 Bypass using Unicode
- 521-526 Bypass using UTF-7
- 527-537 Bypass using UTF-8
- 538-544 Bypass using UTF-16be
- 545-550 Bypass using UTF-32
- 551-567 Bypass using BOM
- 568-575 Bypass using JSfuck

### `XSS Injection/2 - XSS Polyglot.md` (87 lines)


### `XSS Injection/3 - XSS Common WAF Bypass.md` (121 lines)

- 14-60 Cloudflare
- 61-70 Chrome Auditor
- 71-91 Incapsula WAF
- 92-105 Akamai WAF
- 106-113 WordFence WAF
- 114-121 Fortiweb WAF

### `XSS Injection/4 - CSP Bypass.md` (180 lines)

- 19-23 Tools
- 24-44 Bypass CSP using JSONP
- 45-62 Bypass CSP default-src
- 63-76 Bypass CSP inline eval
- 77-90 Bypass CSP script-src self
- 91-104 Bypass CSP script-src data
- 105-116 Bypass CSP unsafe-inline
- 117-137 Bypass CSP nonce
- 138-164 Bypass CSP header sent by PHP
- 165-173 Labs

### `XSS Injection/5 - XSS in Angular.md` (342 lines)

- 12-296 Client Side Template Injection
  - 16-160 Stored/Reflected XSS
  - 161-192 Advanced Bypassing XSS
  - 193-296 Blind XSS
- 297-334 Automatic Sanitization

### `XSS Injection/README.md` (610 lines)

- 43-56 Methodology
- 57-124 Proof of Concept
  - 61-82 Data Grabber
  - 83-94 CORS
  - 95-105 UI Redressing
  - 106-113 Javascript Keylogger
  - 114-124 Other Ways
- 125-170 Identify an XSS Endpoint
  - 161-170 Tools
- 171-282 XSS in HTML/Applications
  - 173-217 Common Payloads
  - 218-238 XSS using HTML5 tags
  - 239-247 XSS using a remote JS
  - 248-260 XSS in Hidden Input
  - 261-266 XSS in Uppercase Output
  - 267-274 DOM Based XSS
  - 275-282 XSS in JS Context
- 283-327 XSS in Wrappers for URI
  - 285-311 Wrapper javascript
  - 312-319 Wrapper data
  - 320-327 Wrapper vbscript
- 328-460 XSS in Files
  - 338-348 XSS in XML
  - 349-395 XSS in SVG
  - 396-432 Nesting SVG and XSS
  - 433-441 XSS in Markdown
  - 442-460 XSS in CSS
- 461-487 XSS in PostMessage
- 488-541 Blind XSS
  - 490-506 XSS Hunter
  - 507-512 Other Blind XSS tools
  - 513-525 Blind XSS endpoint
  - 526-541 Tips
- 542-551 Mutated XSS
- 552-567 Labs
