# PayloadsAllTheThings index: Injection

Pinned commit `b3b51d7238064826a70892bbc25cd91b971b9765`. Ranges are `start-end` line numbers in that commit; build a link as
`https://github.com/swisskyrepo/PayloadsAllTheThings/blob/b3b51d7238064826a70892bbc25cd91b971b9765/<path>#L<start>-L<end>` or run
`scripts/patt_lookup.py show "<path>" <start>-<end>`. Headings are level 2 and 3 only.

## CRLF Injection

CWE: CWE-93, CWE-113 | OWASP 2021: A03 | aliases: header injection, response splitting

### `CRLF Injection/README.md` (153 lines)

- 15-113 Methodology
  - 30-50 Session Fixation
  - 51-105 Cross Site Scripting
  - 106-113 Open Redirect
- 114-142 Filter Bypass
- 143-147 Labs

## CSV Injection

CWE: CWE-1236 | OWASP 2021: A03 | aliases: formula injection, dde

### `CSV Injection/README.md` (93 lines)

- 11-83 Methodology
  - 66-83 Google Sheets

## Command Injection

CWE: CWE-78, CWE-77 | OWASP 2021: A03 | aliases: os command, rce, shell

### `Command Injection/README.md` (477 lines)

- 41-45 Tools
- 46-153 Methodology
  - 68-80 Basic Commands
  - 81-98 Chaining Commands
  - 99-139 Argument Injection
  - 140-153 Inside A Command
- 154-360 Filter Bypasses
  - 156-196 Bypass Without Space
  - 197-205 Bypass With A Line Return
  - 206-221 Bypass With Backslash Newline
  - 222-228 Bypass With Tilde Expansion
  - 229-240 Bypass With Brace Expansion
  - 241-261 Bypass Characters Filter
  - 262-289 Bypass Characters Filter Via Hex Encoding
  - 290-297 Bypass With Single Quote
  - 298-305 Bypass With Double Quote
  - 306-311 Bypass With Backticks
  - 312-318 Bypass With Backslash and Slash
  - 319-327 Bypass With $@
  - 328-335 Bypass With $()
  - 336-345 Bypass With Variable Expansion
  - 346-352 Bypass With Wildcards
  - 353-360 Bypass With Random Case
- 361-401 Data Exfiltration
  - 363-384 Time Based Data Exfiltration
  - 385-401 Dns Based Data Exfiltration
- 402-427 Polyglot Command Injection
- 428-442 Tricks
  - 430-438 Backgrounding Long Running Commands
  - 439-442 Remove Arguments After The Injection
- 443-464 Labs
  - 455-464 Challenge

## Encoding Transformations

CWE: CWE-176, CWE-180 | OWASP 2021: A03 | aliases: unicode, normalization

### `Encoding Transformations/README.md` (112 lines)

- 14-87 Unicode
  - 18-54 Unicode Normalization
  - 55-87 Punycode
- 88-99 Base64
- 100-104 Labs

## External Variable Modification

CWE: CWE-473 | OWASP 2021: A03 | aliases: php extract, register_globals

### `External Variable Modification/README.md` (99 lines)

- 14-82 Methodology
  - 24-48 Overwriting Critical Variables
  - 49-66 Poisoning File Inclusion
  - 67-82 Global Variable Injection
- 83-90 Remediations

## GraphQL Injection

CWE: CWE-89, CWE-200 | OWASP 2021: A03 | aliases: graphql, introspection

### `GraphQL Injection/README.md` (496 lines)

- 30-45 Tools
- 46-279 Enumeration
  - 48-69 Common GraphQL Endpoints
  - 70-102 Identify An Injection Point
  - 103-231 Enumerate Database Schema via Introspection
  - 232-243 Enumerate Database Schema via Suggestions
  - 244-251 Enumerate Types Definition
  - 252-279 Enumerating Paths to a Target Type
- 280-419 Methodology
  - 284-346 Queries
  - 347-369 Mutations
  - 370-419 GraphQL Batching Attacks
- 420-463 Injections
  - 424-438 NOSQL Injection
  - 439-463 SQL Injection
- 464-475 Labs

## HTTP Parameter Pollution

CWE: CWE-235 | OWASP 2021: A04 | aliases: hpp

### `HTTP Parameter Pollution/README.md` (101 lines)

- 13-17 Tools
- 18-95 Methodology
  - 34-57 Parameter Pollution Table
  - 58-95 Parameter Pollution Payloads

## LDAP Injection

CWE: CWE-90 | OWASP 2021: A03 | aliases: ldap

### `LDAP Injection/README.md` (175 lines)

- 18-69 Methodology
  - 22-41 Authentication Bypass
  - 42-69 Blind Exploitation
- 70-85 Defaults Attributes
- 86-98 Exploiting userPassword Attribute
- 99-160 Scripts
  - 101-121 Discover Valid LDAP Fields
  - 122-160 Special Blind LDAP Injection
- 161-165 Labs

## LaTeX Injection

CWE: CWE-94 | OWASP 2021: A03 | aliases: latex, tex

### `LaTeX Injection/README.md` (138 lines)

- 15-91 File Manipulation
  - 17-78 Read File
  - 79-91 Write File
- 92-112 Command Execution
- 113-127 Cross Site Scripting
- 128-132 Labs

## NoSQL Injection

CWE: CWE-943 | OWASP 2021: A03 | aliases: mongodb, nosql

### `NoSQL Injection/README.md` (248 lines)

- 21-26 Tools
- 27-126 Methodology
  - 31-54 Operator Injection
  - 55-76 Authentication Bypass
  - 77-85 Extract Length Information
  - 86-114 Extract Data Information
  - 115-126 WAF and Filters
- 127-232 Blind NoSQL
  - 129-154 POST with JSON Body
  - 155-180 POST with urlencoded Body
  - 181-232 GET
- 233-237 Labs

## ORM Leak

CWE: CWE-200 | OWASP 2021: A01 | aliases: orm, django filter, prisma

### `ORM Leak/README.md` (236 lines)

- 21-99 Django (Python)
  - 32-49 Query filter
  - 50-87 Relational Filtering
  - 88-99 Error-based leaking - ReDOS
- 100-197 Prisma (Node.JS)
  - 154-197 Relational Filtering
- 198-220 Ransack (Ruby)
- 221-226 CVE

## Prompt Injection

CWE: CWE-1427 | OWASP 2021: LLM01 | aliases: llm, jailbreak

### `Prompt Injection/README.md` (244 lines)

- 17-49 Tools
- 50-81 Applications
  - 74-77 Story Generation
  - 78-81 Potential Misuse
- 82-102 System Prompt
- 103-165 Direct Prompt Injection
- 166-201 Indirect Prompt Injection
- 202-228 Special Token Injection

## SQL Injection

CWE: CWE-89 | OWASP 2021: A03 | aliases: sqli, sqlmap, union, blind

### `SQL Injection/BigQuery Injection.md` (65 lines)

- 15-25 Detection
- 26-32 BigQuery Comment
- 33-41 BigQuery Union Based
- 42-48 BigQuery Error Based
- 49-54 BigQuery Boolean Based
- 55-58 BigQuery Time Based

### `SQL Injection/Cassandra Injection.md` (58 lines)

- 14-25 CQL Injection Limitations
- 26-31 Cassandra Comment
- 32-53 Cassandra Login Bypass
  - 34-40 Example #1
  - 41-53 Example #2

### `SQL Injection/DB2 Injection.md` (142 lines)

- 19-24 DB2 Comments
- 25-35 DB2 Default Databases
- 36-50 DB2 Enumeration
- 51-61 DB2 Methodology
- 62-75 DB2 Error Based
- 76-89 DB2 Blind Based
- 90-97 DB2 Time Based
- 98-114 DB2 Command Execution
- 115-122 DB2 WAF Bypass
  - 117-122 Avoiding Quotes
- 123-136 DB2 Accounts and Privileges

### `SQL Injection/MSSQL Injection.md` (444 lines)

- 36-46 MSSQL Default Databases
- 47-54 MSSQL Comments
- 55-118 MSSQL Enumeration
  - 73-86 MSSQL List Databases
  - 87-104 MSSQL List Tables
  - 105-118 MSSQL List Columns
- 119-152 MSSQL Union Based
- 153-175 MSSQL Error Based
- 176-202 MSSQL Blind Based
  - 188-202 MSSQL Blind With Substring Equivalent
- 203-219 MSSQL Time Based
- 220-241 MSSQL Stacked Query
- 242-263 MSSQL File Manipulation
  - 244-257 MSSQL Read File
  - 258-263 MSSQL Write File
- 264-297 MSSQL Command Execution
  - 266-287 XP_CMDSHELL
  - 288-297 Python Script
- 298-338 MSSQL Out of Band
  - 300-316 MSSQL DNS exfiltration
  - 317-338 MSSQL UNC Path
- 339-372 MSSQL Trusted Links
- 373-407 MSSQL Privileges
  - 375-401 MSSQL List Permissions
  - 402-407 MSSQL Make User DBA
- 408-424 MSSQL Database Credentials
- 425-433 MSSQL OPSEC

### `SQL Injection/MySQL Injection.md` (776 lines)

- 52-58 MYSQL Default Databases
- 59-72 MYSQL Comments
- 73-110 MYSQL Testing Injection
- 111-220 MYSQL Union Based
  - 113-158 Detect Columns Number
  - 159-184 Extract Database With Information_Schema
  - 185-201 Extract Columns Name Without Information_Schema
  - 202-220 Extract Data Without Columns Name
- 221-281 MYSQL Error Based
  - 234-242 MYSQL Error Based - Basic
  - 243-259 MYSQL Error Based - UpdateXML Function
  - 260-271 MYSQL Error Based - Extractvalue Function
  - 272-281 MYSQL Error Based - NAME_CONST function (only for constants)
- 282-352 MYSQL Blind
  - 284-301 MYSQL Blind With Substring Equivalent
  - 302-319 MYSQL Blind Using a Conditional Statement
  - 320-328 MYSQL Blind With MAKE_SET
  - 329-342 MYSQL Blind With LIKE
  - 343-352 MySQL Blind with REGEXP
- 353-421 MYSQL Time Based
  - 375-413 Using SLEEP in a Subselect
  - 414-421 Using Conditional Statements
- 422-466 MYSQL DIOS - Dump in One Shot
- 467-501 MYSQL Current Queries
- 502-516 MYSQL Read Content of a File
- 517-557 MYSQL Command Execution
  - 519-527 WEBSHELL - OUTFILE Method
  - 528-534 WEBSHELL - DUMPFILE Method
  - 535-557 COMMAND - UDF Library
- 558-577 MYSQL INSERT
- 578-587 MYSQL Truncation
- 588-615 MYSQL Out of Band
  - 595-601 DNS Exfiltration
  - 602-615 UNC Path - NTLM Hash Stealing
- 616-762 MYSQL WAF Bypass
  - 618-640 Alternative to Information Schema
  - 641-672 Alternative to VERSION
  - 673-685 Alternative to GROUP_CONCAT
  - 686-704 Scientific Notation
  - 705-714 Conditional Comments
  - 715-762 Wide Byte Injection (GBK)

### `SQL Injection/OracleSQL Injection.md` (237 lines)

- 30-36 Oracle SQL Default Databases
- 37-43 Oracle SQL Comments
- 44-62 Oracle SQL Enumeration
- 63-70 Oracle SQL Database Credentials
- 71-95 Oracle SQL Methodology
  - 73-79 Oracle SQL List Databases
  - 80-88 Oracle SQL List Tables
  - 89-95 Oracle SQL List Columns
- 96-112 Oracle SQL Error Based
- 113-128 Oracle SQL Blind
  - 123-128 Oracle Blind With Substring Equivalent
- 129-135 Oracle SQL Time Based
- 136-141 Oracle SQL Out of Band
- 142-212 Oracle SQL Command Execution
  - 146-176 Oracle Java Execution
  - 177-200 Oracle Java Class
  - 201-206 Package os_command
  - 207-212 DBMS_SCHEDULER Jobs
- 213-228 OracleSQL File Manipulation
  - 217-222 OracleSQL Read File
  - 223-228 OracleSQL Write File

### `SQL Injection/PostgreSQL Injection.md` (293 lines)

- 30-36 PostgreSQL Comments
- 37-52 PostgreSQL Enumeration
- 53-63 PostgreSQL Methodology
- 64-101 PostgreSQL Error Based
  - 87-101 PostgreSQL XML Helpers
- 102-118 PostgreSQL Blind
  - 104-118 PostgreSQL Blind With Substring Equivalent
- 119-153 PostgreSQL Time Based
  - 121-128 Identify Time Based
  - 129-134 Database Dump Time Based
  - 135-140 Table Dump Time Based
  - 141-153 Columns Dump Time Based
- 154-169 PostgreSQL Out of Band
- 170-177 PostgreSQL Stacked Query
- 178-231 PostgreSQL File Manipulation
  - 180-206 PostgreSQL File Read
  - 207-231 PostgreSQL File Write
- 232-254 PostgreSQL Command Execution
  - 234-247 Using COPY TO/FROM PROGRAM
  - 248-254 Using libc.so.6
- 255-265 PostgreSQL WAF Bypass
  - 257-265 Alternative to Quotes
- 266-283 PostgreSQL Privileges
  - 268-275 PostgreSQL List Privileges
  - 276-283 PostgreSQL Superuser Role

### `SQL Injection/README.md` (597 lines)

- 41-45 Tools
- 46-80 Entry Point Detection
- 81-127 DBMS Identification
  - 83-111 DBMS Identification Keyword Based
  - 112-127 DBMS Identification Error Based
- 128-211 Authentication Bypass
  - 163-187 Raw MD5 and SHA1
  - 188-211 Hashed Passwords
- 212-235 UNION Based Injection
- 236-251 Error Based Injection
- 252-346 Blind Injection
  - 256-289 Boolean Based Injection
  - 290-300 Blind Error Based Injection
  - 301-326 Time Based Injection
  - 327-346 Out of Band (OAST)
- 347-354 Stacked Based Injection
- 355-362 Polyglot Injection
- 363-384 Routed Injection
- 385-410 Second Order SQL Injection
- 411-481 PDO Prepared Statements
- 482-564 Generic WAF Bypass
  - 486-523 No Space Allowed
  - 524-533 No Comma Allowed
  - 534-544 No Equal Allowed
  - 545-564 Case Modification
- 565-584 Labs

### `SQL Injection/SQLite Injection.md` (156 lines)

- 24-30 SQLite Comments
- 31-36 SQLite Enumeration
- 37-51 SQLite String
  - 39-51 SQLite String Methodology
- 52-69 SQLite Blind
  - 54-62 SQLite Blind Methodology
  - 63-69 SQLite Blind With Substring Equivalent
- 70-75 SQlite Error Based
- 76-82 SQlite Time Based
- 83-138 SQLite Remote Code Execution
  - 85-113 Attach Database
  - 114-138 Load_extension
- 139-150 SQLite File Manipulation
  - 141-144 SQLite Read File
  - 145-150 SQLite Write File

### `SQL Injection/SQLmap.md` (350 lines)

- 28-33 Basic Arguments For SQLmap
- 34-41 Load A Request File
- 42-51 Custom Injection Point
- 52-60 Second Order Injection
- 61-86 Getting A Shell
- 87-98 Crawl And Auto-Exploit
- 99-128 Proxy Configuration For SQLmap
- 129-314 Injection Tampering
  - 133-143 Suffix And Prefix
  - 144-214 Default Tamper Scripts
  - 215-260 Custom Tamper Scripts
  - 261-268 Custom SQL Payload
  - 269-283 Evaluate Python Code
  - 284-314 Preprocess And Postprocess Scripts
- 315-335 Reduce Requests Number
- 336-345 SQLmap Without SQL Injection

## Server Side Include Injection

CWE: CWE-97 | OWASP 2021: A03 | aliases: ssi, esi

### `Server Side Include Injection/README.md` (76 lines)

- 12-21 Tools
- 22-38 Methodology
- 39-67 Edge Side Inclusion

## Server Side Template Injection

CWE: CWE-1336, CWE-94 | OWASP 2021: A03 | aliases: ssti, jinja2, twig, freemarker

### `Server Side Template Injection/ASP.md` (35 lines)

- 12-31 ASP.NET Razor
  - 18-23 ASP.NET Razor - Basic Injection
  - 24-31 ASP.NET Razor - Command Execution

### `Server Side Template Injection/Elixir.md` (67 lines)

- 15-22 Templating Libraries
- 23-37 Universal Payloads
- 38-63 EEx
  - 43-48 EEx - Basic injections
  - 49-54 EEx - Retrieve /etc/passwd
  - 55-63 EEx - Remote Command execution

### `Server Side Template Injection/Java.md` (526 lines)

- 43-55 Templating Libraries
- 56-83 Java EL
  - 58-71 Java EL - Basic Injection
  - 72-83 Java EL - Code Execution
- 84-147 Freemarker
  - 91-98 Freemarker - Basic Injection
  - 99-105 Freemarker - Read File
  - 106-119 Freemarker - Code Execution
  - 120-133 Freemarker - Code Execution with Obfuscation
  - 134-147 Freemarker - Sandbox Bypass
- 148-177 Jinjava
  - 153-161 Jinjava - Basic Injection
  - 162-177 Jinjava - Command Execution
- 178-212 Pebble
  - 184-189 Pebble - Basic Injection
  - 190-212 Pebble - Code Execution
- 213-301 Velocity
- 302-362 Groovy
  - 306-309 Groovy - Basic injection
  - 310-317 Groovy - Read File
  - 318-324 Groovy - HTTP Request
  - 325-333 Groovy - Command Execution
  - 334-347 Groovy - Command Execution with Obfuscation
  - 348-362 Groovy - Sandbox Bypass
- 363-467 Spring Expression Language
  - 371-380 SpEL - Basic Injection
  - 381-386 SpEL - Retrieve Environment Variables
  - 387-394 SpEL - Retrieve /etc/passwd
  - 395-402 SpEL - DNS Exfiltration
  - 403-410 SpEL - Session Attributes
  - 411-467 SpEL - Command Execution
- 468-509 Object-Graph Navigation Language
  - 474-483 OGNL - Basic Injection
  - 484-509 OGNL - Command Execution

### `Server Side Template Injection/JavaScript.md` (173 lines)

- 18-35 Templating Libraries
- 36-58 Universal Payloads
- 59-102 Handlebars
  - 64-70 Handlebars - Basic Injection
  - 71-102 Handlebars - Command Execution
- 103-149 Lodash
  - 108-141 Lodash - Basic Injection
  - 142-149 Lodash - Command Execution
- 150-167 Pug

### `Server Side Template Injection/PHP.md` (347 lines)

- 26-36 Templating Libraries
- 37-59 Universal Payloads
- 60-76 Blade
- 77-105 Smarty
  - 92-105 Smarty - Code Execution with Obfuscation
- 106-205 Twig
  - 111-120 Twig - Basic Injection
  - 121-134 Twig - Template Format
  - 135-141 Twig - Arbitrary File Reading
  - 142-187 Twig - Code Execution
  - 188-205 Twig - Code Execution with Obfuscation
- 206-223 Latte
  - 210-215 Latte - Basic Injection
  - 216-223 Latte - Code Execution
- 224-241 patTemplate
- 242-305 PHPlib and HTML_Template_PHPLIB
- 306-341 Plates

### `Server Side Template Injection/Python.md` (467 lines)

- 40-52 Templating Libraries
- 53-65 Universal Payloads
- 66-113 Django
  - 70-77 Django - Basic Injection
  - 78-84 Django - Cross-Site Scripting
  - 85-90 Django - Debug Information Leak
  - 91-96 Django - Leaking App's Secret Key
  - 97-102 Django - Admin Site URL leak
  - 103-113 Django - Admin Username And Password Hash Leak
- 114-338 Jinja2
  - 119-129 Jinja2 - Basic Injection
  - 130-143 Jinja2 - Template Format
  - 144-153 Jinja2 - Debug Statement
  - 154-167 Jinja2 - Dump All Used Classes
  - 168-176 Jinja2 - Dump All Config Variables
  - 177-186 Jinja2 - Read Remote File
  - 187-192 Jinja2 - Write Into Remote File
  - 193-285 Jinja2 - Remote Command Execution
  - 286-297 Jinja2 - Remote Command Execution with Obfuscation
  - 298-338 Jinja2 - Filter Bypass
- 339-358 Tornado
  - 343-349 Tornado - Basic Injection
  - 350-358 Tornado - Remote Command Execution
- 359-457 Mako
  - 374-441 Mako - Remote Command Execution
  - 442-457 Mako - Remote Command Execution with Obfuscation

### `Server Side Template Injection/README.md` (229 lines)

- 25-49 Tools
- 50-212 Methodology
  - 52-109 Detection and Exploitation Techniques
  - 110-167 Universal Detection Payloads
  - 168-212 Manual Detection and Exploitation
- 213-218 Labs

### `Server Side Template Injection/Ruby.md` (92 lines)

- 16-27 Templating Libraries
- 28-40 Universal Payloads
- 41-87 Ruby
  - 43-56 Ruby - Basic injections
  - 57-62 Ruby - Retrieve /etc/passwd
  - 63-68 Ruby - List files and directories
  - 69-87 Ruby - Remote Command execution

## XPATH Injection

CWE: CWE-643 | OWASP 2021: A03 | aliases: xpath

### `XPATH Injection/README.md` (80 lines)

- 14-21 Tools
- 22-69 Methodology
  - 49-63 Blind Exploitation
  - 64-69 Out Of Band Exploitation
- 70-75 Labs

## XSLT Injection

CWE: CWE-91 | OWASP 2021: A03 | aliases: xslt

### `XSLT Injection/README.md` (253 lines)

- 19-22 Tools
- 23-241 Methodology
  - 25-46 Determine the Vendor and Version
  - 47-65 External Entity
  - 66-84 Read Files and SSRF Using Document
  - 85-103 Write Files with EXSLT Extension
  - 104-163 Remote Code Execution with PHP Wrapper
  - 164-185 Remote Code Execution with Java
  - 186-241 Remote Code Execution with Native .NET
- 242-245 Labs
