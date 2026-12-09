# PayloadsAllTheThings index: Server-Side and Infrastructure

Pinned commit `b3b51d7238064826a70892bbc25cd91b971b9765`. Ranges are `start-end` line numbers in that commit; build a link as
`https://github.com/swisskyrepo/PayloadsAllTheThings/blob/b3b51d7238064826a70892bbc25cd91b971b9765/<path>#L<start>-L<end>` or run
`scripts/patt_lookup.py show "<path>" <start>-<end>`. Headings are level 2 and 3 only.

## API Key Leaks

CWE: CWE-798, CWE-200 | OWASP 2021: A07 | aliases: secrets, api key, machine key, viewstate

### `API Key Leaks/IIS-Machine-Keys.md` (208 lines)

- 18-30 Viewstate Format
- 31-66 Machine Key Format And Locations
- 67-124 Identify Known Machine Key
- 125-133 Decode ViewState
- 134-186 Generate ViewState For RCE
  - 143-148 MAC Is Not Enabled
  - 149-168 MAC Is Enabled And Encryption Is Disabled
  - 169-186 MAC Is Enabled And Encryption Is Enabled
- 187-200 Edit Cookies With The Machine Key

### `API Key Leaks/README.md` (109 lines)

- 14-29 Tools
- 30-88 Methodology
  - 35-64 Common Causes of Leaks
  - 65-88 Validate The API Key
- 89-102 Reducing The Attack Surface

## CVE Exploits

CWE: CWE-1395 | OWASP 2021: A06 | aliases: log4shell, log4j, shellshock, heartbleed

### `CVE Exploits/Log4Shell.md` (108 lines)

- 16-27 Vulnerable code
- 28-45 Payloads
- 46-58 Scanning
- 59-73 WAF Bypass
- 74-102 Exploitation
  - 76-84 Environment variables exfiltration
  - 85-102 Remote Command Execution

### `CVE Exploits/README.md` (86 lines)

- 18-24 Tools
- 25-78 Big CVEs in the last 15 years
  - 27-41 CVE-2017-0144 - EternalBlue
  - 42-45 CVE-2017-5638 - Apache Struts 2
  - 46-49 CVE-2018-7600 - Drupalgeddon 2
  - 50-53 CVE-2019-0708 - BlueKeep
  - 54-65 CVE-2019-19781 - Citrix ADC Netscaler
  - 66-69 CVE-2014-0160 - Heartbleed
  - 70-78 CVE-2014-6271 - Shellshock

## Denial of Service

CWE: CWE-400 | OWASP 2021: - | aliases: dos, resource exhaustion

### `Denial of Service/README.md` (102 lines)

- 13-97 Methodology
  - 17-27 Locking Customer Accounts
  - 28-46 File Limits on FileSystem
  - 47-97 Memory Exhaustion - Technology Related

## Dependency Confusion

CWE: CWE-427 | OWASP 2021: A08 | aliases: supply chain, package, namespace

### `Dependency Confusion/README.md` (40 lines)

- 12-16 Tools
- 17-33 Methodology
  - 27-33 NPM Example

## Directory Traversal

CWE: CWE-22, CWE-23 | OWASP 2021: A01 | aliases: path traversal, dot dot slash, lfi

### `Directory Traversal/README.md` (356 lines)

- 27-34 Tools
- 35-151 Methodology
  - 50-63 URL Encoding
  - 64-80 Double URL Encoding
  - 81-94 Unicode Encoding
  - 95-104 Overlong UTF-8 Unicode Encoding
  - 105-119 Mangled Path
  - 120-135 NULL Bytes
  - 136-151 Reverse Proxy URL Implementation
- 152-233 Exploit
  - 156-167 UNC Share
  - 168-207 ASP NET Cookieless
  - 208-224 IIS Short Name
  - 225-233 Java URL Protocol
- 234-335 Path Traversal
  - 236-300 Linux Files
  - 301-335 Windows Files
- 336-344 Labs

## File Inclusion

CWE: CWE-98, CWE-22 | OWASP 2021: A03 | aliases: lfi, rfi, php wrappers, log poisoning

### `File Inclusion/LFI-to-RCE.md` (304 lines)

- 22-30 LFI to RCE via /proc/*/fd
- 31-39 LFI to RCE via /proc/self/environ
- 40-53 LFI to RCE via iconv
- 54-63 LFI to RCE via upload
- 64-94 LFI to RCE via upload (race)
- 95-106 LFI to RCE via upload (FindFirstFile)
- 107-114 LFI to RCE via phpinfo()
- 115-192 LFI to RCE via controlled log file
  - 134-147 RCE via SSH
  - 148-176 RCE via Mail
  - 177-192 RCE via Apache logs
- 193-220 LFI to RCE via PHP sessions
- 221-267 LFI to RCE via PHP PEARCMD
- 268-295 LFI to RCE via credentials files
  - 272-282 Windows version
  - 283-295 Linux version

### `File Inclusion/README.md` (146 lines)

- 21-28 Tools
- 29-94 Local File Inclusion
  - 48-61 Null Byte
  - 62-68 Double Encoding
  - 69-75 UTF-8 Encoding
  - 76-86 Path Truncation
  - 87-94 Filter Bypass
- 95-130 Remote File Inclusion
  - 111-116 Null Byte
  - 117-122 Double Encoding
  - 123-130 Bypass allow_url_include
- 131-137 Labs

### `File Inclusion/Wrappers.md` (276 lines)

- 20-72 Wrapper php://filter
- 73-82 Wrapper data://
- 83-91 Wrapper expect://
- 92-105 Wrapper input://
- 106-122 Wrapper zip://
- 123-200 Wrapper phar://
  - 125-142 PHAR archive structure
  - 143-200 PHAR deserialization
- 201-263 Wrapper convert.iconv:// and dechunk://
  - 203-231 Leak file content from error-based oracle
  - 232-253 Leak file content inside a custom format output
  - 254-263 Leak file content using blind file read primitive

## Google Web Toolkit

CWE: CWE-200 | OWASP 2021: - | aliases: gwt

### `Google Web Toolkit/README.md` (65 lines)

- 11-15 Tools
- 16-60 Methodology

## Headless Browser

CWE: CWE-918 | OWASP 2021: A10 | aliases: puppeteer, chrome, html to pdf

### `Headless Browser/README.md` (193 lines)

- 17-38 Headless Commands
- 39-89 Local File Read
  - 41-61 Insecure Flags
  - 62-89 PDF Rendering
- 90-135 Remote Debugging Port
- 136-164 Network
  - 138-151 Port Scanning
  - 152-164 DNS Rebinding
- 165-181 CVE

## Hidden Parameters

CWE: CWE-912 | OWASP 2021: A04 | aliases: parameter discovery, arjun

### `Hidden Parameters/README.md` (51 lines)

- 13-20 Tools
- 21-46 Methodology
  - 23-39 Bruteforce Parameters
  - 40-46 Old Parameters

## Insecure Deserialization

CWE: CWE-502 | OWASP 2021: A08 | aliases: deserialization, gadget, ysoserial, pickle

### `Insecure Deserialization/DotNET.md` (186 lines)

- 19-28 Detection
- 29-48 Tools
- 49-135 Formatters
  - 54-78 XmlSerializer
  - 79-86 DataContractSerializer
  - 87-97 NetDataContractSerializer
  - 98-105 LosFormatter
  - 106-123 JSON.NET
  - 124-135 BinaryFormatter
- 136-170 POP Gadgets

### `Insecure Deserialization/Java.md` (316 lines)

- 16-24 Detection
- 25-132 Tools
  - 27-76 Ysoserial
  - 77-84 Burp extensions
  - 85-132 Alternative Tooling
- 133-220 JSON Deserialization
- 221-238 YAML Deserialization
- 239-297 ViewState
  - 251-257 Encoding
  - 258-266 Storage
  - 267-297 Encryption

### `Insecure Deserialization/Node.md` (56 lines)

- 12-50 Methodology
  - 20-44 node-serialize
  - 45-50 funcster

### `Insecure Deserialization/PHP.md` (262 lines)

- 15-64 General Concept
- 65-89 Authentication Bypass
  - 67-89 Type Juggling
- 90-124 Object Injection
- 125-165 Finding and Using Gadgets
- 166-235 Phar Deserialization
- 236-242 Real World Examples

### `Insecure Deserialization/Python.md` (137 lines)

- 13-16 Tools
- 17-128 Methodology
  - 26-92 Pickle
  - 93-128 PyYAML

### `Insecure Deserialization/README.md` (61 lines)

- 12-30 Deserialization Identifier
- 31-41 POP Gadgets
- 42-55 Labs

### `Insecure Deserialization/Ruby.md` (97 lines)

- 11-18 Marshal Deserialization
- 19-87 YAML Deserialization

## Insecure Management Interface

CWE: CWE-284 | OWASP 2021: A05 | aliases: admin panel, actuator

### `Insecure Management Interface/README.md` (43 lines)

- 11-37 Methodology

## Insecure Source Code Management

CWE: CWE-527 | OWASP 2021: A05 | aliases: .git, svn, source disclosure

### `Insecure Source Code Management/Bazaar.md` (53 lines)

- 12-49 Tools
  - 14-21 rip-bzr.pl
  - 22-49 bzr_dumper

### `Insecure Source Code Management/Git.md` (250 lines)

- 24-112 Methodology
  - 34-92 Recovering file contents from .git/logs/HEAD
  - 93-112 Recovering file contents from .git/index
- 113-246 Tools
  - 115-182 Automatic recovery
  - 183-246 Harvesting secrets

### `Insecure Source Code Management/Mercurial.md` (24 lines)

- 11-20 Tools
  - 13-20 rip-hg.pl

### `Insecure Source Code Management/README.md` (50 lines)

- 15-42 Methodology
- 43-46 Labs

### `Insecure Source Code Management/Subversion.md` (40 lines)

- 11-18 Tools
- 19-36 Methodology

## Java RMI

CWE: CWE-502 | OWASP 2021: A08 | aliases: rmi, jmx

### `Java RMI/README.md` (146 lines)

- 15-21 Tools
- 22-73 Detection
- 74-140 Methodology
  - 78-97 RCE using beanshooter
  - 98-130 RCE using sjet or mjet
  - 131-140 RCE using Metasploit

## Regular Expression

CWE: CWE-1333 | OWASP 2021: - | aliases: redos

### `Regular Expression/README.md` (104 lines)

- 13-18 Tools
- 19-96 Methodology
  - 21-45 Evil Regex
  - 46-96 Backtrack Limit

## Request Smuggling

CWE: CWE-444 | OWASP 2021: A05 | aliases: http desync, cl.te, te.cl

### `Request Smuggling/README.md` (182 lines)

- 17-22 Tools
- 23-110 Methodology
  - 27-56 CL.TE Vulnerabilities
  - 57-94 TE.CL Vulnerabilities
  - 95-110 TE.TE Vulnerabilities
- 111-121 HTTP/2 Request Smuggling
- 122-166 Client-Side Desync
- 167-174 Labs

## Reverse Proxy Misconfigurations

CWE: CWE-441 | OWASP 2021: A05 | aliases: nginx, proxy

### `Reverse Proxy Misconfigurations/README.md` (166 lines)

- 21-33 Tools
- 34-154 Methodology
  - 36-65 HTTP Headers
  - 66-112 Nginx
  - 113-154 Caddy
- 155-161 Labs

## Server Side Request Forgery

CWE: CWE-918 | OWASP 2021: A10 | aliases: ssrf, metadata, imds

### `Server Side Request Forgery/README.md` (480 lines)

- 37-46 Tools
- 47-73 Methodology
- 74-320 Bypassing Filters
  - 76-103 Default Targets
  - 104-124 Bypass Localhost with IPv6 Notation
  - 125-140 Bypass Localhost with a Domain Redirect
  - 141-152 Bypass Localhost with CIDR
  - 153-162 Bypass Using Rare Address
  - 163-190 Bypass Using an Encoded IP Address
  - 191-207 Bypass Using Different Encoding
  - 208-216 Bypassing via ipv6 hostname
  - 217-236 Bypassing Using a Redirect
  - 237-260 Bypass Using DNS Rebinding
  - 261-281 Bypass Abusing URL Parsing Discrepancy
  - 282-295 Bypass PHP filter_var() Function
  - 296-309 Bypass Using TLD localhost
  - 310-320 Bypass Using JAR Scheme
- 321-400 Exploitation via URL Scheme
  - 323-331 File
  - 332-343 HTTP
  - 344-352 Dict
  - 353-360 SFTP
  - 361-368 TFTP
  - 369-376 LDAP
  - 377-384 Netdoc
  - 385-400 Gopher
- 401-433 Blind Exploitation
- 434-443 Upgrade to XSS
- 444-453 Labs

### `Server Side Request Forgery/SSRF-Advanced-Exploitation.md` (169 lines)

- 17-45 DNS AXFR
- 46-53 FastCGI
- 54-64 Memcached
- 65-76 MySQL
- 77-107 Redis
- 108-133 SMTP
- 134-154 WSGI
- 155-162 Zabbix

### `Server Side Request Forgery/SSRF-Cloud-Instances.md` (334 lines)

- 26-105 SSRF URL for AWS
- 106-115 SSRF URL for AWS ECS
- 116-132 SSRF URL for AWS Elastic Beanstalk
- 133-143 SSRF URL for AWS Lambda
- 144-214 SSRF URL for Google Cloud
  - 184-214 Add an SSH key
- 215-232 SSRF URL for Digital Ocean
- 233-236 SSRF URL for Packetcloud
- 237-251 SSRF URL for Azure
- 252-259 SSRF URL for OpenStack/RackSpace
- 260-267 SSRF URL for HP Helion
- 268-276 SSRF URL for Oracle Cloud
- 277-284 SSRF URL for Alibaba
- 285-296 SSRF URL for Hetzner Cloud
- 297-305 SSRF URL for Kubernetes ETCD
- 306-321 SSRF URL for Docker
- 322-329 SSRF URL for Rancher

## Upload Insecure Files

CWE: CWE-434 | OWASP 2021: A04 | aliases: file upload, webshell, htaccess, web.config

### `Upload Insecure Files/Configuration Apache .htaccess/README.md` (79 lines)

- 13-17 AddType Directive
- 18-39 Self Contained .htaccess
- 40-73 Polyglot .htaccess

### `Upload Insecure Files/README.md` (461 lines)

- 21-27 Tools
- 28-428 Methodology
  - 32-83 Defaults Extensions
  - 84-169 Upload Tricks
  - 170-184 Filename Vulnerabilities
  - 185-194 Picture Compression
  - 195-204 Picture Metadata
  - 205-247 PDF Payloads
  - 248-351 Configuration Files
  - 352-404 CVE - ImageMagick
  - 405-428 CVE - FFMpeg HLS
- 429-437 Labs

## Virtual Hosts

CWE: CWE-200 | OWASP 2021: - | aliases: vhost, host header

### `Virtual Hosts/README.md` (94 lines)

- 11-26 Tools
- 27-89 Methodology
  - 71-89 Fingerprinting VHOSTs

## Web Cache Deception

CWE: CWE-525 | OWASP 2021: A05 | aliases: cache, cache poisoning

### `Web Cache Deception/README.md` (152 lines)

- 15-18 Tools
- 19-84 Methodology
  - 36-56 Caching Sensitive Data
  - 57-84 Caching Custom JavaScript
- 85-92 Tricks
- 93-105 Detecting Web Cache Deception
- 106-134 CloudFlare Caching
- 135-138 Labs

## XXE Injection

CWE: CWE-611 | OWASP 2021: A05 | aliases: xxe, xml external entity, oob

### `XXE Injection/README.md` (689 lines)

- 41-49 Tools
- 50-77 Detect The Vulnerability
- 78-156 Exploiting XXE to Retrieve Files
  - 80-117 Classic XXE
  - 118-123 Classic XXE Base64 Encoded
  - 124-147 PHP Wrapper Inside XXE
  - 148-156 XInclude Attacks
- 157-169 Exploiting XXE to Perform SSRF Attacks
- 170-215 Exploiting XXE to Perform a Denial of Service
  - 174-186 Billion Laugh Attack
  - 187-200 YAML Attack
  - 201-215 Parameters Laugh Attack
- 216-339 Exploiting Error Based XXE
  - 218-297 Error Based - Using Local DTD File
  - 298-339 Error Based - Using Remote DTD
- 340-426 Exploiting Blind XXE to Exfiltrate Data Out of Band
  - 344-373 Basic Blind XXE
  - 374-388 Out of Band XXE
  - 389-405 XXE OOB with DTD and PHP Filter
  - 406-426 XXE OOB with Apache Karaf
- 427-474 WAF Bypasses
  - 429-452 Bypass via Character Encoding
  - 453-474 XXE on JSON Endpoints
- 475-644 XXE in Exotic Files
  - 477-527 XXE Inside SVG
  - 528-537 XXE Inside SOAP
  - 538-562 XXE Inside DOCX file
  - 563-629 XXE Inside XLSX file
  - 630-644 XXE Inside DTD file
- 645-659 Labs

## Zip Slip

CWE: CWE-22 | OWASP 2021: A01 | aliases: archive extraction, zip

### `Zip Slip/README.md` (49 lines)

- 11-15 Tools
- 16-44 Methodology
