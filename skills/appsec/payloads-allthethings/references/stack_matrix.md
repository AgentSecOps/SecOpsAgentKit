# PayloadsAllTheThings index: technology stacks

Pinned commit `b3b51d7238064826a70892bbc25cd91b971b9765`. Where to look for stack-specific payloads; ranges are line numbers.
Generic techniques (XSS, SSRF, path traversal) apply to every stack; see the group indexes.

## PHP

- `Insecure Deserialization/PHP.md` (262 lines): General Concept 15-64; Authentication Bypass 65-89; Object Injection 90-124; Finding and Using Gadgets 125-165; Phar Deserialization 166-235; Real World Examples 236-242
- `Server Side Template Injection/PHP.md` (347 lines): Templating Libraries 26-36; Universal Payloads 37-59; Blade 60-76; Smarty 77-105; Twig 106-205; Latte 206-223; patTemplate 224-241; PHPlib and HTML_Template_PHPLIB 242-305; Plates 306-341
- `File Inclusion/Wrappers.md` (276 lines): Wrapper php://filter 20-72; Wrapper data:// 73-82; Wrapper expect:// 83-91; Wrapper input:// 92-105; Wrapper zip:// 106-122; Wrapper phar:// 123-200; Wrapper convert.iconv:// and dechunk:// 201-263
- `File Inclusion/LFI-to-RCE.md` (304 lines): LFI to RCE via /proc/*/fd 22-30; LFI to RCE via /proc/self/environ 31-39; LFI to RCE via iconv 40-53; LFI to RCE via upload 54-63; LFI to RCE via upload (race) 64-94; LFI to RCE via upload (FindFirstFile) 95-106; LFI to RCE via phpinfo() 107-114; LFI to RCE via controlled log file 115-192; LFI to RCE via PHP sessions 193-220; LFI to RCE via PHP PEARCMD 221-267; LFI to RCE via credentials files 268-295
- `Type Juggling/README.md` (161 lines): Loose Comparison 16-62; Magic Hashes 63-92; Methodology 93-148; Labs 149-153
- `External Variable Modification/README.md` (99 lines): Methodology 14-82; Remediations 83-90
- `Upload Insecure Files/Configuration Apache .htaccess/README.md` (79 lines): AddType Directive 13-17; Self Contained .htaccess 18-39; Polyglot .htaccess 40-73

## Java / JVM

- `Insecure Deserialization/Java.md` (316 lines): Detection 16-24; Tools 25-132; JSON Deserialization 133-220; YAML Deserialization 221-238; ViewState 239-297
- `Server Side Template Injection/Java.md` (526 lines): Templating Libraries 43-55; Java EL 56-83; Freemarker 84-147; Jinjava 148-177; Pebble 178-212; Velocity 213-301; Groovy 302-362; Spring Expression Language 363-467; Object-Graph Navigation Language 468-509
- `Java RMI/README.md` (146 lines): Tools 15-21; Detection 22-73; Methodology 74-140
- `CVE Exploits/Log4Shell.md` (108 lines): Vulnerable code 16-27; Payloads 28-45; Scanning 46-58; WAF Bypass 59-73; Exploitation 74-102
- `Google Web Toolkit/README.md` (65 lines): Tools 11-15; Methodology 16-60
- `XXE Injection/README.md` (689 lines): Tools 41-49; Detect The Vulnerability 50-77; Exploiting XXE to Retrieve Files 78-156; Exploiting XXE to Perform SSRF Attacks 157-169; Exploiting XXE to Perform a Denial of Service 170-215; Exploiting Error Based XXE 216-339; Exploiting Blind XXE to Exfiltrate Data Out of Band 340-426; WAF Bypasses 427-474; XXE in Exotic Files 475-644; Labs 645-659

## .NET / IIS

- `Insecure Deserialization/DotNET.md` (186 lines): Detection 19-28; Tools 29-48; Formatters 49-135; POP Gadgets 136-170
- `Server Side Template Injection/ASP.md` (35 lines): ASP.NET Razor 12-31
- `API Key Leaks/IIS-Machine-Keys.md` (208 lines): Viewstate Format 18-30; Machine Key Format And Locations 31-66; Identify Known Machine Key 67-124; Decode ViewState 125-133; Generate ViewState For RCE 134-186; Edit Cookies With The Machine Key 187-200
- `Upload Insecure Files/README.md` (461 lines): 

## Node.js / JavaScript

- `Insecure Deserialization/Node.md` (56 lines): Methodology 12-50
- `Prototype Pollution/README.md` (192 lines): Tools 18-26; Methodology 27-169; Labs 170-174
- `Server Side Template Injection/JavaScript.md` (173 lines): Templating Libraries 18-35; Universal Payloads 36-58; Handlebars 59-102; Lodash 103-149; Pug 150-167
- `XSS Injection/5 - XSS in Angular.md` (342 lines): Client Side Template Injection 12-296; Automatic Sanitization 297-334

## Python

- `Insecure Deserialization/Python.md` (137 lines): Tools 13-16; Methodology 17-128
- `Server Side Template Injection/Python.md` (467 lines): Templating Libraries 40-52; Universal Payloads 53-65; Django 66-113; Jinja2 114-338; Tornado 339-358; Mako 359-457
- `ORM Leak/README.md` (236 lines): Django (Python) 21-99
- `Upload Insecure Files/README.md` (461 lines): 

## Ruby

- `Insecure Deserialization/Ruby.md` (97 lines): Marshal Deserialization 11-18; YAML Deserialization 19-87
- `Server Side Template Injection/Ruby.md` (92 lines): Templating Libraries 16-27; Universal Payloads 28-40; Ruby 41-87

## Elixir

- `Server Side Template Injection/Elixir.md` (67 lines): Templating Libraries 15-22; Universal Payloads 23-37; EEx 38-63

## MySQL / MariaDB

- `SQL Injection/MySQL Injection.md` (776 lines): MYSQL Default Databases 52-58; MYSQL Comments 59-72; MYSQL Testing Injection 73-110; MYSQL Union Based 111-220; MYSQL Error Based 221-281; MYSQL Blind 282-352; MYSQL Time Based 353-421; MYSQL DIOS - Dump in One Shot 422-466; MYSQL Current Queries 467-501; MYSQL Read Content of a File 502-516; MYSQL Command Execution 517-557; MYSQL INSERT 558-577

## PostgreSQL

- `SQL Injection/PostgreSQL Injection.md` (293 lines): PostgreSQL Comments 30-36; PostgreSQL Enumeration 37-52; PostgreSQL Methodology 53-63; PostgreSQL Error Based 64-101; PostgreSQL Blind 102-118; PostgreSQL Time Based 119-153; PostgreSQL Out of Band 154-169; PostgreSQL Stacked Query 170-177; PostgreSQL File Manipulation 178-231; PostgreSQL Command Execution 232-254; PostgreSQL WAF Bypass 255-265; PostgreSQL Privileges 266-283

## Microsoft SQL Server

- `SQL Injection/MSSQL Injection.md` (444 lines): MSSQL Default Databases 36-46; MSSQL Comments 47-54; MSSQL Enumeration 55-118; MSSQL Union Based 119-152; MSSQL Error Based 153-175; MSSQL Blind Based 176-202; MSSQL Time Based 203-219; MSSQL Stacked Query 220-241; MSSQL File Manipulation 242-263; MSSQL Command Execution 264-297; MSSQL Out of Band 298-338; MSSQL Trusted Links 339-372
- `Methodology and Resources/MSSQL Server - Cheatsheet.md` (62 lines): 

## Oracle

- `SQL Injection/OracleSQL Injection.md` (237 lines): Oracle SQL Default Databases 30-36; Oracle SQL Comments 37-43; Oracle SQL Enumeration 44-62; Oracle SQL Database Credentials 63-70; Oracle SQL Methodology 71-95; Oracle SQL Error Based 96-112; Oracle SQL Blind 113-128; Oracle SQL Time Based 129-135; Oracle SQL Out of Band 136-141; Oracle SQL Command Execution 142-212; OracleSQL File Manipulation 213-228

## SQLite

- `SQL Injection/SQLite Injection.md` (156 lines): SQLite Comments 24-30; SQLite Enumeration 31-36; SQLite String 37-51; SQLite Blind 52-69; SQlite Error Based 70-75; SQlite Time Based 76-82; SQLite Remote Code Execution 83-138; SQLite File Manipulation 139-150

## IBM DB2

- `SQL Injection/DB2 Injection.md` (142 lines): DB2 Comments 19-24; DB2 Default Databases 25-35; DB2 Enumeration 36-50; DB2 Methodology 51-61; DB2 Error Based 62-75; DB2 Blind Based 76-89; DB2 Time Based 90-97; DB2 Command Execution 98-114; DB2 WAF Bypass 115-122; DB2 Accounts and Privileges 123-136

## Google BigQuery

- `SQL Injection/BigQuery Injection.md` (65 lines): Detection 15-25; BigQuery Comment 26-32; BigQuery Union Based 33-41; BigQuery Error Based 42-48; BigQuery Boolean Based 49-54; BigQuery Time Based 55-58

## Cassandra

- `SQL Injection/Cassandra Injection.md` (58 lines): CQL Injection Limitations 14-25; Cassandra Comment 26-31; Cassandra Login Bypass 32-53

## MongoDB / NoSQL

- `NoSQL Injection/README.md` (248 lines): Tools 21-26; Methodology 27-126; Blind NoSQL 127-232; Labs 233-237

## GraphQL

- `GraphQL Injection/README.md` (496 lines): Tools 30-45; Enumeration 46-279; Methodology 280-419; Injections 420-463; Labs 464-475

## Cloud metadata (AWS / GCP / Azure / others)

- `Server Side Request Forgery/SSRF-Cloud-Instances.md` (334 lines): SSRF URL for AWS 26-105; SSRF URL for AWS ECS 106-115; SSRF URL for AWS Elastic Beanstalk 116-132; SSRF URL for AWS Lambda 133-143; SSRF URL for Google Cloud 144-214; SSRF URL for Digital Ocean 215-232; SSRF URL for Packetcloud 233-236; SSRF URL for Azure 237-251; SSRF URL for OpenStack/RackSpace 252-259; SSRF URL for HP Helion 260-267; SSRF URL for Oracle Cloud 268-276; SSRF URL for Alibaba 277-284

## Reverse proxies / CDNs (Nginx, Apache, caches)

- `Reverse Proxy Misconfigurations/README.md` (166 lines): Tools 21-33; Methodology 34-154; Labs 155-161
- `Request Smuggling/README.md` (182 lines): Tools 17-22; Methodology 23-110; HTTP/2 Request Smuggling 111-121; Client-Side Desync 122-166; Labs 167-174
- `Web Cache Deception/README.md` (152 lines): Tools 15-18; Methodology 19-84; Tricks 85-92; Detecting Web Cache Deception 93-105; CloudFlare Caching 106-134; Labs 135-138

## LLM applications

- `Prompt Injection/README.md` (244 lines): Tools 17-49; Applications 50-81; System Prompt 82-102; Direct Prompt Injection 103-165; Indirect Prompt Injection 166-201; Special Token Injection 202-228

## Version control exposure (Git, SVN, Mercurial, Bazaar)

- `Insecure Source Code Management/Git.md` (250 lines): Methodology 24-112; Tools 113-246
- `Insecure Source Code Management/Subversion.md` (40 lines): Tools 11-18; Methodology 19-36
- `Insecure Source Code Management/Mercurial.md` (24 lines): Tools 11-20
- `Insecure Source Code Management/Bazaar.md` (53 lines): Tools 12-49
