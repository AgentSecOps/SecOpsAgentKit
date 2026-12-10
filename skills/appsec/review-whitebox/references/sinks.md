# Sink Catalog for Source-to-Sink Review

Read this when enumerating dangerous sinks in a codebase (Workflow 2) or writing taint rules.
Grep for the sink, then trace each call site backwards to a source. A sink reached only by
constants or validated, typed values is not a finding.

Sources to trace from: request parameters, path segments, headers (including `Host`,
`X-Forwarded-*`), cookies, request bodies and uploaded files, message-queue payloads, webhooks,
data previously stored by another user (second-order), environment set by users (CI), and LLM
output.

## Injection

| Class (CWE) | Python | JavaScript / TypeScript | Java / Kotlin | Go | PHP / Ruby / C# |
|---|---|---|---|---|---|
| SQL (CWE-89) | `cursor.execute(f"...")`, `.raw()`, `.extra()`, `text()` with format, `RawSQL` | `query(\`...${}\`)`, `sequelize.query`, `knex.raw`, `$queryRawUnsafe` | `Statement.execute*`, `createQuery("..." + x)`, `@Query(nativeQuery)` with concat, `JdbcTemplate.query(String)` | `db.Query(fmt.Sprintf(...))`, `db.Exec(s + x)` | PHP `mysqli_query`, `PDO::query`; Ruby `where("... #{x}")`, `find_by_sql`; C# `FromSqlRaw`, `SqlCommand(string)` |
| NoSQL (CWE-943) | `find({"$where": ...})`, dict built from JSON body | `find(req.body)`, `$where`, `$regex` from input | `BasicQuery(String)` | `bson.M` from decoded JSON | - |
| OS command (CWE-78) | `os.system`, `subprocess.*(shell=True)`, `os.popen` | `child_process.exec`, `execSync`, `spawn(..., {shell: true})` | `Runtime.exec(String)`, `ProcessBuilder("sh","-c",x)` | `exec.Command("sh","-c",x)` | PHP `system`, `exec`, `shell_exec`, backticks; Ruby `system(str)`, `%x()`; C# `Process.Start` |
| Argument injection (CWE-88) | `subprocess.run([tool, user_arg])` where `user_arg` starts with `-` | `spawn(git, [userArg])` | `ProcessBuilder(list)` | `exec.Command("git", arg)` | - |
| Code / eval (CWE-94/95) | `eval`, `exec`, `compile` | `eval`, `new Function`, `vm.runIn*`, `setTimeout(string)` | `ScriptEngine.eval`, SpEL `parseExpression`, OGNL, MVEL | `plugin.Open`, template `FuncMap` | PHP `eval`, `assert`, `preg_replace /e`; Ruby `eval`, `instance_eval`, `send(user)` |
| Template injection (CWE-1336) | `render_template_string(x)`, `Template(x).render`, `Environment().from_string` | `ejs.render(x)`, `pug.compile(x)`, `handlebars.compile(x)`, `lodash.template(x)` | Freemarker/Velocity/Thymeleaf with user template or `__${}__` preprocessing | `text/template` with user template | Twig `createTemplate`, ERB with user template, Razor `RazorEngine.Compile` |
| LDAP / XPath (CWE-90/643) | `ldap.search_s(filter)` with format | `ldapjs search({filter})` | `DirContext.search`, `XPath.evaluate` | `ldap.NewSearchRequest` | - |
| Header / log injection (CWE-113/117) | `response.headers[x]`, logging of raw input | `res.setHeader`, `res.redirect` | `response.addHeader` | `w.Header().Set` | - |

## Files, Network and Parsers

| Class (CWE) | Python | JavaScript / TypeScript | Java / Kotlin | Go | Others |
|---|---|---|---|---|---|
| Path traversal (CWE-22) | `open(base + x)`, `os.path.join(base, x)` (absolute `x` wins), `send_file`, `send_from_directory` (safe), `zipfile.extractall` | `fs.readFile(path.join(base, x))`, `res.sendFile(x)` without `root`, `express.static` misconfig | `new File(base, x)`, `Paths.get(base, x)`, `ZipEntry.getName` (zip slip) | `filepath.Join(base, x)`, `os.Open`, `http.ServeFile` | PHP `include`/`require` (LFI/RFI), `file_get_contents` |
| SSRF (CWE-918) | `requests.get(url)`, `urllib.request.urlopen`, `httpx`, PDF/image renderers fetching URLs | `fetch(url)`, `axios(url)`, `http.get`, headless browser `page.goto` | `RestTemplate`, `WebClient`, `URL.openStream`, `HttpClient.send` | `http.Get(url)`, `http.NewRequest` | PHP `curl_exec`, `file_get_contents(url)`; webhooks, OAuth/OIDC discovery URLs, import-from-URL |
| Open redirect (CWE-601) | `redirect(request.args["next"])` | `res.redirect(req.query.url)` | `sendRedirect(x)`, `"redirect:" + x` | `http.Redirect(w, r, x, ...)` | - |
| XXE (CWE-611) | `lxml.etree.parse` with `resolve_entities=True` (default in old lxml), `xml.dom.pulldom` | `libxmljs` with `noent: true` | `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory` without disabling DTDs | `encoding/xml` (no external entities) | PHP `simplexml_load_string` with `LIBXML_NOENT`; .NET `XmlDocument` with `XmlResolver` |
| Deserialization (CWE-502) | `pickle.loads`, `yaml.load` (non-safe loader), `jsonpickle`, `shelve`, `torch.load` (weights_only=False) | `node-serialize`, `funcster`, `js-yaml` < 4 `load`, prototype pollution via merge (CWE-1321) | `ObjectInputStream.readObject`, `XMLDecoder`, Jackson default typing, `XStream`, SnakeYAML `new Yaml()` | `gob` from untrusted input (DoS) | PHP `unserialize`; Ruby `Marshal.load`, `YAML.load`; .NET `BinaryFormatter`, `TypeNameHandling` |
| Upload (CWE-434) | saving with client filename / content type into a served directory | `multer` storage with original name | `MultipartFile.transferTo` | `multipart` save | executable extensions, SVG/HTML served same-origin |

## Authentication and Crypto Sinks

- JWT verification: `jwt.decode(..., options={"verify_signature": False})`, algorithms not pinned
  (`alg: none`, HS/RS confusion), `jsonwebtoken.decode` used instead of `verify` (CWE-347)
- Password and token comparison with `==` (timing, CWE-208); reset tokens from `random`/`Math.random`
  (CWE-330); tokens without expiry or single use (CWE-640)
- Session: fixation (ID not rotated on login, CWE-384), cookies without `Secure`/`HttpOnly`/`SameSite`
- Crypto: ECB mode, static IVs, MD5/SHA1 for passwords (CWE-327/328/916), `verify=False` /
  `rejectUnauthorized: false` (CWE-295)

## Output and Client-Side Sinks

- XSS (CWE-79): `Markup(x)`, `|safe`, `mark_safe`, `dangerouslySetInnerHTML`, `v-html`,
  `innerHTML`, `document.write`, `[innerHTML]` with `bypassSecurityTrust*`
- LLM output used as code, SQL, shell, HTML or URLs is a source for every sink above (OWASP LLM05)

## Search Commands

```bash
# High-signal grep over a repository (adjust to the languages present)
rg -n --type py 'subprocess\.(run|call|Popen|check_output)\(.*shell=True|os\.system|pickle\.loads|yaml\.load\(|eval\(|render_template_string'
rg -n --type js 'child_process|\.exec\(|new Function|eval\(|dangerouslySetInnerHTML|\$queryRawUnsafe|\.raw\('
rg -n --type java 'ObjectInputStream|Runtime\.getRuntime\(\)\.exec|createQuery\(.*\+|DocumentBuilderFactory|parseExpression'
rg -n --type go 'exec\.Command\(|fmt\.Sprintf\(.*(SELECT|INSERT|UPDATE|DELETE)|http\.Get\(|filepath\.Join\('
```
