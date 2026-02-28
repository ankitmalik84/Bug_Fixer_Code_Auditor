"""Regex-based pattern scanner for security vulnerabilities and common bugs."""

import re
from typing import Any

PATTERNS: list[dict[str, Any]] = [
    # ═══════════════════════════════════════════════════════════════════
    # INJECTION ATTACKS
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "SQL Injection",
        "pattern": r"""(?:execute|cursor\.execute|\.raw|\.extra)\s*\(\s*(?:f[\"']|[\"'].*%s|.*\.format\()""",
        "severity": "Critical",
        "category": "security",
        "message": "Possible SQL injection via string formatting. Use parameterized queries.",
        "languages": {"python", "ruby", "php"},
    },
    {
        "name": "SQL Injection (JS/TS)",
        "pattern": r"""\.query\s*\(\s*(?:`[^`]*\$\{|[\"'].*\+)""",
        "severity": "Critical",
        "category": "security",
        "message": "Possible SQL injection via string interpolation. Use parameterized queries.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "NoSQL Injection",
        "pattern": r"""\$(?:where|regex|gt|gte|lt|lte|ne|nin|in|or|and)\b.*(?:req\.|params\.|body\.|query\.)""",
        "severity": "High",
        "category": "security",
        "message": "Possible NoSQL injection. Sanitize user input before passing to database queries.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "Shell Injection",
        "pattern": r"""(?:os\.system|os\.popen|subprocess\.call|subprocess\.run|subprocess\.Popen)\s*\(\s*(?:f[\"']|[\"'].*%|.*\+)""",
        "severity": "High",
        "category": "security",
        "message": "Possible shell injection via string concatenation. Use argument lists instead.",
        "languages": {"python"},
    },
    {
        "name": "Shell Injection (shell=True)",
        "pattern": r"""subprocess\.(?:call|run|Popen)\s*\(.*shell\s*=\s*True""",
        "severity": "High",
        "category": "security",
        "message": "subprocess with shell=True is vulnerable to shell injection. Use shell=False with a list of args.",
        "languages": {"python"},
    },
    {
        "name": "Command Injection (JS)",
        "pattern": r"""child_process\.exec\s*\(|exec\s*\(\s*(?:`|[\"'].*\+)""",
        "severity": "High",
        "category": "security",
        "message": "child_process.exec() with user input enables command injection. Use execFile() with args array.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "LDAP Injection",
        "pattern": r"""ldap_(?:search|bind|compare)\s*\(.*(?:\+|%|\.format|f[\"'])""",
        "severity": "High",
        "category": "security",
        "message": "Possible LDAP injection. Sanitize and escape LDAP special characters in user input.",
        "languages": None,
    },
    {
        "name": "Template Injection (SSTI)",
        "pattern": r"""(?:render_template_string|Template)\s*\(\s*(?:f[\"']|[\"'].*%|.*\.format\(|.*\+)""",
        "severity": "Critical",
        "category": "security",
        "message": "Server-Side Template Injection (SSTI). Never pass user input directly to template engines.",
        "languages": {"python"},
    },
    {
        "name": "Template Injection (JS)",
        "pattern": r"""(?:new\s+Function|eval)\s*\(.*(?:req\.|params\.|body\.|query\.)""",
        "severity": "Critical",
        "category": "security",
        "message": "Possible template/code injection via dynamic function creation with user input.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "Log Injection",
        "pattern": r"""(?:logger?\.(?:info|warn|error|debug|critical)|print)\s*\(\s*(?:f[\"'].*(?:request|req\.|input|user)|.*(?:request|req\.|input|user).*\+)""",
        "severity": "Medium",
        "category": "security",
        "message": "User input logged without sanitization. Attackers can forge log entries or inject ANSI codes.",
        "languages": None,
    },
    {
        "name": "XPath Injection",
        "pattern": r"""xpath\s*\(.*(?:\+|%|\.format|f[\"'])""",
        "severity": "High",
        "category": "security",
        "message": "Possible XPath injection. Use parameterized XPath queries or sanitize input.",
        "languages": None,
    },

    # ═══════════════════════════════════════════════════════════════════
    # XSS / HTML INJECTION
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "XSS Risk (innerHTML)",
        "pattern": r"""\.innerHTML\s*=|dangerouslySetInnerHTML""",
        "severity": "High",
        "category": "security",
        "message": "Direct HTML injection risk (XSS). Sanitize user input before rendering.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "XSS Risk (document.write)",
        "pattern": r"""document\.write\s*\(""",
        "severity": "High",
        "category": "security",
        "message": "document.write() can inject arbitrary HTML. Use DOM APIs instead.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "XSS Risk (jQuery html)",
        "pattern": r"""\$\s*\(.*\)\.html\s*\((?!['\"]\s*\))""",
        "severity": "High",
        "category": "security",
        "message": "jQuery .html() with dynamic content is an XSS risk. Use .text() or sanitize input.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "Unescaped Template (Jinja/Twig)",
        "pattern": r"""\{\{.*\|safe\s*\}\}|\{!!.*!!\}""",
        "severity": "High",
        "category": "security",
        "message": "Unescaped template output bypasses XSS protection. Only use |safe or {!! !!} with trusted data.",
        "languages": None,
    },

    # ═══════════════════════════════════════════════════════════════════
    # SSRF / PATH TRAVERSAL / REDIRECT
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "SSRF Risk",
        "pattern": r"""(?:requests\.(?:get|post|put|delete|patch|head)|urllib\.request\.urlopen|fetch|axios\.(?:get|post)|http\.(?:get|request))\s*\(\s*(?:f[\"']|.*(?:request|req\.|params|body|query|input|user))""",
        "severity": "High",
        "category": "security",
        "message": "Server-Side Request Forgery (SSRF). Validate and whitelist URLs when making requests with user-supplied input.",
        "languages": None,
    },
    {
        "name": "Path Traversal",
        "pattern": r"""(?:open|read_file|send_file|send_from_directory|os\.path\.join)\s*\(.*(?:request|req\.|params|body|query|input|user)""",
        "severity": "High",
        "category": "security",
        "message": "Possible path traversal. Validate file paths and ensure they stay within expected directories.",
        "languages": None,
    },
    {
        "name": "Path Traversal (unsanitized join)",
        "pattern": r"""os\.path\.join\s*\(.*,\s*(?:request|req\.|params|input|user)""",
        "severity": "High",
        "category": "security",
        "message": "os.path.join with user input is vulnerable to path traversal. Use os.path.realpath() and validate the result.",
        "languages": {"python"},
    },
    {
        "name": "Open Redirect",
        "pattern": r"""(?:redirect|res\.redirect|Response\.redirect|window\.location|location\.href)\s*(?:=|\()\s*(?:request|req\.|params|body|query|input|user)""",
        "severity": "Medium",
        "category": "security",
        "message": "Open redirect vulnerability. Validate redirect URLs against an allowlist of trusted destinations.",
        "languages": None,
    },

    # ═══════════════════════════════════════════════════════════════════
    # AUTHENTICATION / SESSION / CORS
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "CORS Wildcard",
        "pattern": r"""(?:Access-Control-Allow-Origin|cors\s*\()\s*(?::\s*|=\s*)?[\"']\*[\"']""",
        "severity": "High",
        "category": "security",
        "message": "CORS wildcard '*' allows any origin. Restrict to specific trusted domains in production.",
        "languages": None,
    },
    {
        "name": "CORS All Origins",
        "pattern": r"""(?:allow_origins|origins)\s*=\s*\[\s*[\"']\*[\"']\s*\]""",
        "severity": "High",
        "category": "security",
        "message": "CORS allows all origins. Restrict to specific trusted domains in production.",
        "languages": {"python"},
    },
    {
        "name": "Missing CSRF Protection",
        "pattern": r"""@app\.(?:route|post|put|delete|patch)\s*\(.*methods\s*=.*(?:POST|PUT|DELETE|PATCH)""",
        "severity": "Medium",
        "category": "security",
        "message": "State-changing endpoint. Ensure CSRF protection is enabled (Flask-WTF, Django middleware, etc.).",
        "languages": {"python"},
    },
    {
        "name": "JWT None Algorithm",
        "pattern": r"""(?:algorithms?\s*=\s*\[?\s*[\"']none[\"']|algorithm\s*=\s*[\"']none[\"'])""",
        "severity": "Critical",
        "category": "security",
        "message": "JWT 'none' algorithm allows token forgery. Always specify a strong algorithm (HS256, RS256).",
        "languages": None,
    },
    {
        "name": "JWT Secret Hardcoded",
        "pattern": r"""jwt\.(?:encode|decode)\s*\(.*(?:secret|key)\s*=\s*[\"'][^\"']+[\"']""",
        "severity": "High",
        "category": "security",
        "message": "Hardcoded JWT secret. Store in environment variable or secrets manager.",
        "languages": {"python"},
    },
    {
        "name": "JWT No Verification",
        "pattern": r"""jwt\.decode\s*\(.*(?:verify\s*=\s*False|options\s*=\s*\{[^}]*verify[^}]*False)""",
        "severity": "Critical",
        "category": "security",
        "message": "JWT signature verification disabled. Tokens can be forged by anyone.",
        "languages": {"python"},
    },
    {
        "name": "Session Cookie Insecure",
        "pattern": r"""(?:SESSION_COOKIE_SECURE|session\.cookie_secure|cookie.*secure)\s*(?:=|:)\s*(?:False|false|0)""",
        "severity": "High",
        "category": "security",
        "message": "Session cookie not marked Secure. Cookies can be intercepted over HTTP.",
        "languages": None,
    },
    {
        "name": "Missing HttpOnly Cookie",
        "pattern": r"""set_cookie\s*\((?!.*httponly\s*=\s*True)""",
        "severity": "Medium",
        "category": "security",
        "message": "Cookie set without HttpOnly flag. Client-side scripts can read this cookie (XSS risk).",
        "languages": {"python"},
    },

    # ═══════════════════════════════════════════════════════════════════
    # SECRETS & CREDENTIALS
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "Hardcoded Secret",
        "pattern": r"""(?:password|secret|api_key|apikey|token|auth|credential|private_key)\s*=\s*[\"'][^\"']{8,}[\"']""",
        "severity": "Critical",
        "category": "security",
        "message": "Hardcoded secret detected. Move to environment variables or a secrets manager.",
        "languages": None,
    },
    {
        "name": "Hardcoded AWS Key",
        "pattern": r"""AKIA[0-9A-Z]{16}""",
        "severity": "Critical",
        "category": "security",
        "message": "Hardcoded AWS access key detected. Rotate immediately and use IAM roles.",
        "languages": None,
    },
    {
        "name": "Private Key in Source",
        "pattern": r"""-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----""",
        "severity": "Critical",
        "category": "security",
        "message": "Private key embedded in source code. Remove and use secure key management.",
        "languages": None,
    },
    {
        "name": "Google API Key",
        "pattern": r"""AIza[0-9A-Za-z_-]{35}""",
        "severity": "High",
        "category": "security",
        "message": "Possible Google API key in source. Use environment variables.",
        "languages": None,
    },
    {
        "name": "GitHub Token",
        "pattern": r"""(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}""",
        "severity": "Critical",
        "category": "security",
        "message": "GitHub personal access token in source. Rotate and use environment variables.",
        "languages": None,
    },
    {
        "name": "Slack Token",
        "pattern": r"""xox[bpors]-[0-9]{10,13}-[0-9A-Za-z-]+""",
        "severity": "Critical",
        "category": "security",
        "message": "Slack token in source code. Rotate immediately.",
        "languages": None,
    },
    {
        "name": "Generic Base64 Secret",
        "pattern": r"""(?:secret|key|token|password)\s*[:=]\s*[\"'][A-Za-z0-9+/]{40,}={0,2}[\"']""",
        "severity": "High",
        "category": "security",
        "message": "Possible base64-encoded secret. Verify and move to secure storage if sensitive.",
        "languages": None,
    },
    {
        "name": "Connection String with Password",
        "pattern": r"""(?:mysql|postgres|postgresql|mongodb|redis|amqp)://\w+:[^@\s]+@""",
        "severity": "Critical",
        "category": "security",
        "message": "Database connection string with embedded password. Use environment variables.",
        "languages": None,
    },

    # ═══════════════════════════════════════════════════════════════════
    # CRYPTOGRAPHY
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "Weak Crypto (MD5/SHA1)",
        "pattern": r"""\b(?:md5|sha1)\s*\(|\bMD5\b|\bSHA1\b|hashlib\.(?:md5|sha1)\s*\(""",
        "severity": "Medium",
        "category": "security",
        "message": "Weak hashing algorithm. Use SHA-256+ for integrity, bcrypt/argon2 for passwords.",
        "languages": None,
    },
    {
        "name": "Insecure Random",
        "pattern": r"""\brandom\.(?:random|randint|choice|randrange|shuffle)\s*\(""",
        "severity": "High",
        "category": "security",
        "message": "random module is not cryptographically secure. Use secrets module for tokens, passwords, and security-sensitive values.",
        "languages": {"python"},
    },
    {
        "name": "Insecure Random (JS)",
        "pattern": r"""Math\.random\s*\(\s*\)""",
        "severity": "High",
        "category": "security",
        "message": "Math.random() is not cryptographically secure. Use crypto.randomBytes() or crypto.getRandomValues().",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "ECB Mode",
        "pattern": r"""(?:AES\.MODE_ECB|mode\s*=\s*[\"']?ECB|\/ECB\/)""",
        "severity": "High",
        "category": "security",
        "message": "ECB mode is insecure—identical blocks produce identical ciphertext. Use CBC or GCM.",
        "languages": None,
    },
    {
        "name": "Hardcoded IV/Nonce",
        "pattern": r"""(?:iv|nonce|initialization_vector)\s*=\s*(?:b[\"']|[\"'])""",
        "severity": "High",
        "category": "security",
        "message": "Hardcoded initialization vector. IVs/nonces must be random and unique per encryption.",
        "languages": None,
    },

    # ═══════════════════════════════════════════════════════════════════
    # DESERIALIZATION & CODE EXECUTION
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "eval/exec Usage",
        "pattern": r"""\beval\s*\(|\bexec\s*\(""",
        "severity": "High",
        "category": "security",
        "message": "eval()/exec() can execute arbitrary code. Avoid or use safe alternatives.",
        "languages": {"python", "javascript"},
    },
    {
        "name": "Insecure Deserialization (Python)",
        "pattern": r"""pickle\.loads?\s*\(|yaml\.(?:load|unsafe_load)\s*\((?!.*Loader)|marshal\.loads?\s*\(""",
        "severity": "High",
        "category": "security",
        "message": "Insecure deserialization can lead to remote code execution. Use safe loaders.",
        "languages": {"python"},
    },
    {
        "name": "Insecure Deserialization (JS)",
        "pattern": r"""(?:node-serialize|serialize-javascript).*unserialize|JSON\.parse\s*\(\s*(?:req\.|request\.|body\.)""",
        "severity": "High",
        "category": "security",
        "message": "Deserializing untrusted input can lead to prototype pollution or code execution.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "Prototype Pollution",
        "pattern": r"""(?:__proto__|constructor\s*\[\s*[\"']prototype[\"']\]|Object\.assign\s*\(\s*\{\s*\}\s*,\s*(?:req\.|params\.|body\.|query\.))""",
        "severity": "High",
        "category": "security",
        "message": "Possible prototype pollution. Sanitize object keys or use Object.create(null).",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "Prototype Pollution (lodash merge)",
        "pattern": r"""(?:_\.merge|_\.defaultsDeep|lodash\.merge)\s*\(.*(?:req\.|params\.|body\.|query\.)""",
        "severity": "High",
        "category": "security",
        "message": "Deep merge with user input can cause prototype pollution. Validate keys first.",
        "languages": {"javascript", "typescript"},
    },

    # ═══════════════════════════════════════════════════════════════════
    # TLS / NETWORK
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "Insecure HTTP",
        "pattern": r"""(?:http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|::1))""",
        "severity": "Medium",
        "category": "security",
        "message": "Insecure HTTP URL. Use HTTPS for production endpoints.",
        "languages": None,
    },
    {
        "name": "Disabled SSL Verification",
        "pattern": r"""verify\s*=\s*False|SSL_VERIFY.*=.*False|NODE_TLS_REJECT_UNAUTHORIZED.*=.*[\"']?0[\"']?|rejectUnauthorized\s*:\s*false""",
        "severity": "High",
        "category": "security",
        "message": "SSL/TLS verification disabled. This enables man-in-the-middle attacks.",
        "languages": None,
    },

    # ═══════════════════════════════════════════════════════════════════
    # CONFIG & DEPLOYMENT
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "Debug Mode Enabled",
        "pattern": r"""DEBUG\s*=\s*True|app\.run\(.*debug\s*=\s*True""",
        "severity": "Medium",
        "category": "security",
        "message": "Debug mode enabled. Disable in production to prevent information leakage.",
        "languages": {"python"},
    },
    {
        "name": "Binding to 0.0.0.0",
        "pattern": r"""(?:host|bind)\s*=\s*[\"']0\.0\.0\.0[\"']""",
        "severity": "Low",
        "category": "security",
        "message": "Binding to all interfaces (0.0.0.0). Ensure this is intended and firewalled in production.",
        "languages": None,
    },
    {
        "name": "Exposed Stack Trace",
        "pattern": r"""(?:traceback\.(?:print_exc|format_exc)|\.stack|stackTrace)\s*\(""",
        "severity": "Medium",
        "category": "security",
        "message": "Stack traces exposed to users can leak internal paths and logic. Use generic error messages in production.",
        "languages": None,
    },
    {
        "name": "Verbose Error Response",
        "pattern": r"""(?:str\(e\)|repr\(e\)|e\.message|err\.message|error\.message)""",
        "severity": "Low",
        "category": "security",
        "message": "Raw error messages may leak sensitive details. Return generic error messages to clients.",
        "languages": None,
    },

    # ═══════════════════════════════════════════════════════════════════
    # PERFORMANCE / RESOURCE
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "ReDoS Risk",
        "pattern": r"""re\.compile\s*\(\s*[\"'].*(?:\.\*){2,}|re\.compile\s*\(\s*[\"'].*\(.*\+\).*\+""",
        "severity": "Medium",
        "category": "security",
        "message": "Potentially catastrophic regex backtracking (ReDoS). Simplify or use a timeout.",
        "languages": {"python"},
    },
    {
        "name": "ReDoS Risk (JS)",
        "pattern": r"""new\s+RegExp\s*\(.*(?:req\.|params\.|body\.|query\.|input)""",
        "severity": "High",
        "category": "security",
        "message": "Dynamic regex from user input can cause ReDoS. Validate/escape input or use a timeout.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "Synchronous File I/O in Async",
        "pattern": r"""(?:readFileSync|writeFileSync|existsSync|mkdirSync|readdirSync)""",
        "severity": "Medium",
        "category": "performance",
        "message": "Synchronous file I/O blocks the event loop. Use async equivalents in server code.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "N+1 Query Pattern",
        "pattern": r"""for\s+.*\bin\b.*:[\s\S]*?\.(?:query|execute|find|get|filter)\s*\(""",
        "severity": "Medium",
        "category": "performance",
        "message": "Possible N+1 query pattern (query inside a loop). Use batch queries or eager loading.",
        "languages": None,
    },

    # ═══════════════════════════════════════════════════════════════════
    # DOCKER / INFRA
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "Docker Running as Root",
        "pattern": r"""^(?!.*USER\s).*(?:FROM|ENTRYPOINT|CMD)""",
        "severity": "Medium",
        "category": "security",
        "message": "Dockerfile may run as root. Add a USER directive for least-privilege.",
        "languages": None,
    },
    {
        "name": "Docker Latest Tag",
        "pattern": r"""FROM\s+\S+:latest\b""",
        "severity": "Low",
        "category": "quality",
        "message": "Using ':latest' tag in Dockerfile is non-deterministic. Pin to a specific version.",
        "languages": None,
    },
    {
        "name": "Docker COPY Secrets",
        "pattern": r"""COPY\s+.*(?:\.env|credentials|secret|\.pem|\.key)\b""",
        "severity": "High",
        "category": "security",
        "message": "Copying secrets into Docker image. Use build args, secrets mount, or runtime env vars.",
        "languages": None,
    },

    # ═══════════════════════════════════════════════════════════════════
    # CODE QUALITY / BUGS
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "TODO/FIXME/HACK",
        "pattern": r"""#\s*(?:TODO|FIXME|HACK|XXX|BUG)\b|//\s*(?:TODO|FIXME|HACK|XXX|BUG)\b""",
        "severity": "Info",
        "category": "quality",
        "message": "Unresolved TODO/FIXME comment. Review and address or remove.",
        "languages": None,
    },
    {
        "name": "Empty Catch Block",
        "pattern": r"""catch\s*\([^)]*\)\s*\{\s*\}""",
        "severity": "Medium",
        "category": "bug",
        "message": "Empty catch block silently swallows errors. Log or handle the exception.",
        "languages": {"javascript", "typescript", "java"},
    },
    {
        "name": "Console Log in Production",
        "pattern": r"""console\.(log|debug|info)\s*\(""",
        "severity": "Low",
        "category": "quality",
        "message": "console.log() left in code. Use a proper logging framework for production.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "Magic Number",
        "pattern": r"""(?:if|while|for|return)\s.*\b(?:86400|3600|1000|60000|1024|65535)\b""",
        "severity": "Low",
        "category": "quality",
        "message": "Magic number detected. Extract to a named constant for readability.",
        "languages": None,
    },
    {
        "name": "Broad Exception Catch",
        "pattern": r"""except\s+Exception\s*:|catch\s*\(\s*(?:Exception|Error)\s""",
        "severity": "Low",
        "category": "quality",
        "message": "Catching broad Exception class. Catch specific exceptions when possible.",
        "languages": None,
    },
    {
        "name": "Hardcoded IP Address",
        "pattern": r"""\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b""",
        "severity": "Low",
        "category": "quality",
        "message": "Hardcoded internal IP address. Use configuration or DNS for flexibility.",
        "languages": None,
    },
    {
        "name": "Temporary File Not Cleaned Up",
        "pattern": r"""(?:tempfile\.mktemp|tmpfile|tmp_path\s*=)(?!.*finally)""",
        "severity": "Medium",
        "category": "bug",
        "message": "Temporary file may not be cleaned up. Use tempfile.NamedTemporaryFile or 'with' context.",
        "languages": {"python"},
    },
    {
        "name": "Race Condition (TOCTOU)",
        "pattern": r"""os\.path\.exists\s*\(.*\)[\s\S]{0,100}(?:open|os\.remove|os\.unlink|shutil)""",
        "severity": "Medium",
        "category": "bug",
        "message": "Time-of-check to time-of-use (TOCTOU) race condition. Use try/except instead of check-then-act.",
        "languages": {"python"},
    },
    {
        "name": "Mutable Default in Dataclass",
        "pattern": r"""@dataclass[\s\S]*?:\s*(?:list|dict|set)\s*=\s*(?:field\s*\(\s*default_factory)?""",
        "severity": "Medium",
        "category": "bug",
        "message": "Mutable default in dataclass. Use field(default_factory=list) instead of direct assignment.",
        "languages": {"python"},
    },
    {
        "name": "Infinite Recursion Risk",
        "pattern": r"""def\s+(\w+)\s*\([^)]*\)\s*:[\s\S]{0,200}?\breturn\s+\1\s*\(""",
        "severity": "Medium",
        "category": "bug",
        "message": "Function appears to recurse unconditionally. Ensure there is a base case.",
        "languages": {"python"},
    },

    # ═══════════════════════════════════════════════════════════════════
    # PRODUCTION READINESS: THREADING / CONCURRENCY
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "Thread Without Join",
        "pattern": r"""(?:threading\.Thread|Thread)\s*\([^)]*\)\.start\s*\(\s*\)""",
        "severity": "Medium",
        "category": "production",
        "message": "Thread started without .join(). Orphan threads can cause data loss on shutdown. Track threads and join them.",
        "languages": {"python"},
    },
    {
        "name": "Lock Without Try/Finally",
        "pattern": r"""\.acquire\s*\(\s*\)(?![\s\S]{0,50}try\s*:)""",
        "severity": "Medium",
        "category": "production",
        "message": "Lock acquired without try/finally to guarantee release. Use 'with lock:' or try/finally to prevent deadlocks.",
        "languages": {"python"},
    },
    {
        "name": "Global Variable in Thread",
        "pattern": r"""(?:global\s+\w+)[\s\S]{0,200}(?:threading\.Thread|Thread)\s*\(""",
        "severity": "High",
        "category": "production",
        "message": "Global variable used near thread creation. Shared mutable state without locks causes race conditions.",
        "languages": {"python"},
    },
    {
        "name": "Goroutine Leak Risk",
        "pattern": r"""go\s+func\s*\(""",
        "severity": "Medium",
        "category": "production",
        "message": "Goroutine spawned with anonymous function. Ensure proper cancellation via context or channel to avoid goroutine leaks.",
        "languages": {"go"},
    },
    {
        "name": "Java Synchronized Nested",
        "pattern": r"""synchronized\s*\([^)]+\)\s*\{[\s\S]{0,300}?synchronized\s*\(""",
        "severity": "High",
        "category": "production",
        "message": "Nested synchronized blocks detected. This can cause deadlocks if locks are acquired in different orders.",
        "languages": {"java"},
    },
    {
        "name": "Thread Sleep in Production",
        "pattern": r"""(?:Thread\.sleep|time\.sleep)\s*\(\s*\d{4,}\s*\)""",
        "severity": "Medium",
        "category": "production",
        "message": "Long sleep/delay (>= 1 second) in code. Use proper scheduling, polling, or event-driven patterns instead.",
        "languages": None,
    },
    {
        "name": "Shared Mutable Collection (JS)",
        "pattern": r"""(?:let|var)\s+\w+\s*=\s*(?:\[\]|\{\})\s*;[\s\S]{0,300}(?:Worker|fork|cluster)""",
        "severity": "Medium",
        "category": "production",
        "message": "Mutable collection defined near worker/cluster code. Shared state across workers causes race conditions.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "Process Fork Without Error Handling",
        "pattern": r"""(?:multiprocessing\.Process|Process)\s*\([^)]*\)\.start\s*\(\s*\)(?![\s\S]{0,100}\.join)""",
        "severity": "Medium",
        "category": "production",
        "message": "Process started without .join() or error handling. Orphan processes become zombies. Always join or use a pool.",
        "languages": {"python"},
    },

    # ═══════════════════════════════════════════════════════════════════
    # PRODUCTION READINESS: MISSING TIMEOUTS
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "HTTP Request Without Timeout (Python)",
        "pattern": r"""requests\.(?:get|post|put|delete|patch|head|options)\s*\([^)]*\)(?![\s\S]{0,30}timeout)""",
        "severity": "High",
        "category": "production",
        "message": "HTTP request without timeout. Requests can hang indefinitely in production. Always pass timeout=(connect, read).",
        "languages": {"python"},
    },
    {
        "name": "HTTP Request Without Timeout (urllib)",
        "pattern": r"""urllib\.request\.urlopen\s*\([^)]*\)(?![\s\S]{0,20}timeout)""",
        "severity": "High",
        "category": "production",
        "message": "urllib request without timeout. Can hang indefinitely. Pass timeout parameter.",
        "languages": {"python"},
    },
    {
        "name": "Fetch Without Timeout (JS)",
        "pattern": r"""\bfetch\s*\([^)]*\)(?![\s\S]{0,50}(?:AbortController|signal|timeout))""",
        "severity": "Medium",
        "category": "production",
        "message": "fetch() without AbortController/timeout. HTTP requests can hang indefinitely. Use AbortSignal.timeout().",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "Subprocess Without Timeout",
        "pattern": r"""subprocess\.(?:run|call|check_output|check_call)\s*\([^)]*\)(?![\s\S]{0,30}timeout)""",
        "severity": "Medium",
        "category": "production",
        "message": "Subprocess call without timeout. A hung child process blocks the parent indefinitely. Always set timeout.",
        "languages": {"python"},
    },
    {
        "name": "Socket Without Timeout",
        "pattern": r"""socket\.socket\s*\([^)]*\)(?![\s\S]{0,50}settimeout)""",
        "severity": "Medium",
        "category": "production",
        "message": "Socket created without settimeout(). Can block indefinitely on recv/send. Set a timeout.",
        "languages": {"python"},
    },
    {
        "name": "DB Connection Without Timeout",
        "pattern": r"""(?:create_engine|connect)\s*\([^)]*\)(?![\s\S]{0,50}(?:connect_timeout|timeout|connection_timeout))""",
        "severity": "Medium",
        "category": "production",
        "message": "Database connection without timeout. Connection attempts can hang under network issues. Set connect_timeout.",
        "languages": {"python"},
    },
    {
        "name": "Go HTTP Without Timeout",
        "pattern": r"""http\.(?:Get|Post|Head)\s*\(""",
        "severity": "Medium",
        "category": "production",
        "message": "Using default http client without timeout. Create an http.Client with Timeout set.",
        "languages": {"go"},
    },
    {
        "name": "Axios Without Timeout",
        "pattern": r"""axios\.(?:get|post|put|delete|patch)\s*\([^)]*\)(?![\s\S]{0,50}timeout)""",
        "severity": "Medium",
        "category": "production",
        "message": "Axios request without timeout. Set timeout in config to prevent hanging requests.",
        "languages": {"javascript", "typescript"},
    },

    # ═══════════════════════════════════════════════════════════════════
    # PRODUCTION READINESS: CONNECTION MANAGEMENT
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "SQLAlchemy Without Pool Config",
        "pattern": r"""create_engine\s*\([^)]*\)(?![\s\S]{0,80}pool_size)""",
        "severity": "Medium",
        "category": "production",
        "message": "SQLAlchemy engine without pool_size config. Default pool (5) may be insufficient. Set pool_size and max_overflow.",
        "languages": {"python"},
    },
    {
        "name": "Mongoose Without Pool Size",
        "pattern": r"""mongoose\.connect\s*\([^)]*\)(?![\s\S]{0,80}(?:poolSize|maxPoolSize))""",
        "severity": "Medium",
        "category": "production",
        "message": "Mongoose connection without poolSize. Default (5) may bottleneck under load. Set maxPoolSize.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "Redis Without Connection Pool",
        "pattern": r"""(?:Redis|StrictRedis)\s*\([^)]*\)(?![\s\S]{0,50}(?:connection_pool|ConnectionPool))""",
        "severity": "Medium",
        "category": "production",
        "message": "Redis client without explicit connection pool. Use ConnectionPool for connection reuse under load.",
        "languages": {"python"},
    },
    {
        "name": "New Session Per Request",
        "pattern": r"""(?:requests\.Session|aiohttp\.ClientSession)\s*\(\s*\)""",
        "severity": "Low",
        "category": "production",
        "message": "HTTP session created inline. Reuse a single session for connection pooling and keep-alive benefits.",
        "languages": {"python"},
    },
    {
        "name": "Connection Not Closed",
        "pattern": r"""(?:\.connect|create_connection)\s*\([^)]*\)[\s\S]{0,500}(?!\.close\(\)|with\s)""",
        "severity": "Medium",
        "category": "production",
        "message": "Connection created but no .close() or context manager visible nearby. Connection leaks exhaust pool under load.",
        "languages": None,
    },
    {
        "name": "DB Connection In Loop",
        "pattern": r"""(?:for|while)\s+.*:[\s\S]{0,200}(?:\.connect|create_engine|MongoClient)\s*\(""",
        "severity": "High",
        "category": "production",
        "message": "Database connection created inside a loop. This exhausts connection pool rapidly. Create once, reuse.",
        "languages": None,
    },

    # ═══════════════════════════════════════════════════════════════════
    # PRODUCTION READINESS: RELIABILITY / RESILIENCE
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "Network Call In Loop Without Retry Limit",
        "pattern": r"""while\s+True\s*:[\s\S]{0,300}(?:requests\.|fetch\(|http\.|urllib)""",
        "severity": "High",
        "category": "production",
        "message": "Network call inside while-True loop without visible retry limit. Add max_retries and exponential backoff.",
        "languages": None,
    },
    {
        "name": "Bare Retry Without Backoff",
        "pattern": r"""(?:retry|retries|attempt)[\s\S]{0,100}(?:sleep\s*\(\s*\d+\s*\))(?![\s\S]{0,50}(?:\*\s*2|exponential|backoff))""",
        "severity": "Medium",
        "category": "production",
        "message": "Retry with fixed delay instead of exponential backoff. Fixed delays cause thundering herd under failures.",
        "languages": None,
    },
    {
        "name": "Silent Exception in Loop",
        "pattern": r"""(?:except|catch)[\s\S]{0,30}(?:pass|continue)\s*$""",
        "severity": "High",
        "category": "production",
        "message": "Exception silently swallowed in loop (pass/continue). Errors go undetected in production. At minimum, log the error.",
        "languages": None,
    },
    {
        "name": "No Error Logging in Catch",
        "pattern": r"""except\s+\w+(?:\s+as\s+\w+)?:\s*\n\s*(?!.*(?:log|logger|print|raise|sys\.stderr))""",
        "severity": "Medium",
        "category": "production",
        "message": "Exception caught without logging or re-raising. Silent failures are invisible in production. Always log exceptions.",
        "languages": {"python"},
    },
    {
        "name": "Missing Circuit Breaker",
        "pattern": r"""(?:for|while)[\s\S]{0,100}(?:requests\.|http\.|fetch\()[\s\S]{0,200}(?:except|catch|\.catch)""",
        "severity": "Low",
        "category": "production",
        "message": "External service call with retry but no circuit breaker pattern. Consider circuit breaker to fail fast when service is down.",
        "languages": None,
    },

    # ═══════════════════════════════════════════════════════════════════
    # PRODUCTION READINESS: GRACEFUL SHUTDOWN
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "Missing SIGTERM Handler (Python)",
        "pattern": r"""(?:uvicorn\.run|app\.run|serve_forever|main\(\))(?![\s\S]{0,500}signal\.signal)""",
        "severity": "Medium",
        "category": "production",
        "message": "Server started without SIGTERM signal handler. Container orchestrators send SIGTERM on shutdown. Handle it for graceful drain.",
        "languages": {"python"},
    },
    {
        "name": "Missing SIGTERM Handler (Node.js)",
        "pattern": r"""(?:app\.listen|server\.listen|createServer)\s*\([^)]*\)(?![\s\S]{0,500}(?:SIGTERM|SIGINT|graceful))""",
        "severity": "Medium",
        "category": "production",
        "message": "Server started without process.on('SIGTERM') handler. Add graceful shutdown for container environments.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "Missing Health Endpoint",
        "pattern": r"""(?:app\.listen|uvicorn\.run|server\.listen)\s*\(""",
        "severity": "Low",
        "category": "production",
        "message": "Server startup detected. Ensure /health or /healthz endpoint exists for load balancer and orchestrator probes.",
        "languages": None,
    },
    {
        "name": "No Cleanup on Exit (Python)",
        "pattern": r"""if\s+__name__\s*==\s*['\"]__main__['\"]\s*:(?![\s\S]{0,500}(?:atexit|finally|signal))""",
        "severity": "Low",
        "category": "production",
        "message": "Main entry point without atexit, finally, or signal handler for cleanup. Resources may leak on unexpected exit.",
        "languages": {"python"},
    },

    # ═══════════════════════════════════════════════════════════════════
    # PRODUCTION READINESS: RESOURCE EXHAUSTION
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "Unbounded List Growth",
        "pattern": r"""(?:while\s+True|for\s+\w+\s+in)[\s\S]{0,200}\.append\s*\(""",
        "severity": "Medium",
        "category": "production",
        "message": "Data appended in a loop without size bound. Can cause OOM under high throughput. Use maxlen, deque, or periodic flush.",
        "languages": None,
    },
    {
        "name": "File Handle In Loop",
        "pattern": r"""(?:for|while)\s+.*:[\s\S]{0,100}open\s*\([^)]*\)(?![\s\S]{0,30}with)""",
        "severity": "High",
        "category": "production",
        "message": "File opened inside loop without context manager. File descriptors exhaust quickly. Open once or use 'with'.",
        "languages": {"python"},
    },
    {
        "name": "Thread Creation In Loop",
        "pattern": r"""(?:for|while)\s+.*:[\s\S]{0,200}(?:threading\.Thread|Thread)\s*\(""",
        "severity": "High",
        "category": "production",
        "message": "Thread created inside loop. This spawns unbounded threads causing resource exhaustion. Use ThreadPoolExecutor.",
        "languages": {"python"},
    },
    {
        "name": "Process Creation In Loop",
        "pattern": r"""(?:for|while)\s+.*:[\s\S]{0,200}(?:multiprocessing\.Process|Process)\s*\(""",
        "severity": "High",
        "category": "production",
        "message": "Process created inside loop. Unbounded process spawning causes OOM. Use multiprocessing.Pool.",
        "languages": {"python"},
    },
    {
        "name": "Goroutine In Unbounded Loop",
        "pattern": r"""for\s+.*\{[\s\S]{0,200}go\s+(?:func|\w+)\s*\(""",
        "severity": "High",
        "category": "production",
        "message": "Goroutine spawned inside loop. Unbounded goroutine creation causes memory exhaustion. Use worker pool or semaphore.",
        "languages": {"go"},
    },
    {
        "name": "No Rate Limiting",
        "pattern": r"""(?:app\.(?:get|post|put|delete|patch|use)|router\.(?:get|post|put|delete))\s*\([^)]*(?:req|request)""",
        "severity": "Low",
        "category": "production",
        "message": "HTTP endpoint without visible rate limiting. Consider adding rate limiting middleware to prevent abuse.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "Unbounded Worker Spawn (JS)",
        "pattern": r"""(?:for|while)[\s\S]{0,200}(?:cluster\.fork|new\s+Worker)\s*\(""",
        "severity": "High",
        "category": "production",
        "message": "Worker/cluster fork inside loop. Unbounded worker creation exhausts system resources. Limit to CPU count.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "Memory Cache Without Eviction",
        "pattern": r"""(?:cache|memo|_cache)\s*=\s*(?:\{\}|\[\]|dict\(\)|new\s+Map)""",
        "severity": "Low",
        "category": "production",
        "message": "In-memory cache without size limit or TTL. Grows unbounded in long-running processes. Use LRU cache or TTL eviction.",
        "languages": None,
    },
    {
        "name": "Large File Read Into Memory",
        "pattern": r"""\.read\s*\(\s*\)|\.readlines\s*\(\s*\)|readFile\s*\([^)]*\)(?!.*stream)""",
        "severity": "Low",
        "category": "production",
        "message": "Entire file read into memory. For large files, use streaming/chunked reads to avoid OOM.",
        "languages": None,
    },

    # ═══════════════════════════════════════════════════════════════════
    # PRODUCTION READINESS: ASYNC PATTERNS
    # ═══════════════════════════════════════════════════════════════════
    {
        "name": "Asyncio Run in Running Loop",
        "pattern": r"""asyncio\.run\s*\(""",
        "severity": "Medium",
        "category": "production",
        "message": "asyncio.run() creates a new event loop. If called inside an already-running loop, it raises RuntimeError. Use await directly.",
        "languages": {"python"},
    },
    {
        "name": "Gather Without Return Exceptions",
        "pattern": r"""asyncio\.gather\s*\([^)]*\)(?![\s\S]{0,30}return_exceptions)""",
        "severity": "Medium",
        "category": "production",
        "message": "asyncio.gather() without return_exceptions=True. One failing task cancels all others silently.",
        "languages": {"python"},
    },
    {
        "name": "Async Generator Not Closed",
        "pattern": r"""async\s+for\s+.*\bin\b(?![\s\S]{0,200}(?:async\s+with|finally|\.aclose))""",
        "severity": "Low",
        "category": "production",
        "message": "Async generator iterated without async-with or explicit aclose(). Resources may not be cleaned up.",
        "languages": {"python"},
    },
    {
        "name": "Promise Without Catch (JS)",
        "pattern": r"""\.then\s*\([^)]*\)(?![\s\S]{0,50}\.catch)""",
        "severity": "Medium",
        "category": "production",
        "message": "Promise chain without .catch(). Unhandled rejections crash Node.js processes in production.",
        "languages": {"javascript", "typescript"},
    },
    {
        "name": "Unhandled Async Error (JS)",
        "pattern": r"""(?:async\s+function|async\s*\()[\s\S]{0,500}(?:await\s+)(?![\s\S]{0,200}(?:try|\.catch))""",
        "severity": "Medium",
        "category": "production",
        "message": "Await without try/catch in async function. Unhandled rejections terminate Node.js processes.",
        "languages": {"javascript", "typescript"},
    },
]


def scan_patterns(code: str, filename: str = "<input>", language: str | None = None) -> str:
    """Scan code for common vulnerability and bug patterns using regex matching.

    Args:
        code: Source code to scan.
        filename: The file name for reporting.
        language: Optional language hint (python, javascript, etc.) to filter relevant patterns.

    Returns:
        A formatted report of pattern matches found.
    """
    lines = code.splitlines()
    findings: list[dict[str, Any]] = []

    lang_lower = language.lower() if language else None

    for pattern_def in PATTERNS:
        allowed_langs = pattern_def["languages"]
        if allowed_langs and lang_lower and lang_lower not in allowed_langs:
            continue

        try:
            regex = re.compile(pattern_def["pattern"], re.IGNORECASE)
        except re.error:
            continue

        for i, line in enumerate(lines, 1):
            if regex.search(line):
                findings.append({
                    "line": i,
                    "severity": pattern_def["severity"],
                    "category": pattern_def["category"],
                    "name": pattern_def["name"],
                    "message": pattern_def["message"],
                    "snippet": line.strip(),
                })

    if not findings:
        return f"Pattern scan of {filename}: No issues found."

    seen = set()
    deduped = []
    for f in findings:
        key = (f["line"], f["name"])
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    findings = deduped

    findings.sort(key=lambda f: (
        {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}.get(f["severity"], 5),
        f["line"],
    ))

    report = [f"Pattern scan of {filename}: {len(findings)} issue(s) found\n"]
    for f in findings:
        report.append(
            f"[{f['severity'].upper()}] Line {f['line']} - {f['name']} ({f['category']}): "
            f"{f['message']}"
        )
        report.append(f"  > {f['snippet']}")
        report.append("")

    return "\n".join(report)
