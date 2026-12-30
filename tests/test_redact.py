import unittest
from time import perf_counter
from urllib.parse import urlunsplit

from opslens.redact import redact_cmdline, redact_text


SECRET = "S3cr3t-EXAMPLE"
MASK = "[REDACTED]"


class RedactTests(unittest.TestCase):
    def check(self, source: str, expected: str, count: int, *, command: bool = False) -> None:
        redact = redact_cmdline if command else redact_text
        result, replacements = redact(source)
        self.assertNotIn(SECRET, result)
        self.assertEqual((result, replacements), (expected, count))
        self.assertEqual(redact(result), (result, 0))

    def test_command_forms(self) -> None:
        for key in (
            "--password", "--db-pass", "-Dspring.datasource.password", "-Dkey.secret", "-Dkey.password",
            "KEY_SECRET", "TOKEN", "DB_PASSWORD", "API_TOKEN",
        ):
            with self.subTest(key=key):
                self.check(f"app {key}={SECRET} --port 80", f"app {key}={MASK} --port 80", 1,
                           command=True)
        self.check(f"app --password {SECRET} --port 80", f"app --password {MASK} --port 80", 1,
                   command=True)
        self.check(f'app --password "{SECRET} more" --token={SECRET}',
                   f'app --password "{MASK}" --token={MASK}', 2, command=True)

    def test_argument_boundaries(self) -> None:
        self.check(f'app "--password=extra {SECRET}" --pwd -{SECRET}',
                   f'app "--password={MASK}" --pwd {MASK}', 2, command=True)
        self.check(f"DB_PASSWORD=example'{SECRET}", f"DB_PASSWORD={MASK}", 1)

    def test_mysql_clients(self) -> None:
        for program in ("mysql", "/usr/bin/mysqldump", "mysqladmin", "mariadb"):
            with self.subTest(program=program):
                self.check(f"{program} -u demo -p{SECRET} db", f"{program} -u demo -p{MASK} db", 1,
                           command=True)
        self.check(f"mysql -p'{SECRET} more'", f"mysql -p'{MASK}'", 1, command=True)

    def test_normalized_keys(self) -> None:
        for key in ("--api-key", "--access-key", "--private-key", "--auth", "-encrypt", "sessionid",
                    "app.signature", "client.cookie", "--session-timeout", "x.Api.Key"):
            with self.subTest(key=key):
                self.check(f"{key}={SECRET}", f"{key}={MASK}", 1, command=True)
        for prefix in ("--api-key ", "-token ", "X-Api-Key: ", "Cookie: session=", "Cookie: id="):
            with self.subTest(prefix=prefix):
                self.check(prefix + SECRET, prefix + MASK, 1)

    def test_cookie_pairs(self) -> None:
        self.check(f"Cookie: id={SECRET}; other={SECRET}\nport=80",
                   f"Cookie: id={MASK}; other={MASK}\nport=80", 2)

    def test_wrapped_clients(self) -> None:
        for template in ("env X=1 mysql -p{}", "timeout 5 /usr/bin/mysql -p{}", "other mysql -p{}",
                         '/bin/sh -c "mysql -p{}"', "mariadb-dump -p{} db"):
            with self.subTest(template=template):
                self.check(template.format(SECRET), template.format(MASK), 1, command=True)

    def test_program_options(self) -> None:
        for program in ("redis-cli", "sshpass", "mongo", "mongosh", "mongodump", "mongorestore",
                        "mongoexport", "mongoimport"):
            option = "-a" if program == "redis-cli" else "-p"
            for space in ("", " "):
                prefix = f"/bin/{program} -u demo {option}{space}"
                with self.subTest(prefix=prefix):
                    self.check(prefix + SECRET, prefix + MASK, 1, command=True)
        for option in ("-u ", "-u", "--user ", "--user="):
            prefix = f"curl {option}demo:"
            with self.subTest(option=option):
                self.check(prefix + SECRET, prefix + MASK, 1, command=True)
        self.check(f'curl -u "demo:{SECRET} more"', f'curl -u "demo:{MASK}"', 1, command=True)

    def test_option_exclusions(self) -> None:
        for source in ("--author=alice", "app -p 8080", "curl -u demo", "curl --user=demo",
                       "mysql -p db", "redis-cli -p 6379", "ssh -a demo", "mongo -u demo",
                       "app --key=value", "app --enclave=1", "app --sign=1", "mysql -p db; ssh -p22"):
            with self.subTest(source=source):
                self.check(source, source, 0, command=True)
        self.check("--session-timeout=30", f"--session-timeout={MASK}", 1, command=True)

    def test_text_formats(self) -> None:
        cases = {
            "properties": "\n".join(("app.db.password=VALUE", "port=80")),
            "yaml": "db:\n  password: VALUE # comment",
            "json": r'{"password": "VALUE", "secret": "VALUE", "id": 1}',
            "ini": "[auth]\nsecret = VALUE\n",
            "env": "export DB_PASSWORD='VALUE'\nAPI_TOKEN=VALUE",
            "log": "INFO Authorization: Bearer VALUE status=200",
        }
        for name, template in cases.items():
            with self.subTest(name=name):
                self.check(template.replace("VALUE", SECRET), template.replace("VALUE", MASK),
                           template.count("VALUE"))
        self.check(r'{"secret": "example\" extra"}', '{"secret": "[REDACTED]"}', 1)

    def test_sensitive_substrings(self) -> None:
        for key in ("Pass", "pWd", "SECRET", "Token", "Credential", "ApiKey", "api_KEY",
                    "ACCESS_KEY", "Private_Key"):
            with self.subTest(key=key):
                self.check(f"pre{key}Suffix={SECRET}", f"pre{key}Suffix={MASK}", 1)

    def test_urls_and_jdbc(self) -> None:
        def jdbc_url(value: str) -> str:
            authority = f"demo:{value}@db:3306"
            query = f"password={value}&ssl=true"
            return "jdbc:" + urlunsplit(("mysql", authority, "/app", query, ""))

        for command in (True, False):
            self.check(jdbc_url(SECRET), jdbc_url(MASK), 2, command=command)
        self.check(f"jdbc:sqlserver://db;password={SECRET};user=demo;",
                   f"jdbc:sqlserver://db;password={MASK};user=demo;", 1)

    def test_headers_and_existing_masks(self) -> None:
        self.check(f"Authorization: Basic {SECRET}==\nAUTHORIZATION: bearer {MASK}\ntoken={MASK}",
                   f"Authorization: Basic {MASK}\nAUTHORIZATION: bearer {MASK}\ntoken={MASK}", 1)

    def test_private_key_blocks(self) -> None:
        for label in ("PRIVATE KEY", "EXAMPLE PRIVATE KEY"):
            block = f"-----BEGIN {label}-----\n{SECRET}\n{SECRET}\n-----END {label}-----"
            self.check(f"before\n{block}\nafter", f"before\n{MASK}\nafter", 1)
            self.check(f'private_key="{block}"', f'private_key="{MASK}"', 1)
            self.check(f"private_key={block}\nport=80", f"private_key={MASK}\nport=80", 1)

    def test_non_sensitive(self) -> None:
        for source in (
            "", "app --passive", "app --passive /tmp/file", "app --passive --port 443", "app --password",
            "java -Xmx4g", "ssh -p2222", "mysql -P3306 -p", "other notmysql -pExample",
            "/opt/password/tools", "--path=/etc/passwd", "http://localhost:8080/path",
            "port=443", "password:\n  host: example", "a" * 100_000,
        ):
            for command in (True, False):
                with self.subTest(source=source[:40], command=command):
                    self.check(source, source, 0, command=command)

    def test_space_delimited_lines(self) -> None:
        for key in ("requirepass", "masterauth", "password", "auth", "auth_pass", "DB.Token"):
            with self.subTest(key=key):
                self.check(f"  {key}\t{SECRET}  \r\n", f"  {key}\t{MASK}  \r\n", 1)
                self.check(f'{key} "{SECRET} more"', f'{key} "{MASK}"', 1)

    def test_authorization_directives(self) -> None:
        for template in (
            'proxy_set_header Authorization "Basic {}";',
            'RequestHeader set Authorization "Bearer {}"',
            "  Authorization 'Token {}'",
            'Authorization:"Digest {}"',
            'curl -H "Authorization: Basic {}" path',
            'Authorization"Bearer {}";',
            "Authorization Basic {}; next",
            "Authorization: Token {}",
        ):
            with self.subTest(template=template):
                self.check(template.format(SECRET), template.format(MASK), 1)
        self.check(f"Authorization Digest id={SECRET}, response={SECRET};",
                   f"Authorization Digest {MASK};", 1)
        for source in ('proxy_set_header Authorization "Basic";', "Authorization Bearer",
                       "Authorization: Basic", 'RequestHeader unset Authorization'):
            self.check(source, source, 0)

    def test_sentinel_directives(self) -> None:
        for prefix in ("sentinel auth-pass mymaster ", "  SENTINEL AUTH_PASS\tcluster-1 ",
                       "sentinel auth-user mymaster "):
            with self.subTest(prefix=prefix):
                self.check(prefix + SECRET, prefix + MASK, 1)
                self.check(f'{prefix}"{SECRET} more"\nport 80', f'{prefix}"{MASK}"\nport 80', 1)
        self.check("sentinel auth-pass mymaster", "sentinel auth-pass mymaster", 0)

    def test_xml(self) -> None:
        url_template = urlunsplit(("https", "demo:{}@example.invalid", "", "", ""))
        for template in (
            "<password>{}</password>", "<db.Secret>  {}  </db.Secret>",
            '<property name="password" value="{}"/>',
            "<entry key='db.secret' value='{}' />",
            '<property key="db.secret" type="text" value="{}"/>',
            f'<server url="{url_template}"/>',
            '<property value="{}" name="password"/>',
            'name="api-key" value="{}"',
        ):
            with self.subTest(template=template):
                self.check(template.format(SECRET), template.format(MASK), 1)

        self.check(f'<password token="{SECRET}">{SECRET}</password>',
                   f'<password token="{MASK}">{MASK}</password>', 2)

    def test_indented_yaml(self) -> None:
        self.check(f"password:\n  {SECRET} # comment\n", f"password:\n  {MASK} # comment\n", 1)
        self.check(f"db:\n  password:\n    '{SECRET}'\n  port: 80",
                   f"db:\n  password:\n    '{MASK}'\n  port: 80", 1)
        self.check(f'password:\n  "{SECRET}\n   {SECRET}"\nport: 90',
                   f'password:\n  "{MASK}"\nport: 90', 1)
        self.check(f"- password: |\n    {SECRET}\n  port: 90", f"- password: |\n    {MASK}\n  port: 90", 1)
        for marker in ("|", ">", "|-", ">+"):
            header = f"  token: {marker} # comment\n"
            self.check(header + f"    {SECRET}\n\n      {SECRET} more\n  port: 80",
                       header + f"    {MASK}\n  port: 80", 1)
        self.check(f"password:\n  {SECRET}", f"password:\n  {MASK}", 1)

    def test_key_suffix_and_user(self) -> None:
        for key, separator in (
            ("app --key", "="), ("jwt-signing-key", ": "), ("s.i_gn-K_E.Y", " "), ("secret_key_base", "="),
        ):
            prefix = key + separator
            self.check(prefix + SECRET, prefix + MASK, 1)
        for option in ("--user ", "-u ", "--user="):
            prefix = f"other {option}demo:"
            self.check(prefix + SECRET, prefix + MASK, 1)
            self.check(f'{prefix}"{SECRET} more"', f'{prefix}"{MASK}"', 1)
            self.check(f'other {option}"demo:{SECRET} more"', f'other {option}"demo:{MASK}"', 1)

    def test_standalone_tokens(self) -> None:
        body = "EXAMPLE" * 5
        tokens = [".".join(("eyJ" + body, body, body)), "AKIA" + body[:16]]
        tokens.extend(prefix + body for prefix in ("ghp_", "github_pat_", "sk-"))
        tokens.extend(f"xox{kind}-123-{body}" for kind in "abprs")
        for token in tokens:
            with self.subTest(prefix=token[:4]):
                self.check(f"INFO ({token}) ok", f"INFO ({MASK}) ok", 1)

    def test_text_exclusions(self) -> None:
        for source in (
            "password is required", "the key to success", "primary key (id)",
            "ssl_certificate_key /etc/nginx/x.key;", "--keyfile=/path", '--key="/path"',
            "app -u demo", "app --user demo", "password:\nport: 80", "sk-short",
        ):
            with self.subTest(source=source):
                self.check(source, source, 0)

    def test_mebibyte_runtime(self) -> None:
        for source in ("a=" * (1 << 19), "a" * (1 << 20), "eyJ-" * (1 << 18)):
            start = perf_counter()
            result = redact_text(source)
            elapsed = perf_counter() - start
            self.assertEqual(result, (source, 0))
            # Catch catastrophic backtracking while allowing for shared runner load.
            self.assertLess(elapsed, 10.0)

    def test_errors_propagate(self) -> None:
        for redact in (redact_text, redact_cmdline):
            with self.assertRaises(TypeError):
                redact(None)
