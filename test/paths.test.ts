import assert from "node:assert/strict";
import { test } from "node:test";
import { isAlone, kindOf } from "../src/paths.ts";

const EXPECTED: Record<string, string[]> = {
  secrets: ["/.env", "/.env.local", "/.env.production", "/app/.env", "/.ENV", "/%2eenv", "//.env", "/.env/", "/.env%00.txt", "/.env~", "/%252eenv", "/.envrc"],
  private: [
    "/.git", "/.git/config", "/.git%2fconfig", "/old/.git/HEAD", "/.git-credentials", "/.svn/entries", "/.aws/credentials", "/.ssh/id_rsa",
    "/id_rsa", "/.htpasswd", "/.DS_Store", "/.npmrc", "/backup.sql", "/dump.sql", "/database.sql", "/backup.zip", "/backup.tar.gz", "/db.sql",
    "/site.bak",
  ],
  admin: ["/admin", "/admin/", "/Admin", "/admin/customers", "/admin/customers.csv"],
  api: ["/api/internal", "/api/internal/customers", "/api/internal/agent-ack"],
  probe: [
    "/wp-login.php", "/wp-admin/", "/wp-admin/install.php", "/xmlrpc.php", "/wordpress/wp-login.php", "/phpmyadmin/index.php", "/pma/",
    "/administrator/", "/cgi-bin/luci", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/server-status", "/actuator/env",
    "/_ignition/execute-solution", "/phpinfo.php", "/shell.php", "/boaform/admin/formLogin", "/HNAP1/", "/solr/admin/info/system",
    "/www.tar.gz", "/db.sqlite", "/data.zip", "/site.zip",
  ],
  guess: ["/index.php", "/old/contact.php", "/login.asp", "/default.aspx", "/index.jsp", "/form.cgi"],
};

test("addresses no real visitor opens are recognised, however they are written", () => {
  for (const [kind, paths] of Object.entries(EXPECTED)) {
    for (const path of paths) assert.equal(kindOf(path, "/admin"), kind, path);
  }
});

test("tricks that make a careless server open another file are seen through", () => {
  for (const file of ["/.env", "/backup.sql", "/id_rsa"]) {
    const name = file.slice(1);
    for (const path of [
      `/%2e%2f${name}`, `/x/..%2f${name}`, `/x%2f..%2f${name}`, `/.well-known/..%5c${name}`, `/a%2fb%2f..%2f..%2f${name}`, `/..;${file}`, `/;x${file}`,
      `/x/..;${file}`, `${file};x=1`, `${file}%00.png`, `${file}%20`, `${file}.`, `${file}::$DATA`, `/%25252e/${name}`, `/${file}`, `/\\${name}`,
    ]) {
      assert.notEqual(kindOf(path, "/admin"), null, path);
    }
  }
});

test("real addresses are left alone, even ones that look close", () => {
  for (const path of [
    "/", "/about", "/administration", "/admins", "/blog/the-admin-panel", "/api/submit", "/api/internals", "/environment", "/.environment",
    "/.well-known/security.txt", "/.netlify/functions/hello", "/.auth/login/github", "/.ghost/x", "/.github/workflows/test.yml", "/downloads/sample.sql",
    "/files/photos.zip", "/php-tutorial", "/images/git.png", "/backup", "/data.json", "/robots.txt", "/sitemap.xml", "/x.phpx",
  ]) {
    assert.equal(kindOf(path, "/admin"), null, path);
  }
});

test("on a site with its own /admin, the fake one moves", () => {
  assert.equal(kindOf("/admin", "/internal/admin"), null);
  assert.equal(kindOf("/admin/customers", "/internal/admin"), null);
  assert.equal(kindOf("/internal/admin", "/internal/admin"), "admin");
  assert.equal(kindOf("/internal/admin/customers", "/internal/admin"), "admin");
});

test("the owner can list addresses to leave alone", () => {
  assert.equal(isAlone("/webhooks/stripe", ["/webhooks/*"]), true);
  assert.equal(isAlone("/webhooks", ["/webhooks/*"]), false);
  assert.equal(isAlone("/api/upload", ["/api/upload", "/x"]), true);
  assert.equal(isAlone("/api/upload/2", ["/api/upload"]), false);
  assert.equal(isAlone("/a.b", ["/a?b"]), false);
  assert.equal(isAlone("/anything", []), false);
  assert.equal(isAlone("/webhooks/..%2f.env", ["/webhooks/*"]), false, "going back up leaves the list");
  assert.equal(isAlone("/webhooks/..;/.env", ["/webhooks/*"]), false);
  assert.equal(isAlone("/webhooks/a..b", ["/webhooks/*"]), true);
});
