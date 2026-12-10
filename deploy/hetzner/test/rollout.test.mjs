import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("../ops/refresh-image.sh", import.meta.url));

test("refresh skips when disabled, checks health, and rolls back a failed candidate", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "ard-rollout-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const bin = join(root, "bin");
  for (const dir of ["bin", "config", "data", "src/deploy/hetzner/ops"]) {
    await mkdir(join(root, dir), { recursive: true });
  }
  const fixture = join(bin, "fixture");
  await writeFile(fixture, `#!/usr/bin/env bash
set -eu
name=\${0##*/}
printf '%s %s\n' "$name" "$*" >> calls
case "$name:$*" in
  'podman:image inspect ghcr.io/jpigla/every-app-hetzner:main --format {{.Id}}') echo candidate ;;
  'podman:image inspect localhost/ard-toolbox:active --format {{.Id}}') echo previous ;;
  'podman:image inspect localhost/ard-toolbox:rollback --format {{.Id}}') echo historical ;;
  'podman:image inspect ghcr.io/jpigla/every-app-hetzner:main --format {{index .Labels "org.opencontainers.image.revision"}}')
    echo "\${TEST_REVISION:-bad}" ;;

  podman:image\\ inspect\\ ghcr.io/jpigla/every-app-hetzner@sha256:*)
    echo "\${TEST_REVISION:-bad}" ;;
  backup.sh:*) exit "\${TEST_BACKUP_EXIT:-0}" ;;
  curl:*) exit "\${TEST_CURL_EXIT:-0}" ;;
esac
`, { mode: 0o700 });
  for (const name of ["podman", "systemctl", "curl", "flock"]) await symlink(fixture, join(bin, name));
  await symlink(fixture, join(root, "src/deploy/hetzner/ops/backup.sh"));

  const env = { ...process.env, ARD_TOOLBOX_ROOT: root, PATH: `${bin}:${process.env.PATH}` };
  const readCalls = async () => (await readFile(join(root, "calls"), "utf8"))
    .trimEnd().split("\n").filter((line) => !line.startsWith("flock "));
  const run = async (overrides = {}, args = []) => {
    await writeFile(join(root, "calls"), "");
    return spawnSync("bash", [script, ...args], { env: { ...env, ...overrides }, encoding: "utf8" });
  };
  assert.equal((await run()).status, 0);
  assert.deepEqual(await readCalls(), []);
  assert.equal((await run({ TEST_BACKUP_EXIT: "42" }, ["--once"])).status, 42);

  await writeFile(join(root, "config/enable-auto-deploy"), "enabled\n");
  assert.equal((await run({ TEST_BACKUP_EXIT: "42" })).status, 42);
  assert.equal((await readCalls()).some((line) => line.startsWith("podman tag ")), false);

  const expected = [
    "podman pull ghcr.io/jpigla/every-app-hetzner:main",
    "podman image inspect ghcr.io/jpigla/every-app-hetzner:main --format {{.Id}}",
    "podman image inspect localhost/ard-toolbox:active --format {{.Id}}",
    "backup.sh ",
    "podman tag previous localhost/ard-toolbox:rollback",
    "podman tag candidate localhost/ard-toolbox:active",
    "systemctl --user restart ard-toolbox.service",
    "curl --fail --silent --show-error --retry 8 --retry-connrefused --retry-delay 2 --max-time 3 http://127.0.0.1:18442/health",
  ];
  assert.equal((await run()).status, 0);
  assert.deepEqual(await readCalls(), expected);
  assert.equal((await run({ TEST_CURL_EXIT: "22" })).status, 1);
  assert.deepEqual(await readCalls(), [
    ...expected, "podman tag previous localhost/ard-toolbox:active", "systemctl --user restart ard-toolbox.service",
    expected.at(-1),
  ]);
  assert.equal((await readFile(join(root, "data/rejected-image"), "utf8")).trim(), "candidate");
  assert.equal((await run()).status, 0);
  assert.deepEqual(await readCalls(), expected.slice(0, 3));
  assert.equal((await run({}, ["--once"])).status, 0);
  assert.deepEqual(await readCalls(), expected);

  const revision = "a".repeat(40);
  assert.equal((await run({ ARD_EXPECTED_REVISION:revision }, ["--once"])).status,1);
  assert.equal((await readCalls()).some((line) => /backup|tag |restart/.test(line)),false);
  assert.equal((await run({ ARD_EXPECTED_REVISION:revision, TEST_REVISION:revision }, ["--once"])).status,0);
  const reference = "ghcr.io/jpigla/every-app-hetzner@sha256:" + "b".repeat(64);
  assert.equal((await run({ARD_EXPECTED_REVISION:revision},["--check-image"])).status,2);
  assert.deepEqual(await readCalls(),[]);
  const checked = await run({ARD_EXPECTED_REVISION:revision,TEST_REVISION:revision,ARD_TOOLBOX_IMAGE:reference},["--check-image"]);
  assert.equal(checked.status,0,checked.stderr);
  assert.match(checked.stdout,/No service was changed/);
  assert.deepEqual(await readCalls(),[
    "podman pull " + reference,
    'podman image inspect ' + reference + ' --format {{index .Labels "org.opencontainers.image.revision"}}',
  ]);
  assert.equal((await run({ TEST_BACKUP_EXIT:"42" }, ["--rollback"])).status,42);
  assert.equal((await readFile(join(root,"config/enable-auto-deploy"),"utf8")).trim(),"enabled");
  assert.equal((await run({}, ["--rollback"])).status,0);
  assert.deepEqual(await readCalls(),[
    "podman image inspect localhost/ard-toolbox:rollback --format {{.Id}}",
    "podman image inspect localhost/ard-toolbox:active --format {{.Id}}",
    "backup.sh ",
    "podman tag historical localhost/ard-toolbox:active",
    "systemctl --user restart ard-toolbox.service",
    expected.at(-1),
  ]);
  assert.equal((await readFile(join(root,"config/auto-deploy-paused"),"utf8")).trim(),"enabled");
  assert.equal((await run()).status,0);
  assert.deepEqual(await readCalls(),[]);
  assert.equal((await run({ TEST_CURL_EXIT:"22" }, ["--rollback"])).status,1);
  assert.deepEqual((await readCalls()).slice(-3),[
    "podman tag previous localhost/ard-toolbox:active",
    "systemctl --user restart ard-toolbox.service",
    expected.at(-1),
  ]);

});
