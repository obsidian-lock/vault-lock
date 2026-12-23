// The machine report (1.9.3): src/app/machine.ts — Obsidian's own vault registry, read from the
// settings folder outside the vaults, and the names, paths and marks taken from it.
// Run with: node scripts/build-tests.mjs && node --test scripts/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

const require = createRequire(import.meta.url);
const { vaultEntries, vaultName, sameVaultPath, readMachineVaults, defaultRegistryDir, REGISTRY_MAX, VAULTS_MAX } = require("./.build/testable.cjs");

// A real registry as Obsidian writes it (three vaults of a Mac, one of them Windows-style).
const REGISTRY = JSON.stringify({ vaults: {
	fa94238de7c11dfd: { path: "/Users/work/work-vault", ts: 1795465494156 },
	c5478785ffac5b97: { path: "/Users/work/Library/Application Support/Cryptomator/mnt/Obsidian Vault", ts: 1796559141431, open: true },
	"73f89fe77a11807f": { path: "D:\\Obsidian\\My Vault", ts: 1796293167726 },
}, cli: true });

test("vaultEntries: the registry as Obsidian writes it, this vault marked", () => {
	const list = vaultEntries(REGISTRY, "/Users/work/work-vault");
	assert.deepEqual(list, [
		{ name: "work-vault", path: "/Users/work/work-vault", ts: 1795465494156, this: true },
		{ name: "Obsidian Vault", path: "/Users/work/Library/Application Support/Cryptomator/mnt/Obsidian Vault", ts: 1796559141431, open: true },
		{ name: "My Vault", path: "D:\\Obsidian\\My Vault", ts: 1796293167726 },
	]);
});

test("vaultEntries: this vault matched the way Windows compares paths", () => {
	const list = vaultEntries('{"vaults":{"a":{"path":"D:\\\\Obsidian\\\\Vault\\\\"},"b":{"path":"E:/Other"}}}', "d:\\obsidian\\VAULT");
	assert.equal(list[0].this, true);
	assert.equal("this" in list[1], false);
});

test("vaultEntries: not a registry, or one without usable vaults", () => {
	assert.equal(vaultEntries("{", null), null);
	assert.equal(vaultEntries("[]", null), null);
	assert.equal(vaultEntries("{}", null), null);
	assert.equal(vaultEntries('{"vaults":[]}', null), null);
	assert.deepEqual(vaultEntries('{"vaults":{"a":{"ts":1},"b":{"path":123}}}', null), []);
});

test("vaultEntries: no more than the cap, whatever the registry holds", () => {
	const vaults = {};
	for (let i = 0; i < VAULTS_MAX + 50; i++) vaults[i] = { path: `/v${i}` };
	assert.equal(vaultEntries(JSON.stringify({ vaults }), null).length, VAULTS_MAX);
});

test("vaultName: the folder, whatever the separator", () => {
	assert.equal(vaultName("D:\\Obsidian\\My Vault"), "My Vault");
	assert.equal(vaultName("D:\\Obsidian\\Vault\\"), "Vault");
	assert.equal(vaultName("/Users/work/work-vault"), "work-vault");
	assert.equal(vaultName("D:\\"), "D:");
	assert.equal(vaultName("odd"), "odd");
});

test("sameVaultPath: separators, case and trailing slashes folded", () => {
	assert.equal(sameVaultPath("D:\\Obsidian\\Vault", "d:/obsidian/vault/"), true);
	assert.equal(sameVaultPath("/Users/work/work-vault", "/Users/Work/work-vault/"), true);
	assert.equal(sameVaultPath("D:\\A", "D:\\B"), false);
	assert.equal(sameVaultPath("", "D:\\B"), false);
});

test("readMachineVaults: folders checked, last use read from the workspace file only", async () => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vlb-reg-"));
	try {
		const a = path.join(dir, "Alpha"), b = path.join(dir, "Beta"), gone = path.join(dir, "Gone");
		fs.mkdirSync(path.join(a, ".obsidian"), { recursive: true });
		fs.writeFileSync(path.join(a, ".obsidian", "workspace.json"), "{}");
		const when = new Date("2026-12-01T12:00:00.000Z");
		fs.utimesSync(path.join(a, ".obsidian", "workspace.json"), when, when);
		fs.mkdirSync(b);
		fs.writeFileSync(path.join(dir, "obsidian.json"), JSON.stringify({ vaults: {
			x: { path: a, ts: 1, open: true }, y: { path: b }, z: { path: gone },
		} }));
		const out = await readMachineVaults(dir, b);
		assert.ok(out.at);
		assert.deepEqual(out.list, [
			{ name: "Alpha", path: a, ts: 1, open: true, exists: true, lastUsed: "2026-12-01T12:00:00.000Z" },
			{ name: "Beta", path: b, this: true, exists: true },
			{ name: "Gone", path: gone, exists: false },
		]);
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
});

test("readMachineVaults: no registry, a broken one, or one too big to trust", async () => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vlb-reg-"));
	try {
		assert.equal(await readMachineVaults(dir, null), null);
		fs.writeFileSync(path.join(dir, "obsidian.json"), "not json");
		assert.equal(await readMachineVaults(dir, null), null);
		fs.writeFileSync(path.join(dir, "obsidian.json"), '{"vaults":{}}');
		const empty = await readMachineVaults(dir, null);
		assert.deepEqual(empty.list, []);
		assert.ok(empty.at);
		fs.writeFileSync(path.join(dir, "obsidian.json"), " ".repeat(REGISTRY_MAX) + '{"vaults":{}}');
		assert.equal(await readMachineVaults(dir, null), null);
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
});

test("defaultRegistryDir: the places Obsidian puts its settings", () => {
	const home = "/Users/t";
	assert.equal(defaultRegistryDir("darwin", {}, home), path.join(home, "Library", "Application Support", "obsidian"));
	assert.ok(defaultRegistryDir("win32", { APPDATA: "C:\\Users\\t\\AppData\\Roaming" }, home).startsWith("C:\\Users\\t\\AppData\\Roaming"));
	assert.ok(defaultRegistryDir("win32", {}, home).includes("AppData"));
	assert.equal(defaultRegistryDir("linux", { XDG_CONFIG_HOME: "/xdg" }, home), path.join("/xdg", "obsidian"));
	assert.equal(defaultRegistryDir("linux", {}, home), path.join(home, ".config", "obsidian"));
});
