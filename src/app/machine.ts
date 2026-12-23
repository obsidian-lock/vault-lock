import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import type { App as ObsidianApp } from "obsidian";
import type { VaultLockApp } from "./app";

/**
 * What this machine's Obsidian knows besides this vault (1.9.3). The server can only ever see
 * the vault this plugin lives in: a second vault, in its own Obsidian window without this
 * plugin, never reaches it, so "the machine is on but nothing is written" could not be told
 * apart from "the writing happens somewhere else". Obsidian keeps one registry of every vault
 * on the machine — obsidian.json in its own settings folder, outside any vault — and that file
 * also says which vault it considers open. Every status report (control.ts) now carries:
 *
 *   vaults       every vault in the registry: name, path, Obsidian's own marks (ts, open),
 *                whether the folder is still on disk (exists) and when Obsidian last wrote to
 *                it (lastUsed, the mtime of its .obsidian/workspace.json — metadata only).
 *                this: true marks this vault. null when the registry cannot be read.
 *   focus        whether a window of this vault has focus right now
 *   lastFocusAt  when one last had it (the listeners below; null until the first time)
 *
 * Reads only: nothing here ever writes outside this vault, and no other vault's files are
 * opened — its folder and workspace file are stat()ed, nothing more.
 */

/** One vault of Obsidian's registry, as the status report shows it. */
export type MachineVault = { name: string; path: string; ts?: number; open?: true; this?: true; lastUsed?: string; exists?: boolean };

/** The vaults field of status.json: when the registry was read, and what it listed. */
export type MachineVaults = { at: string; list: MachineVault[] };

export const REGISTRY_MAX = 262144; // 256 KB; a real registry is a few KB
export const VAULTS_MAX = 100;

/** The folder Obsidian keeps obsidian.json in. Asked of Electron first, so an isolated
 *  Obsidian started with another user-data folder (the e2e harness) reads its own registry
 *  and not the owner's; without it, the default places per platform. */
export function registryDir(host: { require?: (id: string) => unknown } = window as unknown as { require?: (id: string) => unknown }): string | null {
	try {
		const remote = host.require?.("@electron/remote") as { app?: { getPath?: (name: string) => unknown } } | undefined;
		const dir = remote?.app?.getPath?.("userData");
		if (typeof dir === "string" && dir) return dir;
	} catch { /* the default places */ }
	return defaultRegistryDir(process.platform, process.env, os.homedir());
}

/** The same folder without Electron: where Obsidian puts its settings on each system. */
export function defaultRegistryDir(platform: string, env: Record<string, string | undefined>, home: string): string {
	if (platform === "win32") return path.join(env.APPDATA || path.join(home, "AppData", "Roaming"), "obsidian");
	if (platform === "darwin") return path.join(home, "Library", "Application Support", "obsidian");
	return path.join(env.XDG_CONFIG_HOME || path.join(home, ".config"), "obsidian");
}

/** Every vault in a registry's text, with Obsidian's own marks. `thisBase` (this vault's
 *  folder, when known) becomes `this: true` on its entry. null when the text is not a
 *  registry; an entry without a path is skipped, and so is anything past the first VAULTS_MAX. */
export function vaultEntries(registry: string, thisBase: string | null): MachineVault[] | null {
	let j: unknown;
	try { j = JSON.parse(registry); } catch { return null; }
	const vaults = (j as { vaults?: unknown } | null)?.vaults;
	if (!vaults || typeof vaults !== "object" || Array.isArray(vaults)) return null;
	const out: MachineVault[] = [];
	for (const raw of Object.values(vaults as Record<string, unknown>)) {
		if (!raw || typeof raw !== "object") continue;
		const r = raw as Record<string, unknown>;
		if (typeof r.path !== "string" || !r.path) continue;
		const v: MachineVault = { name: vaultName(r.path), path: r.path };
		if (typeof r.ts === "number") v.ts = r.ts;
		if (r.open === true) v.open = true;
		if (thisBase && sameVaultPath(r.path, thisBase)) v.this = true;
		out.push(v);
		if (out.length >= VAULTS_MAX) break;
	}
	return out;
}

/** The vault's name the way Obsidian shows it: its folder. Registry paths are native — both
 *  separators are split anywhere, so a Windows path also reads right off Windows. */
export function vaultName(p: string): string {
	const parts = p.split(/[\\/]/).filter(Boolean);
	return parts.length ? parts[parts.length - 1] : p;
}

/** Two registry paths mean the same vault: separators made one, case folded, trailing ones dropped. */
export function sameVaultPath(a: string, b: string): boolean {
	const norm = (x: string) => x.replace(/[\\/]+$/, "").replace(/\\/g, "/").replace(/\/{2,}/g, "/").toLowerCase();
	return !!a && !!b && norm(a) === norm(b);
}

/** The registry as it stands: read, parsed, and every vault folder checked (exists, lastUsed).
 *  null when it cannot be read — never an exception, so the report around it always goes out. */
export async function readMachineVaults(dir: string, thisBase: string | null): Promise<MachineVaults | null> {
	let text: string;
	try {
		text = await fs.promises.readFile(path.join(dir, "obsidian.json"), "utf8");
	} catch { return null; }
	if (text.length > REGISTRY_MAX) return null;
	const list = vaultEntries(text, thisBase);
	if (!list) return null;
	await Promise.all(list.map(async (v) => {
		try { await fs.promises.stat(v.path); v.exists = true; } catch { v.exists = false; }
		try {
			const st = await fs.promises.stat(path.join(v.path, ".obsidian", "workspace.json"));
			v.lastUsed = new Date(st.mtimeMs).toISOString();
		} catch { /* never opened, or the folder is gone */ }
	}));
	return { at: new Date().toISOString(), list };
}

/** The machine's vaults for a status report: the registry of the Obsidian that runs this
 *  vault, with this vault marked when the registry has it. Never throws. */
export async function machineVaults(app: ObsidianApp): Promise<MachineVaults | null> {
	try {
		let base: string | null = null;
		try {
			// The official shape is FileSystemAdapter.getBasePath(); the instance also carries
			// the folder as a property (what the e2e harness reads).
			const a = app.vault.adapter as unknown as { getBasePath?: () => string; basePath?: unknown };
			base = a.getBasePath?.() ?? (typeof a.basePath === "string" ? a.basePath : null);
		} catch { /* not told */ }
		const dir = registryDir();
		return dir ? await readMachineVaults(dir, base) : null;
	} catch { return null; }
}

// ---- this vault's window ------------------------------------------------------------

/** When a window of this vault last had focus (ms); null until one has, this run. */
let lastFocusMs: number | null = null;

/** The focus listeners, registered on the app so unloading removes them. A pop-out is its own
 *  window (lock.ts watches their blur the same way), and one opened later is watched when it
 *  appears. The vault's window already in front at the start, before any event, is stamped
 *  right away; so is a report written while it is in front (control.ts calls touchFocus). */
export function watchFocus(owner: VaultLockApp): void {
	const watch = (win: Window) => {
		try { owner.registerDomEvent(win, "focus", () => { lastFocusMs = Date.now(); }); } catch { /* a window already gone */ }
	};
	watch(window);
	try { owner.app.workspace.iterateAllLeaves((leaf) => watch(leaf.view.containerEl.win)); } catch { /* no leaves yet */ }
	try { owner.registerEvent(owner.app.workspace.on("window-open", (_ww, win) => watch(win))); } catch { /* never */ }
	if (owner.lockScreen.focusedNow()) lastFocusMs = Date.now();
}

/** A report written while the vault's window is in front counts as focus, event or no event. */
export function touchFocus(): void { lastFocusMs = Date.now(); }

/** When a window of this vault last had focus, as ISO time; null until one has, this run. */
export function focusStamp(): string | null { return lastFocusMs === null ? null : new Date(lastFocusMs).toISOString(); }
