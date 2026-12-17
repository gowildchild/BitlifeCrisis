/**
 * BitlifeCrisis (btlc) — Universal Platform-Agnostic Bridge
 * Works identically on GitHub Pages, offline file:// vaults, Django REST APIs, and custom hooks.
 */

import { PolyCrisisEnvelope, PolyPerpetual, BitlifeVM, crc32U32 } from "./btlc.js";

export class GitHubRepoAdapter {
  constructor(baseUrl = ".") {
    this.baseUrl = baseUrl.replace(/\/$/, "");
  }

  async loadCatalog() {
    const res = await fetch(`${this.baseUrl}/catalog.json`, { cache: "no-store" });
    if (!res.ok) throw new Error(`Failed to load catalog.json (${res.status})`);
    return res.json();
  }

  async loadProfile(fileName) {
    const res = await fetch(`${this.baseUrl}/templates/${fileName}`, { cache: "no-store" });
    if (!res.ok) throw new Error(`Failed to load template ${fileName} (${res.status})`);
    return res.json();
  }

  async loadVectors() {
    const res = await fetch(`${this.baseUrl}/vectors/btlc_vectors.json`, { cache: "no-store" });
    if (!res.ok) return { primitives: {}, profile_vectors: {} };
    return res.json();
  }
}

export class LocalOfflineAdapter {
  constructor(storage = globalThis.localStorage) {
    this.storage = storage;
    this.bundledProfiles = new Map();
  }

  registerInlineProfile(fileName, profileObj) {
    this.bundledProfiles.set(fileName, profileObj);
  }

  async loadCatalog() {
    const templates = Array.from(this.bundledProfiles.entries()).map(([file, data]) => ({
      file,
      id: data.meta?.id || file.replace(/\.json$/, ""),
      name: data.meta?.name || file,
      title: data.meta?.title || file,
      plane: data.protocol?.plane || "PLANE_OFFLINE_LOCAL",
      domain: data.protocol?.domain || "offline",
      description: data.meta?.description || "",
      register_count: data.register_map?.register_count || 4,
      pipeline_count: (data.execution_pipelines || []).length,
    }));
    return { templates };
  }

  async loadProfile(fileName) {
    if (this.bundledProfiles.has(fileName)) return this.bundledProfiles.get(fileName);
    const cached = this.storage?.getItem(`btlc_profile:${fileName}`);
    if (cached) return JSON.parse(cached);
    throw new Error(`Offline profile not found: ${fileName}`);
  }

  saveToken(key, tokenHex) {
    this.storage?.setItem(`btlc_vault:${key}`, tokenHex);
  }

  loadToken(key) {
    return this.storage?.getItem(`btlc_vault:${key}`) || null;
  }
}

export class RestApiAdapter {
  constructor(apiBaseUrl, headers = {}) {
    this.apiBaseUrl = apiBaseUrl.replace(/\/$/, "");
    this.headers = { "Content-Type": "application/json", ...headers };
  }

  async verifyRemote(tokenHex, profileId, liveContext = {}) {
    const res = await fetch(`${this.apiBaseUrl}/verify/`, {
      method: "POST",
      headers: this.headers,
      body: JSON.stringify({ token: tokenHex, profile_id: profileId, context: liveContext }),
    });
    if (!res.ok) throw new Error(`REST verify failed (${res.status})`);
    return res.json();
  }
}

export class BtlcBridge {
  constructor({ primaryAdapter, fallbackAdapter = null, storage = globalThis.localStorage } = {}) {
    this.primary = primaryAdapter || new GitHubRepoAdapter(".");
    this.fallback = fallbackAdapter || new LocalOfflineAdapter(storage);
    this.storage = storage;
  }

  async getCatalog() {
    try {
      return await this.primary.loadCatalog();
    } catch {
      return await this.fallback.loadCatalog();
    }
  }

  async getProfile(fileName) {
    try {
      const prof = await this.primary.loadProfile(fileName);
      this.storage?.setItem(`btlc_profile:${fileName}`, JSON.stringify(prof));
      return prof;
    } catch {
      return await this.fallback.loadProfile(fileName);
    }
  }

  evaluateAndPersist(tokenHex, profile, liveContext = {}) {
    const result = PolyPerpetual.step(tokenHex, profile, liveContext);
    const directive = profile.endpoint_contract?.client_storage_directive || {};
    if (result.valid && result.next_token && directive.persist_next_token && directive.storage_key) {
      this.storage?.setItem(`btlc_vault:${directive.storage_key}`, result.next_token);
    }
    return result;
  }

  loadSavedToken(profile) {
    const key = profile.endpoint_contract?.client_storage_directive?.storage_key;
    return key ? this.storage?.getItem(`btlc_vault:${key}`) || null : null;
  }

  static crc32(text) {
    return crc32U32(text);
  }
}
