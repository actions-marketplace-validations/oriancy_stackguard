export const POLAR_ORGANIZATION_ID = "72a6eaf3-66b1-4f2a-aa01-a299d40b95db";
export const POLAR_API_BASE = "https://api.polar.sh/v1/customer-portal/license-keys";
export const POLAR_API_VERSION = "2026-10";
export const OFFLINE_GRACE_MS = 14 * 24 * 60 * 60 * 1000; // 14 days
export const POLAR_CHECKOUT_SOLO_URL =
  "https://buy.polar.sh/polar_cl_J6TytmtWdq3JO9G8bSFp3F1WDjXFwAsrcxGHB3FglYe";
export const POLAR_CHECKOUT_TEAM_URL =
  "https://buy.polar.sh/polar_cl_ZWxJuhHR2xyzovQIGU9TqwcuymtwDGlgdkMIv14TOuF";
export const POLAR_CHECKOUT_TEAM_FOUNDING_URL =
  "https://buy.polar.sh/polar_cl_ZWxJuhHR2xyzovQIGU9TqwcuymtwDGlgdkMIv14TOuF?s=ide-pro&discount_code=FOUNDING";
export const IDE_PRO_PRICING_URL =
  "https://stackguard.oriancy.com/?s=ide-pro&discount_code=FOUNDING#pricing";

export interface StoredLicenseState {
  key: string;
  activationId?: string;
  status: "active" | "granted" | "revoked" | "disabled";
  lastVerifiedAt: number;
  expiresAt?: string | null;
  label?: string;
}

export interface SecretStorageAdapter {
  get(key: string): Promise<string | undefined>;
  store(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
}

export interface LicenseCheckResult {
  valid: boolean;
  offlineGrace?: boolean;
  reason: string;
  state?: StoredLicenseState;
}

export type FetchLike = (
  input: string,
  init?: { method?: string; headers?: Record<string, string>; body?: string },
) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

const STORAGE_KEY = "stackguard.polar.license.v1";

function isActiveStatus(status: unknown): boolean {
  return status === "granted" || status === "active";
}

export async function activatePolarLicense(
  licenseKey: string,
  label: string,
  fetchFn: FetchLike = fetch as unknown as FetchLike,
): Promise<StoredLicenseState> {
  const key = licenseKey.trim();
  if (!key) {
    throw new Error("License key cannot be empty.");
  }

  const res = await fetchFn(`${POLAR_API_BASE}/activate`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Polar-Version": POLAR_API_VERSION },
    body: JSON.stringify({
      key,
      organization_id: POLAR_ORGANIZATION_ID,
      label,
    }),
  });

  if (!res.ok) {
    throw new Error(`Polar license activation failed (HTTP ${res.status}). Verify key and activation seat limit.`);
  }

  const data = (await res.json()) as {
    id?: string;
    license_key?: { status?: string; expires_at?: string | null };
    status?: string;
    expires_at?: string | null;
  };

  const status = data.license_key?.status ?? data.status ?? "granted";
  if (!isActiveStatus(status)) {
    throw new Error(`License key is not active (status: ${String(status)}).`);
  }

  return {
    key,
    activationId: data.id,
    status: status === "active" ? "active" : "granted",
    lastVerifiedAt: Date.now(),
    expiresAt: data.license_key?.expires_at ?? data.expires_at ?? null,
    label,
  };
}

export async function validatePolarLicense(
  licenseKey: string,
  activationId?: string,
  fetchFn: FetchLike = fetch as unknown as FetchLike,
): Promise<{ valid: boolean; statusCode: number; status?: string; expiresAt?: string | null }> {
  const payload: Record<string, string> = {
    key: licenseKey.trim(),
    organization_id: POLAR_ORGANIZATION_ID,
  };
  if (activationId) {
    payload.activation_id = activationId;
  }

  const res = await fetchFn(`${POLAR_API_BASE}/validate`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Polar-Version": POLAR_API_VERSION },
    body: JSON.stringify(payload),
  });

  if (!res.ok) {
    return { valid: false, statusCode: res.status };
  }

  const data = (await res.json()) as {
    status?: string;
    expires_at?: string | null;
    license_key?: { status?: string; expires_at?: string | null };
  };

  const status = data.status ?? data.license_key?.status;
  const expiresAt = data.expires_at ?? data.license_key?.expires_at ?? null;
  const expired = expiresAt ? Date.parse(expiresAt) < Date.now() : false;

  return {
    valid: isActiveStatus(status) && !expired,
    statusCode: res.status,
    status,
    expiresAt,
  };
}

export class PolarLicenseManager {
  constructor(
    private readonly storage: SecretStorageAdapter,
    private readonly fetchFn: FetchLike = fetch as unknown as FetchLike,
    private readonly nowFn: () => number = () => Date.now(),
  ) {}

  async readStored(): Promise<StoredLicenseState | null> {
    const raw = await this.storage.get(STORAGE_KEY);
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as StoredLicenseState;
      if (parsed && typeof parsed.key === "string" && typeof parsed.lastVerifiedAt === "number") {
        return parsed;
      }
      return null;
    } catch {
      return null;
    }
  }

  async activateAndSave(licenseKey: string, label: string): Promise<StoredLicenseState> {
    const state = await activatePolarLicense(licenseKey, label, this.fetchFn);
    state.lastVerifiedAt = this.nowFn();
    await this.storage.store(STORAGE_KEY, JSON.stringify(state));
    return state;
  }

  async clear(): Promise<void> {
    await this.storage.delete(STORAGE_KEY);
  }

  /**
   * Validates the stored license against Polar.sh Customer Portal.
   * Zero backend required; honors a 14-day offline grace period on transient network failure.
   */
  async verify(forceOnline = false): Promise<LicenseCheckResult> {
    const stored = await this.readStored();
    if (!stored) {
      return { valid: false, reason: "No Pro license key activated." };
    }

    const now = this.nowFn();
    if (stored.expiresAt && Date.parse(stored.expiresAt) < now) {
      return { valid: false, reason: "License has expired.", state: stored };
    }

    // Revalidate online at most every 24h unless forced
    const ageMs = now - stored.lastVerifiedAt;
    if (!forceOnline && ageMs >= 0 && ageMs < 24 * 60 * 60 * 1000 && isActiveStatus(stored.status)) {
      return { valid: true, reason: "Pro license active (verified within 24h).", state: stored };
    }

    try {
      const remote = await validatePolarLicense(stored.key, stored.activationId, this.fetchFn);
      if (remote.valid) {
        const updated: StoredLicenseState = {
          ...stored,
          status: remote.status === "active" ? "active" : "granted",
          expiresAt: remote.expiresAt ?? stored.expiresAt,
          lastVerifiedAt: now,
        };
        await this.storage.store(STORAGE_KEY, JSON.stringify(updated));
        return { valid: true, reason: "Pro license validated via Polar.sh.", state: updated };
      }

      // Hard rejection (404 / revoked / invalid key)
      if (remote.statusCode === 404 || remote.statusCode === 400 || remote.statusCode === 422 || remote.statusCode === 200) {
        return {
          valid: false,
          reason: `License validation rejected by Polar.sh (HTTP ${remote.statusCode}${remote.status ? `, status: ${remote.status}` : ""}).`,
          state: stored,
        };
      }

      // 5xx server error -> fall back to 14-day offline grace (clock rollback blocked: ageMs >= 0)
      if (ageMs >= 0 && ageMs <= OFFLINE_GRACE_MS && isActiveStatus(stored.status)) {
        return {
          valid: true,
          offlineGrace: true,
          reason: "Polar.sh temporarily unavailable; active under 14-day offline grace period.",
          state: stored,
        };
      }

      return { valid: false, reason: "Offline grace period (14 days) expired; reconnect to validate license.", state: stored };
    } catch {
      // Network unreachable -> honor 14-day offline grace period (clock rollback blocked: ageMs >= 0)
      if (ageMs >= 0 && ageMs <= OFFLINE_GRACE_MS && isActiveStatus(stored.status)) {
        return {
          valid: true,
          offlineGrace: true,
          reason: "Offline mode: Pro license active within 14-day grace period.",
          state: stored,
        };
      }
      return {
        valid: false,
        reason: "Offline grace period (14 days) expired. Connect to the internet to revalidate.",
        state: stored,
      };
    }
  }
}
