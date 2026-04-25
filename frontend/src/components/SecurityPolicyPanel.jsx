import { useCallback, useEffect, useMemo, useRef, useState } from "react";

const API_BASE = import.meta.env.VITE_API_BASE || "/api";
const ADMIN_API_KEY = import.meta.env.VITE_ADMIN_API_KEY || "";
const ADMIN_MANAGE_API_KEY = import.meta.env.VITE_ADMIN_MANAGE_API_KEY || "";
const POLICY_ACTIONS = ["block", "allow", "simulate"];
const POLICY_TYPES = ["ip_cidr", "ua_pattern", "rate_limit_ip", "geo_country", "custom_rule"];
const POLICY_STATUSES = ["active", "disabled"];
const FILTER_PRESETS_STORAGE_KEY = "oculus_policy_filter_presets_v1";
const MAX_FILTER_PRESETS = 20;
const DEFAULT_FILTERS = {
  query: "",
  policyType: "all",
  action: "all",
  status: "all",
};

function formatTimestamp(value) {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toISOString().replace("T", " ").replace(".000Z", "Z");
}

async function parseApiError(response, fallback) {
  try {
    const body = await response.json();
    if (typeof body?.detail === "string" && body.detail.trim()) {
      return body.detail;
    }
  } catch {
    return fallback;
  }
  return fallback;
}

function toIso(value, fieldName) {
  const candidate = String(value || "").trim();
  if (!candidate) {
    return undefined;
  }
  const parsed = new Date(candidate);
  if (Number.isNaN(parsed.getTime())) {
    throw new Error(`Invalid ${fieldName} datetime.`);
  }
  return parsed.toISOString();
}

function statusClass(status) {
  switch (String(status || "").toLowerCase()) {
    case "active":
      return "text-emerald-200 bg-emerald-900/20 border-emerald-500/30";
    case "disabled":
      return "text-amber-200 bg-amber-900/30 border-amber-500/30";
    default:
      return "text-slate-200 bg-slate-800/40 border-slate-500/30";
  }
}

function actionClass(action) {
  switch (String(action || "").toLowerCase()) {
    case "allow":
      return "text-emerald-200 bg-emerald-900/20 border-emerald-500/30";
    case "simulate":
      return "text-cyan-200 bg-cyan-900/30 border-cyan-500/30";
    case "block":
      return "text-red-200 bg-red-900/30 border-red-500/30";
    default:
      return "text-slate-200 bg-slate-800/40 border-slate-500/30";
  }
}

function normalizeFilterOption(raw, allowed) {
  const candidate = String(raw || "").trim().toLowerCase();
  return allowed.includes(candidate) ? candidate : "all";
}

function sanitizeFilters(rawFilters) {
  const source = rawFilters && typeof rawFilters === "object" ? rawFilters : {};
  return {
    query: String(source.query || "").slice(0, 120),
    policyType: normalizeFilterOption(source.policyType, POLICY_TYPES),
    action: normalizeFilterOption(source.action, POLICY_ACTIONS),
    status: normalizeFilterOption(source.status, POLICY_STATUSES),
  };
}

function loadFiltersFromUrl() {
  if (typeof window === "undefined") {
    return { ...DEFAULT_FILTERS };
  }

  const params = new URLSearchParams(window.location.search || "");
  return sanitizeFilters({
    query: params.get("policy_q") || "",
    policyType: params.get("policy_type") || "all",
    action: params.get("policy_action") || "all",
    status: params.get("policy_status") || "all",
  });
}

function writeFiltersToUrl(filters) {
  if (typeof window === "undefined") {
    return;
  }

  const nextFilters = sanitizeFilters(filters);
  const url = new URL(window.location.href);
  const params = new URLSearchParams(url.search || "");

  const entries = [
    ["policy_q", nextFilters.query],
    ["policy_type", nextFilters.policyType !== "all" ? nextFilters.policyType : ""],
    ["policy_action", nextFilters.action !== "all" ? nextFilters.action : ""],
    ["policy_status", nextFilters.status !== "all" ? nextFilters.status : ""],
  ];

  for (const [key, value] of entries) {
    if (value) {
      params.set(key, value);
    } else {
      params.delete(key);
    }
  }

  const nextSearch = params.toString();
  const nextHref = `${url.pathname}${nextSearch ? `?${nextSearch}` : ""}${url.hash || ""}`;
  const currentHref = `${url.pathname}${url.search}${url.hash || ""}`;
  if (nextHref !== currentHref) {
    window.history.replaceState(window.history.state, "", nextHref);
  }
}

function normalizePresetName(raw) {
  return String(raw || "").trim().slice(0, 40);
}

function readFilterPresets() {
  if (typeof window === "undefined") {
    return [];
  }

  try {
    const raw = window.localStorage.getItem(FILTER_PRESETS_STORAGE_KEY);
    if (!raw) {
      return [];
    }

    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }

    const names = new Set();
    const normalized = [];
    for (const item of parsed) {
      const name = normalizePresetName(item?.name);
      if (!name) {
        continue;
      }

      const key = name.toLowerCase();
      if (names.has(key)) {
        continue;
      }
      names.add(key);

      normalized.push({
        name,
        filters: sanitizeFilters(item?.filters),
        updated_at: String(item?.updated_at || ""),
      });

      if (normalized.length >= MAX_FILTER_PRESETS) {
        break;
      }
    }

    return normalized;
  } catch {
    return [];
  }
}

function writeFilterPresets(presets) {
  if (typeof window === "undefined") {
    return;
  }

  try {
    window.localStorage.setItem(FILTER_PRESETS_STORAGE_KEY, JSON.stringify(presets));
  } catch {
    // Ignore storage failures; filters still work without persistence.
  }
}

function normalizePresetCollection(raw) {
  const list = Array.isArray(raw) ? raw : [];
  const seen = new Set();
  const normalized = [];

  for (const item of list) {
    const name = normalizePresetName(item?.name);
    if (!name) {
      continue;
    }

    const key = name.toLowerCase();
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);

    normalized.push({
      name,
      filters: sanitizeFilters(item?.filters),
      updated_at: String(item?.updated_at || new Date().toISOString()),
    });

    if (normalized.length >= MAX_FILTER_PRESETS) {
      break;
    }
  }

  return normalized;
}

export default function SecurityPolicyPanel({ externalData, refreshSync, fetchHeaders }) {
  // Use the JWT auth headers passed from App.jsx
  const headers = fetchHeaders || {};

  const policies = Array.isArray(externalData?.policies) ? externalData.policies : (Array.isArray(externalData) ? externalData : null);
  const [actionDrafts, setActionDrafts] = useState({});
  const [selectedPolicyIds, setSelectedPolicyIds] = useState({});
  const [bulkAction, setBulkAction] = useState("simulate");
  const [filters, setFilters] = useState(() => loadFiltersFromUrl());
  const [filterPresets, setFilterPresets] = useState(() => readFilterPresets());
  const [activePresetName, setActivePresetName] = useState("");
  const [presetModalOpen, setPresetModalOpen] = useState(false);
  const [presetNameInput, setPresetNameInput] = useState("");
  const importPresetsInputRef = useRef(null);
  const [error, setError] = useState("");

  // Simple static permission check based on key existence
  const manageKey = Boolean(headers?.Authorization);
  const [actionError, setActionError] = useState("");
  const [actionInfo, setActionInfo] = useState("");
  const [actionBusy, setActionBusy] = useState({});
  const [bulkBusy, setBulkBusy] = useState(false);
  const [createBusy, setCreateBusy] = useState(false);
  const [form, setForm] = useState({
    policy_type: "ip_cidr",
    value: "",
    action: "block",
    status: "active",
    description: "",
    expires_at: "",
  });

  useEffect(() => {
    if (!policies) return;

    setActionDrafts((prev) => {
      const next = {};
      for (const policy of policies) {
        const policyId = Number(policy?.id || 0);
        if (policyId <= 0) continue;

        const serverAction = String(policy?.action || "block").toLowerCase();
        const normalizedServerAction = POLICY_ACTIONS.includes(serverAction) ? serverAction : "block";
        const previousDraft = String(prev[policyId] || "").toLowerCase();

        if (POLICY_ACTIONS.includes(previousDraft) && previousDraft !== normalizedServerAction) {
          next[policyId] = previousDraft;
        } else {
          next[policyId] = normalizedServerAction;
        }
      }
      return next;
    });

    setSelectedPolicyIds((prev) => {
      const allowed = new Set(
        policies
          .map((policy) => Number(policy?.id || 0))
          .filter((policyId) => Number.isInteger(policyId) && policyId > 0)
      );
      const next = {};
      for (const [policyIdRaw, isSelected] of Object.entries(prev)) {
        const policyId = Number(policyIdRaw);
        if (isSelected && allowed.has(policyId)) {
          next[policyId] = true;
        }
      }
      return next;
    });
  }, [policies]);

  useEffect(() => {
    writeFiltersToUrl(filters);
  }, [filters]);

  useEffect(() => {
    writeFilterPresets(filterPresets);
  }, [filterPresets]);

  useEffect(() => {
    if (typeof window === "undefined") {
      return undefined;
    }

    const onPopState = () => {
      setFilters(loadFiltersFromUrl());
      setActivePresetName("");
    };

    window.addEventListener("popstate", onPopState);
    return () => {
      window.removeEventListener("popstate", onPopState);
    };
  }, []);

  const filteredPolicies = useMemo(() => {
    if (!policies) return [];
    const normalizedQuery = String(filters.query || "").trim().toLowerCase();
    const normalizedType = String(filters.policyType || "all").toLowerCase();
    const normalizedAction = String(filters.action || "all").toLowerCase();
    const normalizedStatus = String(filters.status || "all").toLowerCase();

    return policies.filter((policy) => {
      const policyType = String(policy?.policy_type || "").toLowerCase();
      const policyAction = String(policy?.action || "").toLowerCase();
      const policyStatus = String(policy?.status || "").toLowerCase();

      if (normalizedType !== "all" && policyType !== normalizedType) {
        return false;
      }
      if (normalizedAction !== "all" && policyAction !== normalizedAction) {
        return false;
      }
      if (normalizedStatus !== "all" && policyStatus !== normalizedStatus) {
        return false;
      }

      if (!normalizedQuery) {
        return true;
      }

      const haystack = [
        String(policy?.id || ""),
        String(policy?.policy_type || ""),
        String(policy?.value || ""),
        String(policy?.description || ""),
        String(policy?.created_by_key_id || ""),
      ]
        .join(" ")
        .toLowerCase();

      return haystack.includes(normalizedQuery);
    });
  }, [filters.action, filters.policyType, filters.query, filters.status, policies]);

  const activeCount = useMemo(
    () => policies ? policies.filter((policy) => String(policy?.status || "").toLowerCase() === "active").length : 0,
    [policies]
  );

  const filteredCount = filteredPolicies.length;

  const visiblePolicyIds = useMemo(
    () =>
      filteredPolicies
        .map((policy) => Number(policy?.id || 0))
        .filter((policyId) => Number.isInteger(policyId) && policyId > 0),
    [filteredPolicies]
  );

  const selectedIds = useMemo(
    () =>
      Object.entries(selectedPolicyIds)
        .filter(([, isSelected]) => Boolean(isSelected))
        .map(([policyId]) => Number(policyId))
        .filter((policyId) => Number.isInteger(policyId) && policyId > 0)
        .sort((a, b) => a - b),
    [selectedPolicyIds]
  );

  const selectedCount = selectedIds.length;

  const selectedVisibleCount = useMemo(() => {
    const selectedSet = new Set(selectedIds);
    return visiblePolicyIds.filter((policyId) => selectedSet.has(policyId)).length;
  }, [selectedIds, visiblePolicyIds]);

  const allVisibleSelected = useMemo(() => {
    if (visiblePolicyIds.length === 0) {
      return false;
    }

    const selectedSet = new Set(selectedIds);
    return visiblePolicyIds.every((policyId) => selectedSet.has(policyId));
  }, [selectedIds, visiblePolicyIds]);

  const setBusy = useCallback((token, busy) => {
    setActionBusy((prev) => {
      if (busy) {
        return { ...prev, [token]: true };
      }
      const next = { ...prev };
      delete next[token];
      return next;
    });
  }, []);

  const refresh = useCallback(async () => {
    if (refreshSync) await refreshSync();
  }, [refreshSync]);

  const updateStatus = useCallback(
    async (policyId, status) => {
      const token = `${policyId}:status:${status}`;
      setBusy(token, true);
      setActionError("");
      setActionInfo("");
      try {
        const response = await fetch(`${API_BASE}/v1/security/policies/${encodeURIComponent(policyId)}`, {
          method: "PATCH",
          headers: {
            ...headers,
            "content-type": "application/json",
          },
          body: JSON.stringify({ status }),
        });

        if (!response.ok) {
          throw new Error(await parseApiError(response, `Update failed with HTTP ${response.status}`));
        }

        await response.json();
        setActionInfo(`Policy ${policyId} status set to ${status}.`);
        await refresh();
      } catch (err) {
        setActionError(String(err));
      } finally {
        setBusy(token, false);
      }
    },
    [headers, refresh, setBusy]
  );

  const updateAction = useCallback(
    async (policyId, action) => {
      const normalizedAction = String(action || "").toLowerCase();
      if (!POLICY_ACTIONS.includes(normalizedAction)) {
        setActionError("Invalid policy action.");
        return;
      }

      const token = `${policyId}:action:${normalizedAction}`;
      setBusy(token, true);
      setActionError("");
      setActionInfo("");
      try {
        const response = await fetch(`${API_BASE}/v1/security/policies/${encodeURIComponent(policyId)}`, {
          method: "PATCH",
          headers: {
            ...headers,
            "content-type": "application/json",
          },
          body: JSON.stringify({ action: normalizedAction }),
        });

        if (!response.ok) {
          throw new Error(await parseApiError(response, `Action update failed with HTTP ${response.status}`));
        }

        await response.json();
        setActionDrafts((prev) => ({ ...prev, [policyId]: normalizedAction }));
        setActionInfo(`Policy ${policyId} action set to ${normalizedAction}.`);
        await refresh();
      } catch (err) {
        setActionError(String(err));
      } finally {
        setBusy(token, false);
      }
    },
    [headers, refresh, setBusy]
  );

  const applyBulkUpdate = useCallback(
    async ({ action, status }) => {
      if (selectedCount === 0) {
        setActionError("Select at least one policy for bulk update.");
        return;
      }

      const nextAction = action ? String(action).toLowerCase() : null;
      const nextStatus = status ? String(status).toLowerCase() : null;
      if (!nextAction && !nextStatus) {
        setActionError("No bulk update fields provided.");
        return;
      }

      setBulkBusy(true);
      setActionError("");
      setActionInfo("");

      try {
        const body = { policy_ids: selectedIds };
        if (nextAction) {
          body.action = nextAction;
        }
        if (nextStatus) {
          body.status = nextStatus;
        }

        const response = await fetch(`${API_BASE}/v1/security/policies/bulk`, {
          method: "POST",
          headers: {
            ...headers,
            "content-type": "application/json",
          },
          body: JSON.stringify(body),
        });

        if (!response.ok) {
          throw new Error(await parseApiError(response, `Bulk update failed with HTTP ${response.status}`));
        }

        const result = await response.json();
        const updatedCount = Number(result?.updated_count || 0);
        const missingCount = Array.isArray(result?.missing_ids) ? result.missing_ids.length : 0;
        const missingSuffix = missingCount > 0 ? ` (${missingCount} missing)` : "";

        const summaryParts = [];
        if (nextAction) {
          summaryParts.push(`action=${nextAction}`);
        }
        if (nextStatus) {
          summaryParts.push(`status=${nextStatus}`);
        }
        const summary = summaryParts.length > 0 ? ` [${summaryParts.join(", ")}]` : "";

        setActionInfo(`Bulk updated ${updatedCount} policies${missingSuffix}${summary}.`);
        setSelectedPolicyIds({});
        await refresh();
      } catch (err) {
        setActionError(String(err));
      } finally {
        setBulkBusy(false);
      }
    },
    [headers, refresh, selectedCount, selectedIds]
  );

  const handleFormChange = useCallback((event) => {
    const { name, value } = event.target;
    setForm((prev) => ({ ...prev, [name]: value }));
  }, []);

  const handleFilterChange = useCallback((event) => {
    const { name, value } = event.target;
    setFilters((prev) => sanitizeFilters({ ...prev, [name]: value }));
    setActivePresetName("");
  }, []);

  const clearFilters = useCallback(() => {
    setFilters({ ...DEFAULT_FILTERS });
    setActivePresetName("");
  }, []);

  const applyPresetByName = useCallback(
    (name) => {
      const normalizedName = normalizePresetName(name);
      if (!normalizedName) {
        setActivePresetName("");
        return;
      }

      const selectedPreset = filterPresets.find(
        (preset) => normalizePresetName(preset?.name).toLowerCase() === normalizedName.toLowerCase()
      );
      if (!selectedPreset) {
        setActionError("Selected preset was not found.");
        setActivePresetName("");
        return;
      }

      setFilters(sanitizeFilters(selectedPreset.filters));
      setActivePresetName(selectedPreset.name);
      setPresetNameInput(selectedPreset.name);
      setActionError("");
      setActionInfo(`Applied filter preset ${selectedPreset.name}.`);
    },
    [filterPresets]
  );

  const saveCurrentPreset = useCallback(() => {
    const resolvedName = normalizePresetName(presetNameInput || activePresetName);
    if (!resolvedName) {
      setActionError("Preset name is required.");
      return;
    }

    const now = new Date().toISOString();
    const nextPreset = {
      name: resolvedName,
      filters: sanitizeFilters(filters),
      updated_at: now,
    };

    setFilterPresets((prev) => {
      const deduped = prev.filter(
        (preset) => normalizePresetName(preset?.name).toLowerCase() !== resolvedName.toLowerCase()
      );
      return [nextPreset, ...deduped].slice(0, MAX_FILTER_PRESETS);
    });

    setActivePresetName(resolvedName);
    setPresetNameInput(resolvedName);
    setActionError("");
    setActionInfo(`Saved filter preset ${resolvedName}.`);
  }, [activePresetName, filters, presetNameInput]);

  const deleteActivePreset = useCallback(() => {
    const resolvedName = normalizePresetName(activePresetName || presetNameInput);
    if (!resolvedName) {
      setActionError("Select a preset to delete.");
      return;
    }

    const before = filterPresets.length;
    const next = filterPresets.filter(
      (preset) => normalizePresetName(preset?.name).toLowerCase() !== resolvedName.toLowerCase()
    );
    if (next.length === before) {
      setActionError("Preset not found.");
      return;
    }

    setFilterPresets(next);
    if (normalizePresetName(activePresetName).toLowerCase() === resolvedName.toLowerCase()) {
      setActivePresetName("");
    }
    setPresetNameInput("");
    setActionError("");
    setActionInfo(`Deleted filter preset ${resolvedName}.`);
  }, [activePresetName, filterPresets, presetNameInput]);

  const handlePresetInputChange = useCallback((event) => {
    setPresetNameInput(String(event.target.value || ""));
  }, []);

  const handlePresetSelect = useCallback(
    (event) => {
      const nextValue = String(event.target.value || "");
      if (!nextValue) {
        setActivePresetName("");
        setPresetNameInput("");
        return;
      }
      applyPresetByName(nextValue);
    },
    [applyPresetByName]
  );

  const exportPresets = useCallback(async () => {
    if (filterPresets.length === 0) {
      setActionError("No presets available to export.");
      return;
    }

    try {
      const normalizedPresets = normalizePresetCollection(filterPresets);
      if (normalizedPresets.length === 0) {
        throw new Error("No valid presets available to export.");
      }

      const response = await fetch(`${API_BASE}/v1/security/presets/sign`, {
        method: "POST",
        headers: {
          ...headers,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          presets: normalizedPresets,
          metadata: {
            source: "oculus_dashboard",
            preset_count: normalizedPresets.length,
          },
        }),
      });

      if (!response.ok) {
        throw new Error(await parseApiError(response, `Preset export signing failed with HTTP ${response.status}`));
      }

      const signedBundle = await response.json();
      const blob = new Blob([JSON.stringify(signedBundle, null, 2)], { type: "application/json" });
      const objectUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      const stamp = new Date().toISOString().slice(0, 19).replaceAll(":", "-");
      link.href = objectUrl;
      link.download = `oculus-policy-filter-presets-${stamp}.json`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(objectUrl);

      setActionError("");
      setActionInfo(`Exported ${normalizedPresets.length} signed presets.`);
    } catch (err) {
      setActionError(String(err) || "Failed to export presets.");
    }
  }, [filterPresets, headers]);

  const triggerImportPresets = useCallback(() => {
    const node = importPresetsInputRef.current;
    if (node && typeof node.click === "function") {
      node.click();
    }
  }, []);

  const handleImportPresets = useCallback(
    async (event) => {
      const inputNode = event.target;
      const file = inputNode?.files?.[0];
      if (!file) {
        return;
      }

      try {
        const rawText = await file.text();
        const parsed = JSON.parse(rawText);
        if (!parsed || typeof parsed !== "object") {
          throw new Error("invalid_preset_bundle");
        }

        const verifyBody = {
          version: Number(parsed.version || 0),
          issued_at: parsed.issued_at,
          bundle_hash: String(parsed.bundle_hash || ""),
          signature: String(parsed.signature || ""),
          presets: Array.isArray(parsed.presets) ? parsed.presets : [],
          metadata: parsed.metadata && typeof parsed.metadata === "object" ? parsed.metadata : {},
        };

        if (!verifyBody.version || !verifyBody.issued_at || !verifyBody.bundle_hash || !verifyBody.signature) {
          throw new Error("unsigned_preset_bundle");
        }

        const verifyResponse = await fetch(`${API_BASE}/v1/security/presets/verify`, {
          method: "POST",
          headers: {
            ...headers,
            "content-type": "application/json",
          },
          body: JSON.stringify(verifyBody),
        });

        if (!verifyResponse.ok) {
          throw new Error(await parseApiError(verifyResponse, `Preset verification failed with HTTP ${verifyResponse.status}`));
        }

        const verifyResult = await verifyResponse.json();
        if (verifyResult?.valid !== true) {
          throw new Error(`invalid_preset_bundle:${String(verifyResult?.reason || "unknown")}`);
        }

        const imported = normalizePresetCollection(verifyBody.presets);
        if (imported.length === 0) {
          throw new Error("No valid presets found in import file.");
        }

        setFilterPresets((prev) => {
          const merged = [...imported, ...prev];
          const seen = new Set();
          const next = [];

          for (const preset of merged) {
            const name = normalizePresetName(preset?.name);
            if (!name) {
              continue;
            }

            const key = name.toLowerCase();
            if (seen.has(key)) {
              continue;
            }
            seen.add(key);

            next.push({
              name,
              filters: sanitizeFilters(preset?.filters),
              updated_at: String(preset?.updated_at || new Date().toISOString()),
            });

            if (next.length >= MAX_FILTER_PRESETS) {
              break;
            }
          }

          return next;
        });

        setActionError("");
        setActionInfo(`Imported ${imported.length} verified presets from ${file.name}.`);
      } catch (err) {
        setActionError(String(err) || "Failed to import presets.");
      } finally {
        if (inputNode) {
          inputNode.value = "";
        }
      }
    },
    [headers]
  );

  const handleCreate = useCallback(
    async (event) => {
      event.preventDefault();

      setCreateBusy(true);
      setActionError("");
      setActionInfo("");

      try {
        const value = String(form.value || "").trim();
        if (!value) {
          throw new Error("Policy value is required.");
        }

        const body = {
          policy_type: form.policy_type,
          value,
          status: form.status,
          action: form.action,
        };

        const description = String(form.description || "").trim();
        if (description) {
          body.description = description;
        }

        const expiresAt = toIso(form.expires_at, "expires_at");
        if (expiresAt) {
          body.expires_at = expiresAt;
        }

        const response = await fetch(`${API_BASE}/v1/security/policies`, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify(body),
        });

        if (!response.ok) {
          throw new Error(await parseApiError(response, `Create failed with HTTP ${response.status}`));
        }

        const created = await response.json();
        setActionInfo(`Created policy #${created?.id || "?"}.`);
        setForm({
          policy_type: "ip_cidr",
          value: "",
          action: "block",
          status: "active",
          description: "",
          expires_at: "",
        });
        await refresh();
      } catch (err) {
        setActionError(String(err));
      } finally {
        setCreateBusy(false);
      }
    },
    [form, headers, refresh]
  );

  return (
    <div className="rounded-xl border border-slate-700 bg-slate-900/40 backdrop-blur-xl p-4 ring-1 ring-slate-700/70">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <h2 className="font-display text-lg text-emerald-300">Security Policy Engine</h2>
        <div className="flex gap-2 text-xs">
          <span className="rounded-full border border-slate-500/30 bg-slate-800/40 px-2 py-1 text-slate-300">
            total {policies?.length || 0}
          </span>
          <span className="rounded-full border border-cyan-500/30 bg-cyan-950/20 px-2 py-1 text-cyan-200">
            filtered {filteredCount}
          </span>
          <span className="rounded-full border border-emerald-500/30 bg-emerald-950/20 px-2 py-1 text-emerald-200">
            active {activeCount}
          </span>
        </div>
      </div>

      {error ? (
        <div className="mb-4 rounded-md border border-amber-500/30 bg-amber-950/30 px-3 py-2 text-sm text-amber-200">
          {error}
        </div>
      ) : null}

      {actionError ? (
        <div className="mb-4 rounded-md border border-red-500/30 bg-red-950/30 px-3 py-2 text-sm text-red-200">
          {actionError}
        </div>
      ) : null}

      {actionInfo ? (
        <div className="mb-4 rounded-md border border-emerald-500/30 bg-emerald-950/20 px-3 py-2 text-sm text-emerald-200">
          {actionInfo}
        </div>
      ) : null}

      <form className="mb-4 grid gap-3 md:grid-cols-2 xl:grid-cols-6" onSubmit={handleCreate}>
        <label className="text-sm text-slate-300">
          Type
          <select
            className="mt-1 w-full rounded-md border border-slate-600 bg-slate-950/80 px-3 py-2 text-sm text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
            name="policy_type"
            value={form.policy_type}
            onChange={handleFormChange}
          >
            <option value="ip_cidr">ip_cidr</option>
            <option value="ua_pattern">ua_pattern</option>
            <option value="rate_limit_ip">rate_limit_ip</option>
            <option value="geo_country">geo_country</option>
            <option value="custom_rule">custom_rule</option>
          </select>
        </label>

        <label className="text-sm text-slate-300">
          Value
          <input
            className="mt-1 w-full rounded-md border border-slate-600 bg-slate-950/80 px-3 py-2 text-sm text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
            name="value"
            value={form.value}
            onChange={handleFormChange}
            placeholder={form.policy_type === "rate_limit_ip" ? "100/60 (requests/seconds)" : form.policy_type === "geo_country" ? "US,CN,RU (ISO country codes)" : form.policy_type === "custom_rule" ? '{"field":"ip","op":"eq","value":"1.2.3.4"}' : form.policy_type === "ip_cidr" ? "203.0.113.0/24" : "curl|python-requests|headless"}
            required
          />
        </label>

        <label className="text-sm text-slate-300">
          Action
          <select
            className="mt-1 w-full rounded-md border border-slate-600 bg-slate-950/80 px-3 py-2 text-sm text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
            name="action"
            value={form.action}
            onChange={handleFormChange}
          >
            <option value="block">block</option>
            <option value="allow">allow</option>
            <option value="simulate">simulate</option>
          </select>
        </label>

        <label className="text-sm text-slate-300">
          Status
          <select
            className="mt-1 w-full rounded-md border border-slate-600 bg-slate-950/80 px-3 py-2 text-sm text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
            name="status"
            value={form.status}
            onChange={handleFormChange}
          >
            <option value="active">active</option>
            <option value="disabled">disabled</option>
          </select>
        </label>

        <label className="text-sm text-slate-300">
          Expires (local)
          <input
            className="mt-1 w-full rounded-md border border-slate-600 bg-slate-950/80 px-3 py-2 text-sm text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
            type="datetime-local"
            name="expires_at"
            value={form.expires_at}
            onChange={handleFormChange}
          />
        </label>

        <label className="text-sm text-slate-300">
          Description
          <input
            className="mt-1 w-full rounded-md border border-slate-600 bg-slate-950/80 px-3 py-2 text-sm text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
            name="description"
            value={form.description}
            onChange={handleFormChange}
            placeholder="Known scraping subnet"
          />
        </label>

        <div className="md:col-span-2 xl:col-span-6">
          <button
            type="submit"
            disabled={createBusy || !manageKey}
            className="rounded-md border border-emerald-500/40 bg-emerald-900/30 px-4 py-2 text-sm font-semibold text-emerald-200 transition hover:bg-emerald-900/50 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {createBusy ? "Creating..." : "Create Policy"}
          </button>
        </div>
      </form>


      <div className="mb-4 rounded-md border border-slate-700 bg-slate-950/40 p-3">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-5">
          <label className="text-xs text-slate-300">
            Search
            <input
              className="mt-1 w-full rounded border border-slate-600 bg-slate-950/80 px-2 py-1 text-xs text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
              name="query"
              value={filters.query}
              onChange={handleFilterChange}
              placeholder="id, value, description"
            />
          </label>

          <label className="text-xs text-slate-300">
            Type
            <select
              className="mt-1 w-full rounded border border-slate-600 bg-slate-950/80 px-2 py-1 text-xs text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
              name="policyType"
              value={filters.policyType}
              onChange={handleFilterChange}
            >
              <option value="all">all</option>
              {POLICY_TYPES.map((policyType) => (
                <option key={policyType} value={policyType}>
                  {policyType}
                </option>
              ))}
            </select>
          </label>

          <label className="text-xs text-slate-300">
            Action
            <select
              className="mt-1 w-full rounded border border-slate-600 bg-slate-950/80 px-2 py-1 text-xs text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
              name="action"
              value={filters.action}
              onChange={handleFilterChange}
            >
              <option value="all">all</option>
              {POLICY_ACTIONS.map((action) => (
                <option key={action} value={action}>
                  {action}
                </option>
              ))}
            </select>
          </label>

          <label className="text-xs text-slate-300">
            Status
            <select
              className="mt-1 w-full rounded border border-slate-600 bg-slate-950/80 px-2 py-1 text-xs text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
              name="status"
              value={filters.status}
              onChange={handleFilterChange}
            >
              <option value="all">all</option>
              {POLICY_STATUSES.map((status) => (
                <option key={status} value={status}>
                  {status}
                </option>
              ))}
            </select>
          </label>

          <div className="flex items-end">
            <button
              type="button"
              onClick={clearFilters}
              className="w-full rounded border border-slate-500/40 bg-slate-900/60 px-3 py-1 text-xs font-semibold text-slate-200 transition hover:bg-slate-800/60"
            >
              Clear Filters
            </button>
          </div>
        </div>

        <div className="mt-3 grid gap-3 md:grid-cols-2 xl:grid-cols-4">
          <label className="text-xs text-slate-300">
            Preset
            <select
              className="mt-1 w-full rounded border border-slate-600 bg-slate-950/80 px-2 py-1 text-xs text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
              value={activePresetName}
              onChange={handlePresetSelect}
            >
              <option value="">none</option>
              {filterPresets.map((preset) => (
                <option key={preset.name} value={preset.name}>
                  {preset.name}
                </option>
              ))}
            </select>
          </label>

          <label className="text-xs text-slate-300">
            Preset Name
            <input
              className="mt-1 w-full rounded border border-slate-600 bg-slate-950/80 px-2 py-1 text-xs text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
              value={presetNameInput}
              onChange={handlePresetInputChange}
              placeholder="incident_focus"
            />
          </label>

          <div className="flex items-end gap-2">
            <button
              type="button"
              onClick={saveCurrentPreset}
              className="w-full rounded border border-emerald-500/40 bg-emerald-950/30 px-3 py-1 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-900/40"
            >
              Save Preset
            </button>
          </div>

          <div className="flex items-end gap-2">
            <button
              type="button"
              onClick={deleteActivePreset}
              disabled={!activePresetName && !presetNameInput}
              className="w-full rounded border border-red-500/40 bg-red-950/30 px-3 py-1 text-xs font-semibold text-red-200 transition hover:bg-red-900/40 disabled:cursor-not-allowed disabled:opacity-50"
            >
              Delete Preset
            </button>
          </div>

          <div className="flex items-end gap-2">
            <button
              type="button"
              onClick={() => {
                void exportPresets();
              }}
              disabled={!manageKey || filterPresets.length === 0}
              className="w-full rounded border border-cyan-500/40 bg-cyan-950/30 px-3 py-1 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-900/40 disabled:cursor-not-allowed disabled:opacity-50"
            >
              Export Presets
            </button>
          </div>

          <div className="flex items-end gap-2">
            <button
              type="button"
              onClick={triggerImportPresets}
              disabled={!manageKey}
              className="w-full rounded border border-violet-500/40 bg-violet-950/30 px-3 py-1 text-xs font-semibold text-violet-200 transition hover:bg-violet-900/40 disabled:cursor-not-allowed disabled:opacity-50"
            >
              Import Presets
            </button>
            <input
              ref={importPresetsInputRef}
              type="file"
              accept="application/json,.json"
              className="hidden"
              onChange={(event) => {
                void handleImportPresets(event);
              }}
            />
          </div>
        </div>

        <p className="mt-3 text-[11px] text-slate-400">
          Filter state is synced to URL params: policy_q, policy_type, policy_action, policy_status. Preset imports require a valid server signature.
        </p>
      </div>

      <div className="mb-4 rounded-md border border-slate-700 bg-slate-950/40 p-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="inline-flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              className="h-4 w-4 rounded border-slate-500 bg-slate-900 text-emerald-500 focus:ring-emerald-500/40"
              checked={allVisibleSelected}
              onChange={(event) => {
                const checked = event.target.checked;
                setSelectedPolicyIds((prev) => {
                  const next = { ...prev };
                  if (checked) {
                    for (const policyId of visiblePolicyIds) {
                      next[policyId] = true;
                    }
                  } else {
                    for (const policyId of visiblePolicyIds) {
                      delete next[policyId];
                    }
                  }
                  return next;
                });
              }}
              disabled={!manageKey || bulkBusy || visiblePolicyIds.length === 0}
            />
            Select all filtered
          </label>
          <span className="text-xs text-slate-300">{selectedCount} selected ({selectedVisibleCount} visible)</span>
        </div>

        <div className="mt-3 flex flex-wrap gap-2">
          <select
            className="rounded border border-slate-600 bg-slate-950/80 px-2 py-1 text-xs text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
            value={bulkAction}
            onChange={(event) => setBulkAction(String(event.target.value || "simulate").toLowerCase())}
            disabled={!manageKey || bulkBusy || selectedCount === 0}
          >
            <option value="simulate">simulate</option>
            <option value="allow">allow</option>
            <option value="block">block</option>
          </select>

          <button
            type="button"
            onClick={() => void applyBulkUpdate({ action: bulkAction })}
            disabled={!manageKey || bulkBusy || selectedCount === 0}
            className="rounded border border-cyan-500/40 bg-cyan-950/30 px-3 py-1 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-900/40 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {bulkBusy ? "Applying..." : "Apply Action"}
          </button>

          <button
            type="button"
            onClick={() => void applyBulkUpdate({ status: "active" })}
            disabled={!manageKey || bulkBusy || selectedCount === 0}
            className="rounded border border-emerald-500/40 bg-emerald-950/30 px-3 py-1 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-900/40 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {bulkBusy ? "Applying..." : "Enable Selected"}
          </button>

          <button
            type="button"
            onClick={() => void applyBulkUpdate({ status: "disabled" })}
            disabled={!manageKey || bulkBusy || selectedCount === 0}
            className="rounded border border-amber-500/40 bg-amber-950/30 px-3 py-1 text-xs font-semibold text-amber-200 transition hover:bg-amber-900/40 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {bulkBusy ? "Applying..." : "Disable Selected"}
          </button>

          <button
            type="button"
            onClick={() => setSelectedPolicyIds({})}
            disabled={bulkBusy || selectedCount === 0}
            className="rounded border border-slate-500/40 bg-slate-900/50 px-3 py-1 text-xs font-semibold text-slate-200 transition hover:bg-slate-800/60 disabled:cursor-not-allowed disabled:opacity-50"
          >
            Clear Selection
          </button>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="min-w-full text-left text-sm">
          <thead className="border-b border-slate-700 text-xs uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-3 py-2">Select</th>
              <th className="px-3 py-2">ID</th>
              <th className="px-3 py-2">Type</th>
              <th className="px-3 py-2">Value</th>
              <th className="px-3 py-2">Action</th>
              <th className="px-3 py-2">Status</th>
              <th className="px-3 py-2">Hits</th>
              <th className="px-3 py-2">Expires</th>
              <th className="px-3 py-2">Last Hit</th>
              <th className="px-3 py-2">Actions</th>
            </tr>
          </thead>
          <tbody>
            {!policies ? (
              <tr>
                <td className="px-3 py-4 text-slate-400" colSpan="10">
                  Loading policies...
                </td>
              </tr>
            ) : policies.length === 0 ? (
              <tr>
                <td className="px-3 py-4 text-slate-400" colSpan="10">
                  No policies configured.
                </td>
              </tr>
            ) : filteredPolicies.length === 0 ? (
              <tr>
                <td className="px-3 py-4 text-slate-400" colSpan="10">
                  No policies match current filters.
                </td>
              </tr>
            ) : (
              filteredPolicies.map((policy) => {
                const policyId = Number(policy?.id || 0);
                const action = String(policy?.action || "block").toLowerCase();
                const status = String(policy?.status || "").toLowerCase();
                const draftActionRaw = String(actionDrafts[policyId] || action).toLowerCase();
                const draftAction = POLICY_ACTIONS.includes(draftActionRaw) ? draftActionRaw : "block";
                const actionChanged = draftAction !== action;
                const rowSelected = Boolean(selectedPolicyIds[policyId]);
                const saveActionToken = `${policyId}:action:${draftAction}`;
                const disableToken = `${policyId}:status:disabled`;
                const enableToken = `${policyId}:status:active`;

                return (
                  <tr key={policyId} className="border-b border-slate-800/80 hover:bg-slate-800/50">
                    <td className="px-3 py-3">
                      <input
                        type="checkbox"
                        className="h-4 w-4 rounded border-slate-500 bg-slate-900 text-emerald-500 focus:ring-emerald-500/40"
                        checked={rowSelected}
                        onChange={(event) => {
                          const checked = event.target.checked;
                          setSelectedPolicyIds((prev) => {
                            const next = { ...prev };
                            if (checked) {
                              next[policyId] = true;
                            } else {
                              delete next[policyId];
                            }
                            return next;
                          });
                        }}
                        disabled={!manageKey || bulkBusy}
                      />
                    </td>
                    <td className="px-3 py-3 font-mono text-slate-300">{policyId}</td>
                    <td className="px-3 py-3 text-slate-300">{policy?.policy_type || "-"}</td>
                    <td className="px-3 py-3 font-mono text-xs text-emerald-200">{policy?.value || "-"}</td>
                    <td className="px-3 py-3">
                      <div className="flex min-w-[170px] flex-col gap-2">
                        <span className={`w-fit rounded-full border px-2 py-1 text-xs font-semibold uppercase ${actionClass(action)}`}>
                          {action || "unknown"}
                        </span>
                        <select
                          className="rounded border border-slate-600 bg-slate-950/80 px-2 py-1 text-xs text-emerald-100 outline-none ring-emerald-500/50 focus:ring-2"
                          value={draftAction}
                          onChange={(event) => {
                            const nextAction = String(event.target.value || "").toLowerCase();
                            setActionDrafts((prev) => ({
                              ...prev,
                              [policyId]: POLICY_ACTIONS.includes(nextAction) ? nextAction : "block",
                            }));
                          }}
                          disabled={!manageKey || bulkBusy}
                        >
                          <option value="block">block</option>
                          <option value="allow">allow</option>
                          <option value="simulate">simulate</option>
                        </select>
                      </div>
                    </td>
                    <td className="px-3 py-3">
                      <span className={`rounded-full border px-2 py-1 text-xs font-semibold uppercase ${statusClass(status)}`}>
                        {status || "unknown"}
                      </span>
                    </td>
                    <td className="px-3 py-3 text-slate-300">{Number(policy?.match_hits || 0)}</td>
                    <td className="px-3 py-3 text-slate-300">{formatTimestamp(policy?.expires_at)}</td>
                    <td className="px-3 py-3 text-slate-300">{formatTimestamp(policy?.last_hit_at)}</td>
                    <td className="px-3 py-3">
                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          disabled={!manageKey || !actionChanged || actionBusy[saveActionToken] || bulkBusy}
                          onClick={() => void updateAction(policyId, draftAction)}
                          className="rounded border border-cyan-500/40 bg-cyan-950/30 px-2 py-1 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-900/40 disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          {actionBusy[saveActionToken] ? "Saving..." : "Save Action"}
                        </button>
                        <button
                          type="button"
                          disabled={!manageKey || status === "active" || actionBusy[enableToken] || bulkBusy}
                          onClick={() => void updateStatus(policyId, "active")}
                          className="rounded border border-emerald-500/40 bg-emerald-950/30 px-2 py-1 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-900/40 disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          {actionBusy[enableToken] ? "Enabling..." : "Enable"}
                        </button>
                        <button
                          type="button"
                          disabled={!manageKey || status === "disabled" || actionBusy[disableToken] || bulkBusy}
                          onClick={() => void updateStatus(policyId, "disabled")}
                          className="rounded border border-amber-500/40 bg-amber-950/30 px-2 py-1 text-xs font-semibold text-amber-200 transition hover:bg-amber-900/40 disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          {actionBusy[disableToken] ? "Disabling..." : "Disable"}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
