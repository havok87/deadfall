"use client";

import * as React from "react";

import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import type { Company } from "@/lib/types";

const ACTIVE_COMPANY_KEY = "deadfall.active-company-id";
const COMPANY_CHANGE_EVENT = "deadfall:company-scope-change";

interface CompanyScopeValue {
  companies: Company[];
  selectedCompanyId: number | null;
  setSelectedCompanyId: (id: number | null) => void;
  refreshCompanies: () => Promise<void>;
  loading: boolean;
}

const CompanyScopeContext = React.createContext<CompanyScopeValue | null>(null);

function parseStoredCompanyId(raw: string | null): number | null {
  if (!raw) return null;
  const n = Number(raw);
  return Number.isInteger(n) && n > 0 ? n : null;
}

export function CompanyScopeProvider({ children }: { children: React.ReactNode }) {
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [selectedCompanyId, setSelectedCompanyIdState] = React.useState<number | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [hydrated, setHydrated] = React.useState(false);

  const refreshCompanies = React.useCallback(async () => {
    setLoading(true);
    try {
      const list = await api.companies();
      setCompanies(list);
      setSelectedCompanyIdState((current) => {
        if (current != null && !list.some((c) => c.id === current)) {
          if (typeof window !== "undefined") {
            try {
              window.localStorage.removeItem(ACTIVE_COMPANY_KEY);
            } catch {
              // ignore storage errors
            }
          }
          return null;
        }
        return current;
      });
    } catch {
      // Keep the last successful company list on transient failures.
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    setSelectedCompanyIdState(parseStoredCompanyId(getLocalStorageValue(ACTIVE_COMPANY_KEY)));
    setHydrated(true);
    void refreshCompanies();
  }, [refreshCompanies]);

  React.useEffect(() => {
    const syncFromStorage = () => {
      setSelectedCompanyIdState(parseStoredCompanyId(getLocalStorageValue(ACTIVE_COMPANY_KEY)));
    };
    const onStorage = (e: StorageEvent) => {
      if (e.key === null || e.key === ACTIVE_COMPANY_KEY) syncFromStorage();
    };
    window.addEventListener("storage", onStorage);
    window.addEventListener(COMPANY_CHANGE_EVENT, syncFromStorage);
    return () => {
      window.removeEventListener("storage", onStorage);
      window.removeEventListener(COMPANY_CHANGE_EVENT, syncFromStorage);
    };
  }, []);

  const setSelectedCompanyId = React.useCallback((id: number | null) => {
    const next = id != null && Number.isInteger(id) && id > 0 ? id : null;
    setSelectedCompanyIdState(next);
    if (typeof window !== "undefined") {
      if (next == null) {
        try {
          window.localStorage.removeItem(ACTIVE_COMPANY_KEY);
        } catch {
          // ignore storage errors
        }
      } else {
        setLocalStorageValue(ACTIVE_COMPANY_KEY, String(next));
      }
      window.dispatchEvent(new CustomEvent(COMPANY_CHANGE_EVENT));
    }
  }, []);

  const value = React.useMemo<CompanyScopeValue>(
    () => ({
      companies,
      selectedCompanyId: hydrated ? selectedCompanyId : null,
      setSelectedCompanyId,
      refreshCompanies,
      loading,
    }),
    [companies, hydrated, loading, refreshCompanies, selectedCompanyId, setSelectedCompanyId],
  );

  return <CompanyScopeContext.Provider value={value}>{children}</CompanyScopeContext.Provider>;
}

export function useCompanyScope(): CompanyScopeValue {
  const ctx = React.useContext(CompanyScopeContext);
  if (!ctx) {
    throw new Error("useCompanyScope must be used within CompanyScopeProvider");
  }
  return ctx;
}
