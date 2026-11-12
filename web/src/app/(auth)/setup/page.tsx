"use client";

import { useEffect, useState } from "react";

import { useRouter } from "next/navigation";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";

export default function SetupPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [setupToken, setSetupToken] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  // when the initialization state cannot be fetched, do not default to "not initialized" — that would show the setup form to an
  // instance that already has a password, and following it would overwrite the original. Close the entrance instead.
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    api
      .authStatus()
      .then(({ initialized }) => {
        if (initialized) router.replace("/login");
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "Unable to connect to the backend service");
        setUnavailable(true);
      })
      .finally(() => setChecking(false));
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password !== confirm) {
      setError("The two passwords do not match");
      return;
    }
    if (password.length < 12) {
      setError("Password must be at least 12 characters");
      return;
    }
    setLoading(true);
    setError("");
    try {
      const { token } = await api.initPassword(password, setupToken.trim());
      auth.setToken(token);
      router.replace("/function/tasks");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Initialization failed");
    } finally {
      setLoading(false);
    }
  }

  if (checking) return null;

  return (
    <div className="flex h-dvh">
      {/* Left panel */}
      <div className="hidden flex-col items-center justify-center bg-primary p-12 text-center lg:flex lg:w-1/3">
        <div className="relative flex items-center justify-center">
          <svg viewBox="0 0 320 320" aria-hidden="true" className="absolute size-80 text-primary-foreground" fill="none">
            <g stroke="currentColor" strokeWidth="1" className="opacity-20">
              <line x1="60" y1="70" x2="160" y2="45" /><line x1="160" y1="45" x2="265" y2="75" />
              <line x1="60" y1="70" x2="40" y2="165" /><line x1="265" y1="75" x2="285" y2="165" />
              <line x1="40" y1="165" x2="70" y2="260" /><line x1="285" y1="165" x2="270" y2="255" />
              <line x1="70" y1="260" x2="175" y2="285" /><line x1="175" y1="285" x2="270" y2="255" />
              <line x1="60" y1="70" x2="120" y2="130" /><line x1="265" y1="75" x2="210" y2="190" />
              <line x1="120" y1="130" x2="210" y2="190" /><line x1="40" y1="165" x2="120" y2="130" />
              <line x1="285" y1="165" x2="210" y2="190" /><line x1="160" y1="45" x2="120" y2="130" />
              <line x1="175" y1="285" x2="210" y2="190" />
            </g>
            <g fill="currentColor" className="opacity-30">
              <circle cx="60" cy="70" r="3.5" /><circle cx="160" cy="45" r="3.5" /><circle cx="265" cy="75" r="3.5" />
              <circle cx="40" cy="165" r="3.5" /><circle cx="285" cy="165" r="3.5" /><circle cx="70" cy="260" r="3.5" />
              <circle cx="175" cy="285" r="3.5" /><circle cx="270" cy="255" r="3.5" />
              <circle cx="120" cy="130" r="5" /><circle cx="210" cy="190" r="5" />
            </g>
          </svg>
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <div className="relative flex flex-col items-center gap-2">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src="/logo.png?v=deadfall4" alt="DEADFALL" width={240} height={122} className="w-56" />
            <span className="text-xl font-semibold uppercase tracking-[0.45em] text-orange-400">Deadfall</span>
          </div>
        </div>
      </div>

      {/* Right panel */}
      <div className="flex w-full items-center justify-center bg-background p-8 lg:w-2/3">
        <div className="w-full max-w-md space-y-10 py-24 lg:py-32">
          <div className="space-y-4 text-center">
            <h2 className="text-2xl font-medium tracking-tight">{unavailable ? "Cannot confirm initialization state" : "Set initial password"}</h2>
            <p className="mx-auto max-w-xl text-muted-foreground">
              {unavailable
                ? "The backend or database is temporarily unavailable. To avoid overwriting a password already set on this instance, setup is temporarily closed — restore the service and try again."
                : "First time using DEADFALL? Enter the setup token from the server log, then set a login password for the account (at least 12 characters)"}
            </p>
          </div>
          {unavailable ? (
            <div className="flex flex-col gap-4">
              {error && <p className="text-center text-sm text-destructive">{error}</p>}
              <Button type="button" className="w-full" onClick={() => window.location.reload()}>
                Retry
              </Button>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="flex flex-col gap-4">
              <div className="space-y-1.5">
                <Label htmlFor="setup-token">Setup token</Label>
                <Input
                  id="setup-token"
                  value={setupToken}
                  onChange={(e) => setSetupToken(e.target.value)}
                  placeholder="Printed in the server log at startup"
                  autoFocus
                  autoComplete="off"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="password">New password</Label>
                <Input
                  id="password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="At least 12 characters"
                  autoComplete="new-password"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="confirm">Confirm password</Label>
                <Input
                  id="confirm"
                  type="password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  placeholder="Enter the password again"
                  autoComplete="new-password"
                />
              </div>
              {error && <p className="text-sm text-destructive">{error}</p>}
              <Button
                type="submit"
                className="w-full"
                disabled={loading || !setupToken.trim() || !password || !confirm}
              >
                {loading ? "Saving..." : "Set password and sign in"}
              </Button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
