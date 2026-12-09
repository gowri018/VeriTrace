import React, { createContext, useContext, useEffect, useState } from "react";
import * as apiService from "../services/api";
import type { CurrentUser } from "../types";

interface AuthContextValue {
  user: CurrentUser | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  login: (email: string, password: string, rememberMe: boolean) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<CurrentUser | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    const token = localStorage.getItem("veritrace_token");
    if (!token) {
      setIsLoading(false);
      return;
    }
    apiService
      .getCurrentUser()
      .then(setUser)
      .catch(() => {
        localStorage.removeItem("veritrace_token");
      })
      .finally(() => setIsLoading(false));
  }, []);

  // Fired by the api.ts response interceptor on any 401 - covers a session
  // that expires mid-use, not just an invalid token found at startup.
  useEffect(() => {
    const onExpired = () => setUser(null);
    window.addEventListener("veritrace:session-expired", onExpired);
    return () => window.removeEventListener("veritrace:session-expired", onExpired);
  }, []);

  async function login(email: string, password: string, rememberMe: boolean) {
    const res = await apiService.login(email, password, rememberMe);
    localStorage.setItem("veritrace_token", res.access_token);
    const me = await apiService.getCurrentUser();
    setUser(me);
  }

  function logout() {
    localStorage.removeItem("veritrace_token");
    setUser(null);
  }

  return (
    <AuthContext.Provider value={{ user, isAuthenticated: !!user, isLoading, login, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
