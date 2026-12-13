import { createContext, useContext, useEffect, useState } from "react";
import { api, refreshAccessToken, setAccessToken } from "./api";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  // After F5 the in-memory access token is gone -> try to restore the session with the refresh cookie
  useEffect(() => {
    refreshAccessToken()
      .then(() => api.get("/auth/me"))
      .then(({ data }) => setUser(data))
      .catch(() => setUser(null))
      .finally(() => setLoading(false));
  }, []);

  async function login(email, password) {
    const { data } = await api.post("/auth/login", { email, password });
    setAccessToken(data.access_token);
    const me = await api.get("/auth/me");
    setUser(me.data);
  }

  async function logout(everywhere = false) {
    try {
      await api.post(everywhere ? "/auth/logout-all" : "/auth/logout");
    } finally {
      setAccessToken(null);
      setUser(null);
    }
  }

  return (
    <AuthContext.Provider value={{ user, loading, login, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export const useAuth = () => useContext(AuthContext);
