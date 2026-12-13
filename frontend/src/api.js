import axios from "axios";

// Access token lives ONLY in memory (not localStorage) -> an XSS script cannot read it from storage.
let accessToken = null;

export const setAccessToken = (token) => {
  accessToken = token;
};
export const getAccessToken = () => accessToken;

export const api = axios.create({
  baseURL: "/api",
  withCredentials: true, // send the HttpOnly refresh cookie to /api/auth/*
});

api.interceptors.request.use((config) => {
  if (accessToken) config.headers.Authorization = `Bearer ${accessToken}`;
  return config;
});

// Only ONE refresh at a time. Two parallel refreshes would send the same token twice
// and the backend would treat it as token reuse (and kill the session).
let refreshPromise = null;

export function refreshAccessToken() {
  if (!refreshPromise) {
    refreshPromise = api
      .post("/auth/refresh")
      .then(({ data }) => {
        setAccessToken(data.access_token);
        return data.access_token;
      })
      .finally(() => {
        refreshPromise = null;
      });
  }
  return refreshPromise;
}

// These endpoints must never trigger an automatic refresh + retry
const NO_RETRY = ["/auth/login", "/auth/register", "/auth/refresh", "/auth/logout"];

// On 401 (expired access token): refresh once and retry the original request.
api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const original = error.config;
    const canRetry = original && !original._retry && !NO_RETRY.includes(original.url);

    if (error.response?.status === 401 && canRetry) {
      original._retry = true;
      try {
        await refreshAccessToken();
        return api(original);
      } catch {
        setAccessToken(null);
        window.location.href = "/login?expired=1";
      }
    }
    return Promise.reject(error);
  }
);

// Readable error message from a FastAPI response
export function errorMessage(err) {
  const detail = err?.response?.data?.detail ?? err?.response?.data?.error;
  if (Array.isArray(detail)) return detail.map((d) => d.msg.replace("Value error, ", "")).join(", ");
  return detail || "Something went wrong";
}

// Decodes the JWT payload (only for display - the frontend never trusts it for security)
export function decodeToken(token) {
  try {
    const payload = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(atob(payload));
  } catch {
    return null;
  }
}