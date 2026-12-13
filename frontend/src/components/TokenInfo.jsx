import { useEffect, useState } from "react";
import { decodeToken, getAccessToken } from "../api";

// Shows the current access token and its countdown - useful to show auto-refresh during the demo
export default function TokenInfo() {
  const [now, setNow] = useState(Date.now());

  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  const token = getAccessToken();
  const payload = token ? decodeToken(token) : null;
  if (!payload) return null;

  const secondsLeft = Math.max(0, Math.round(payload.exp - now / 1000));

  return (
    <div className="card">
      <h3>Access token (JWT)</h3>
      <p>
        Expires in: <b className={secondsLeft === 0 ? "danger" : ""}>{secondsLeft}s</b>
        {secondsLeft === 0 && " - the next request will trigger an automatic refresh"}
      </p>
      <pre className="token-payload">{JSON.stringify(payload, null, 2)}</pre>
      <p className="muted small">
        Stored only in memory. The refresh token is in an HttpOnly cookie - try <code>document.cookie</code> in the console.
      </p>
    </div>
  );
}
