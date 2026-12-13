import { useEffect, useState } from "react";
import { useAuth } from "../AuthContext";
import { api, errorMessage } from "../api";

export default function Admin() {
  const { user } = useAuth();
  const [users, setUsers] = useState([]);
  const [logs, setLogs] = useState([]);
  const [error, setError] = useState("");

  async function load() {
    try {
      const [u, a] = await Promise.all([api.get("/admin/users"), api.get("/admin/audit")]);
      setUsers(u.data);
      setLogs(a.data);
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function changeRole(id, role) {
    try {
      await api.patch(`/admin/users/${id}/role`, { role });
      load();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function unlock(id) {
    await api.post(`/admin/users/${id}/unlock`);
    load();
  }

  const isLocked = (u) => u.locked_until && new Date(u.locked_until + "Z") > new Date();

  return (
    <>
      <div className="card">
        <h2>Users</h2>
        {error && <p className="error">{error}</p>}
        <table>
          <thead>
            <tr><th>ID</th><th>Email</th><th>Role</th><th>Status</th><th>Actions</th></tr>
          </thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.id}>
                <td>{u.id}</td>
                <td>{u.email}</td>
                <td><span className={`badge ${u.role}`}>{u.role}</span></td>
                <td>{isLocked(u) ? <span className="danger">locked</span> : "active"}</td>
                <td>
                  <div className="row">
                  {u.id !== user.id && (
                    <button className="btn small ghost" onClick={() => changeRole(u.id, u.role === "admin" ? "user" : "admin")}>
                      Make {u.role === "admin" ? "user" : "admin"}
                    </button>
                  )}
                  {isLocked(u) && <button className="btn small ghost" onClick={() => unlock(u.id)}>Unlock</button>}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card">
        <div className="row space">
          <h2>Audit log</h2>
          <button className="btn small" onClick={load}>Reload</button>
        </div>
        <table>
          <thead>
            <tr><th>Time (UTC)</th><th>Event</th><th>User ID</th><th>Details</th><th>IP</th></tr>
          </thead>
          <tbody>
            {logs.map((l) => (
              <tr key={l.id} className={/reuse|locked|idor|failed/.test(l.event) ? "warn-row" : ""}>
                <td>{l.created_at.replace("T", " ").slice(0, 19)}</td>
                <td><code>{l.event}</code></td>
                <td>{l.user_id ?? "-"}</td>
                <td>{l.details}</td>
                <td>{l.ip}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
