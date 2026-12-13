import { useEffect, useState } from "react";
import { useAuth } from "../AuthContext";
import { api, errorMessage } from "../api";
import TokenInfo from "../components/TokenInfo.jsx";

export default function Dashboard() {
  const { user, logout } = useAuth();
  const [notes, setNotes] = useState([]);
  const [sessions, setSessions] = useState([]);
  const [content, setContent] = useState("");
  const [error, setError] = useState("");

  async function load() {
    try {
      const [n, s] = await Promise.all([api.get("/notes"), api.get("/auth/sessions")]);
      setNotes(n.data);
      setSessions(s.data);
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function addNote(e) {
    e.preventDefault();
    try {
      await api.post("/notes", { content });
      setContent("");
      load();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function deleteNote(id) {
    await api.delete(`/notes/${id}`);
    load();
  }

  return (
    <div className="grid">
      <div className="card">
        <h2>Hello, {user.email}</h2>
        <p>User ID: {user.id} · Role: <span className={`badge ${user.role}`}>{user.role}</span></p>
        {error && <p className="error">{error}</p>}

        <h3>My private notes</h3>
        <form onSubmit={addNote} className="row">
          <input value={content} onChange={(e) => setContent(e.target.value)} placeholder="New note..." required maxLength={1000} />
          <button className="btn">Add</button>
        </form>
        <ul className="list">
          {notes.map((n) => (
            <li key={n.id}>
              <span><span className="muted">#{n.id}</span> {n.content}</span>
              <button className="btn small ghost" onClick={() => deleteNote(n.id)}>Delete</button>
            </li>
          ))}
          {notes.length === 0 && <li className="muted">No notes yet.</li>}
        </ul>
      </div>

      <TokenInfo />

      <div className="card">
        <h3>Active sessions ({sessions.length})</h3>
        <ul className="list">
          {sessions.map((s, i) => (
            <li key={i}>
              <span>
                {s.ip} · <span className="muted small">{s.user_agent.slice(0, 60)}</span><br />
                <span className="muted small">last refresh: {new Date(s.last_refresh + "Z").toLocaleString()}</span>
              </span>
            </li>
          ))}
        </ul>
        <div className="row">
          <button className="btn small" onClick={load}>Refresh list</button>
          <button className="btn small danger" onClick={() => logout(true)}>Log out from all devices</button>
        </div>
      </div>
    </div>
  );
}
