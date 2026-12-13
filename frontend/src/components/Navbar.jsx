import { Link } from "react-router-dom";
import { useAuth } from "../AuthContext";

export default function Navbar() {
  const { user, logout } = useAuth();

  return (
    <nav className="navbar">
      <Link to="/" className="brand">🔒 Secure Login</Link>
      {user && (
        <div className="nav-right">
          <Link to="/">Dashboard</Link>
          {user.role === "admin" && <Link to="/admin">Admin</Link>}
          <span className="muted">
            {user.email} <span className={`badge ${user.role}`}>{user.role}</span>
          </span>
          <button className="btn small" onClick={() => logout(false)}>Logout</button>
        </div>
      )}
    </nav>
  );
}
