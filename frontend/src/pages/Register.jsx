import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, errorMessage } from "../api";

export default function Register() {
  const navigate = useNavigate();
  const [form, setForm] = useState({ email: "", password: "", confirm: "" });
  const [error, setError] = useState("");

  const update = (field) => (e) => setForm({ ...form, [field]: e.target.value });

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    if (form.password !== form.confirm) return setError("Passwords do not match");
    try {
      await api.post("/auth/register", { email: form.email, password: form.password });
      navigate("/login?registered=1");
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <div className="card narrow">
      <h2>Create account</h2>
      <form onSubmit={handleSubmit}>
        <label>Email
          <input type="email" value={form.email} onChange={update("email")} required autoComplete="username" />
        </label>
        <label>Password
          <input type="password" value={form.password} onChange={update("password")} required minLength={12} autoComplete="new-password" />
        </label>
        <label>Repeat password
          <input type="password" value={form.confirm} onChange={update("confirm")} required autoComplete="new-password" />
        </label>
        <p className="muted small">Min. 12 characters, letters and digits, not a common password.</p>
        {error && <p className="error">{error}</p>}
        <button className="btn">Register</button>
      </form>
      <p className="muted">Already have an account? <Link to="/login">Log in</Link></p>
    </div>
  );
}
