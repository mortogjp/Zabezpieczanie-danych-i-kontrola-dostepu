import { Navigate } from "react-router-dom";
import { useAuth } from "../AuthContext";

// UX only! Hiding pages in the frontend is NOT security - the backend checks every request.
export default function ProtectedRoute({ children, role }) {
  const { user, loading } = useAuth();

  if (loading) return <p className="center">Loading...</p>;
  if (!user) return <Navigate to="/login" replace />;
  if (role && user.role !== role) return <Navigate to="/" replace />;
  return children;
}
