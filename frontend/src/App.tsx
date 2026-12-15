import { Navigate, Route, Routes } from "react-router-dom";
import DashboardLayout from "./layouts/DashboardLayout";
import { useAuth } from "./contexts/AuthContext";
import AgentsPage from "./pages/AgentsPage";
import AttackGraphPage from "./pages/AttackGraphPage";
import AuditSettingsPage from "./pages/AuditSettingsPage";
import EvaluationPage from "./pages/EvaluationPage";
import EvidencePage from "./pages/EvidencePage";
import FindingsPage from "./pages/FindingsPage";
import InvestigationDetailPage from "./pages/InvestigationDetailPage";
import InvestigationsPage from "./pages/InvestigationsPage";
import LoginPage from "./pages/LoginPage";
import MitrePage from "./pages/MitrePage";
import OverviewPage from "./pages/OverviewPage";
import TimelinePage from "./pages/TimelinePage";
import VerificationPage from "./pages/VerificationPage";

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { isAuthenticated, isLoading } = useAuth();
  if (isLoading) return <div className="min-h-screen flex items-center justify-center text-slate-500 text-sm">Loading...</div>;
  if (!isAuthenticated) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        element={
          <ProtectedRoute>
            <DashboardLayout />
          </ProtectedRoute>
        }
      >
        <Route path="/" element={<OverviewPage />} />
        <Route path="/investigations" element={<InvestigationsPage />} />
        <Route path="/investigations/:id" element={<InvestigationDetailPage />} />
        <Route path="/evidence" element={<EvidencePage />} />
        <Route path="/timeline" element={<TimelinePage />} />
        <Route path="/attack-graph" element={<AttackGraphPage />} />
        <Route path="/findings" element={<FindingsPage />} />
        <Route path="/mitre" element={<MitrePage />} />
        <Route path="/agents" element={<AgentsPage />} />
        <Route path="/verification" element={<VerificationPage />} />
        <Route path="/evaluation" element={<EvaluationPage />} />
        <Route path="/audit" element={<AuditSettingsPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
