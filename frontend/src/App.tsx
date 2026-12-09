import { Navigate, Route, Routes } from "react-router-dom";
import DashboardLayout from "./layouts/DashboardLayout";
import { useAuth } from "./contexts/AuthContext";
import AttackGraphPage from "./pages/AttackGraphPage";
import EvidencePage from "./pages/EvidencePage";
import InvestigationDetailPage from "./pages/InvestigationDetailPage";
import InvestigationsPage from "./pages/InvestigationsPage";
import LoginPage from "./pages/LoginPage";
import OverviewPage from "./pages/OverviewPage";
import PlaceholderPage from "./pages/PlaceholderPage";
import TimelinePage from "./pages/TimelinePage";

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
        <Route path="/findings" element={<PlaceholderPage title="Findings" phase="Phase 7" />} />
        <Route path="/verification" element={<PlaceholderPage title="Verification" phase="Phase 7" />} />
        <Route path="/mitre" element={<PlaceholderPage title="MITRE ATT&CK" phase="Phase 6" />} />
        <Route path="/agents" element={<PlaceholderPage title="Agents" phase="Phase 5" />} />
        <Route path="/settings" element={<PlaceholderPage title="System Settings" phase="Phase 2" />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
