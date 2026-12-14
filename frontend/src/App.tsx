import { useAuth0 } from "@auth0/auth0-react";
import { Spin } from "antd";
import { Navigate, Route, Routes } from "react-router-dom";
import { Navbar } from "./components/Navbar";
import LoginPage from "./pages/LoginPage";
import RemediatedPage from "./pages/RemediatedPage";
import SummaryPage from "./pages/SummaryPage";

export default function App() {
  const { isAuthenticated, isLoading } = useAuth0();

  if (isLoading) {
    return <Spin fullscreen />;
  }
  if (!isAuthenticated) {
    return <LoginPage />;
  }

  return (
    <>
      <Navbar />
      <main className="page">
        <Routes>
          <Route path="/" element={<SummaryPage />} />
          <Route path="/corregidas" element={<RemediatedPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
    </>
  );
}
