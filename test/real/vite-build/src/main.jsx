import React, { lazy, Suspense } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Routes, Route } from "react-router-dom";
import { supabase } from "./client.js";
const Admin = lazy(() => import("./pages/Admin.jsx"));
const Dashboard = lazy(() => import("./pages/Dashboard.jsx"));
function Home() {
  React.useEffect(() => { supabase.from("profiles").select("id,name").limit(5).then(() => {}); }, []);
  return <h1>Acme Notes</h1>;
}
createRoot(document.getElementById("root")).render(
  <BrowserRouter>
    <Suspense fallback={null}>
      <Routes>
        <Route path="/" element={<Home />} />
        <Route path="/admin" element={<Admin />} />
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/settings/billing" element={<Dashboard />} />
      </Routes>
    </Suspense>
  </BrowserRouter>
);
