import { useEffect, useState } from 'react';
import { NavLink, Route, Routes, Link } from 'react-router-dom';
import Logo from './components/Logo.jsx';
import Home from './pages/Home.jsx';
import Verify from './pages/Verify.jsx';
import ScanPage from './pages/ScanPage.jsx';
import Scans from './pages/Scans.jsx';
import About from './pages/About.jsx';
import { api } from './lib/api.js';

export default function App() {
  const [status, setStatus] = useState(null);
  const refresh = () => api('/status').then(setStatus).catch(() => {});
  useEffect(() => {
    refresh();
  }, []);

  const nav = ({ isActive }) => `rounded-md px-3 py-1.5 text-sm transition-colors ${isActive ? 'bg-ink/[0.06] text-ink font-medium' : 'text-muted hover:text-ink'}`;
  return (
    <div className="flex min-h-screen flex-col">
      <header className="sticky top-0 z-20 border-b border-line bg-paper/90 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-6xl items-center gap-6 px-5">
          <Link to="/" className="flex items-center gap-2.5">
            <Logo />
            <span className="text-[15px] font-semibold tracking-tight">AI Security Scanner Agent</span>
          </Link>
          <nav className="ml-auto flex items-center gap-1">
            <NavLink to="/" end className={nav}>New assessment</NavLink>
            <NavLink to="/scans" className={nav}>Assessments</NavLink>
            <NavLink to="/how-it-works" className={nav}>How it works</NavLink>
          </nav>
          {status?.owner && status?.passwordSet && <span className="hidden rounded-full border border-line px-2.5 py-0.5 font-mono text-[11px] text-muted sm:inline">owner</span>}
        </div>
      </header>
      <main className="flex-1">
        <Routes>
          <Route path="/" element={<Home status={status} />} />
          <Route path="/verify/:id" element={<Verify />} />
          <Route path="/scans" element={<Scans />} />
          <Route path="/scans/:id" element={<ScanPage status={status} />} />
          <Route path="/how-it-works" element={<About status={status} onOwnerChange={refresh} />} />
          <Route path="*" element={<div className="mx-auto max-w-6xl px-5 py-24 text-muted">This page does not exist. <Link className="text-ink underline" to="/">Start an assessment</Link>.</div>} />
        </Routes>
      </main>
      <footer className="border-t border-line">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-2 px-5 py-6 text-xs text-muted">
          <span>Checks only sites whose ownership is verified. Detects and reports; never exploits.</span>
          <span>Built by Muhammad Qasim</span>
        </div>
      </footer>
    </div>
  );
}
