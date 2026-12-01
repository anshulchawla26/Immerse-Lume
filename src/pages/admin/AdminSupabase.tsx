import React, { useState, useEffect } from 'react';
import { fetchSupabaseStatus, fetchProducts } from '../../services/api';
import { Database, ShieldCheck, Copy, Check, Download, AlertCircle } from 'lucide-react';

export const AdminSupabase: React.FC = () => {
  const [status, setStatus] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    fetchSupabaseStatus()
      .then((data) => setStatus(data))
      .catch((err: any) => setError(err?.message || 'Unable to load database hub configuration'))
      .finally(() => setLoading(false));
  }, []);

  const handleCopySql = () => {
    if (status?.schemaSql) {
      navigator.clipboard.writeText(status.schemaSql);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  const handleExportJson = async () => {
    try {
      const products = await fetchProducts(true);
      const blob = new Blob([JSON.stringify(products, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `immerse-lume-catalogue-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (err: any) {
      setError(err?.message || 'Failed to export catalogue JSON');
    }
  };

  return (
    <div className="space-y-6 text-left">
      <div className="pb-4 border-b border-[#33302C]">
        <h2 className="font-serif text-2xl font-normal text-white">
          Backend Architecture & Supabase Integration
        </h2>
        <p className="text-xs text-[#8A7E72] font-light mt-0.5">
          Review relational database architecture, Row Level Security (RLS) schemas, and deployment credentials.
        </p>
      </div>

      {error && (
        <div className="p-3 bg-red-950/80 border border-red-800 text-red-200 text-xs flex items-center gap-2">
          <AlertCircle className="w-4 h-4 text-red-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Backend Status Card */}
      <div className="bg-[#242220] border border-[#33302C] p-6 space-y-4">
        <div className="flex items-center justify-between pb-3 border-b border-[#33302C]">
          <div className="flex items-center gap-3">
            <Database className="w-5 h-5 text-[#DFC27D]" />
            <div>
              <h3 className="font-serif text-xl font-medium text-white">
                Active Database Engine
              </h3>
              <p className="text-xs text-[#8A7E72]">
                {status?.configured
                  ? 'Supabase Cloud PostgreSQL connected & synchronized'
                  : 'Built-in Persistent JSON & Disk Storage Engine (Full-Stack Mode)'}
              </p>
            </div>
          </div>

          <span
            className={`text-xs px-2.5 py-1 font-mono uppercase tracking-wider border ${
              status?.configured
                ? 'bg-emerald-950 text-emerald-300 border-emerald-800'
                : 'bg-amber-950/80 text-amber-300 border-amber-800'
            }`}
          >
            {status?.configured ? 'Connected' : 'Autonomous Engine'}
          </span>
        </div>

        <p className="text-xs text-[#EAE3D2] leading-relaxed font-light">
          {status?.message}
        </p>

        {!status?.configured && (
          <div className="p-4 bg-[#1C1B1A] border border-[#33302C] space-y-3">
            <h4 className="text-xs uppercase tracking-wider text-[#DFC27D] font-medium flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4" />
              <span>Step-by-Step Supabase & Vercel Setup</span>
            </h4>
            <ol className="text-xs text-[#8A7E72] list-decimal list-inside space-y-2 font-light">
              <li>
                <strong>Create Supabase Project:</strong> Go to <span className="text-[#DFC27D]">supabase.com</span>, create a project, and navigate to the <strong>SQL Editor</strong>.
              </li>
              <li>
                <strong>Run Idempotent SQL Migration:</strong> Copy and run the SQL script below to create tables, security definer functions, and Row Level Security policies.
              </li>
              <li>
                <strong>Create Admin User:</strong> In Supabase Dashboard, go to <strong>Authentication &gt; Users</strong> and click <em>Add User</em>. Copy the generated User UUID and run this quick SQL in the SQL Editor:
                <div className="mt-1.5 p-2 bg-[#242220] text-[#DFC27D] font-mono text-[11px] select-all overflow-x-auto border border-[#33302C]">
                  INSERT INTO admin_users (id, email, role, is_active) VALUES ('YOUR_USER_UUID', 'your_email@domain.com', 'super_admin', true);
                </div>
              </li>
              <li>
                <strong>Configure Environment Variables in Vercel:</strong> In your Vercel Project Settings &gt; Environment Variables, add:
                <ul className="list-disc list-inside mt-1 ml-2 space-y-0.5">
                  <li><code className="text-[#DFC27D] bg-[#242220] px-1 py-0.5 font-mono">SUPABASE_URL</code> (Found in Supabase Project Settings &gt; API &gt; Project URL)</li>
                  <li><code className="text-[#DFC27D] bg-[#242220] px-1 py-0.5 font-mono">SUPABASE_SERVICE_ROLE_KEY</code> (Found in Supabase Project Settings &gt; API &gt; service_role secret)</li>
                </ul>
                <p className="mt-1 text-[11px] text-[#A69B8F]">Note: The service role key is processed strictly on the backend server and is never exposed to the client or browser.</p>
              </li>
            </ol>
          </div>
        )}
      </div>

      {/* SQL Migration Script Box */}
      <div className="bg-[#242220] border border-[#33302C] p-6 space-y-4">
        <div className="flex items-center justify-between pb-3 border-b border-[#33302C]">
          <div>
            <h3 className="font-serif text-xl font-medium text-white">
              Supabase PostgreSQL Schema & RLS Policies
            </h3>
            <p className="text-xs text-[#8A7E72]">
              Tables: products, collections, fragrances, page_sections, enquiries with Row Level Security.
            </p>
          </div>

          <button
            onClick={handleCopySql}
            className="px-3.5 py-1.5 bg-[#DFC27D] hover:bg-[#C29B38] text-[#1C1B1A] text-xs uppercase tracking-wider font-semibold transition-colors flex items-center gap-1.5 cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-950" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? 'Copied SQL' : 'Copy SQL Script'}</span>
          </button>
        </div>

        <pre className="p-4 bg-[#1C1B1A] border border-[#33302C] text-[11px] text-[#A69B8F] font-mono overflow-x-auto max-h-72 leading-relaxed">
          {status?.schemaSql || 'Loading schema definition...'}
        </pre>
      </div>

      {/* Export Button */}
      <div className="flex justify-end">
        <button
          onClick={handleExportJson}
          className="px-4 py-2 border border-[#33302C] hover:border-[#DFC27D] text-[#EAE3D2] text-xs uppercase tracking-wider transition-colors flex items-center gap-2 cursor-pointer"
        >
          <Download className="w-3.5 h-3.5 text-[#DFC27D]" />
          <span>Export Catalogue Data JSON</span>
        </button>
      </div>
    </div>
  );
};
