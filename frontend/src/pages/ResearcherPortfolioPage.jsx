import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  Award,
  ShieldCheck,
  FileText,
  Download,
  EyeOff,
  Eye,
  Send,
  CheckCircle2,
  Lock,
  BarChart3,
  DollarSign,
} from 'lucide-react';
import { api } from '../services/api';
import {
  PageHeader,
  PrimaryAction,
  SecondaryAction,
  StatusIndicator,
  GuidedInstruction,
  LoadingSpinner,
  EmptyState,
  MetricCard,
} from '../components/common';

export function ResearcherPortfolioPage() {
  const [privacyMode, setPrivacyMode] = useState('full');
  const [portfolio, setPortfolio] = useState(null);
  const [authAudit, setAuthAudit] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    loadPortfolio();
  }, [privacyMode]);

  const loadPortfolio = async () => {
    setLoading(true);
    try {
      const [pData, aData] = await Promise.all([
        api.getPortfolio(privacyMode),
        api.getAuthorizationPortfolioAudit().catch(() => null),
      ]);
      setPortfolio(pData);
      setAuthAudit(aData);
    } catch (err) {
      console.error('Failed to load portfolio:', err);
    } finally {
      setLoading(false);
    }
  };

  if (loading && !portfolio) {
    return <LoadingSpinner message="Computing verified database-backed researcher portfolio..." />;
  }

  const t = portfolio?.totals || {};

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <PageHeader
        title="Researcher Portfolio & Track Record"
        subtitle="Empirically verified independent vulnerability disclosures, public Hall of Fame credits, and confirmed revenue ledger."
        breadcrumbs={[
          { label: 'Analytics', href: '/analytics' },
          { label: 'Portfolio' },
        ]}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {/* Privacy Mode Toggle */}
            <div className="flex items-center bg-slate-900 border border-slate-800 rounded-xl p-1 text-xs">
              {[
                { id: 'full', label: 'Local View', icon: Eye },
                { id: 'pseudonymous', label: 'Pseudonymous', icon: EyeOff },
                { id: 'anonymous', label: 'Public Anonymous', icon: Lock },
              ].map((m) => (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => setPrivacyMode(m.id)}
                  className={`px-3 py-1.5 rounded-lg flex items-center space-x-1.5 font-medium transition-colors ${
                    privacyMode === m.id
                      ? 'bg-cyan-600 text-slate-950 font-bold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <m.icon className="w-3.5 h-3.5" />
                  <span>{m.label}</span>
                </button>
              ))}
            </div>

            {/* Export buttons */}
            {['md', 'csv', 'json'].map((fmt) => (
              <a
                key={fmt}
                href={api.exportPortfolioUrl(fmt, privacyMode)}
                download
                className="px-3 py-1.5 bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-700/80 rounded-xl text-xs font-mono uppercase flex items-center space-x-1 transition-colors"
              >
                <Download className="w-3.5 h-3.5 text-cyan-400" />
                <span>{fmt}</span>
              </a>
            ))}
          </div>
        }
      />

      {/* Analytics & Portfolio Sub-Tabs */}
      <div className="flex border-b border-slate-800 space-x-1 text-xs font-medium">
        <Link
          to="/analytics"
          className="px-4 py-2.5 border-b-2 border-transparent text-slate-400 hover:text-slate-200 transition-colors"
        >
          Performance Trends
        </Link>
        <Link
          to="/portfolio"
          className="px-4 py-2.5 border-b-2 border-cyan-400 text-cyan-300 font-semibold transition-colors"
        >
          Researcher Portfolio
        </Link>
      </div>

      {/* Guided Instruction */}
      <GuidedInstruction
        title="Step 12 of Research Journey: Portfolio Verification"
        variant="tip"
      >
        Your portfolio is computed dynamically from verifiable SQLite database records. ProofHunt X guarantees 100% financial accuracy: confirmed revenue only increments when an organization acknowledges and issues an authentic bounty reward.
      </GuidedInstruction>

      {/* Verified Metrics Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-4">
          <span className="text-[10px] text-slate-400 uppercase font-mono block">Targets Assessed</span>
          <span className="text-xl font-bold text-slate-100 font-mono mt-1 block">
            {t.targets_assessed ?? 0}
          </span>
        </div>

        <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-4">
          <span className="text-[10px] text-slate-400 uppercase font-mono block">Verified Defects</span>
          <span className="text-xl font-bold text-emerald-400 font-mono mt-1 block">
            {t.human_verified_findings_count ?? 0}
          </span>
          <span className="text-[10px] text-slate-500 mt-0.5 block">{t.canonical_defects_count ?? 0} canonical</span>
        </div>

        <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-4">
          <span className="text-[10px] text-slate-400 uppercase font-mono block">Reports Exported</span>
          <span className="text-xl font-bold text-indigo-400 font-mono mt-1 block">
            {t.reports_generated_count ?? 0}
          </span>
        </div>

        <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-4">
          <span className="text-[10px] text-slate-400 uppercase font-mono block">Disclosures</span>
          <span className="text-xl font-bold text-cyan-400 font-mono mt-1 block">
            {t.submissions_count ?? 0}
          </span>
        </div>

        <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-4">
          <span className="text-[10px] text-slate-400 uppercase font-mono block">Vendor Acks</span>
          <span className="text-xl font-bold text-emerald-400 font-mono mt-1 block">
            {t.vendor_acknowledgements_count ?? 0}
          </span>
        </div>

        <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-4">
          <span className="text-[10px] text-slate-400 uppercase font-mono block">Verified Ledger</span>
          <span className="text-xl font-bold text-emerald-400 font-mono mt-1 block">
            ${t.confirmed_revenue_usd ?? 0}
          </span>
          <span className="text-[10px] text-slate-500 mt-0.5 block">₹{t.confirmed_revenue_inr ?? 0} INR</span>
        </div>
      </div>

      {/* Portfolio Items Table */}
      <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-4">
        <h3 className="card-title border-b border-slate-800 pb-3">Verified Disclosure Portfolio Ledger</h3>

        {!portfolio?.items || portfolio.items.length === 0 ? (
          <EmptyState
            title="No public portfolio entries published yet"
            description="Track verified findings and submit coordinated disclosure reports to build your ethical security portfolio."
            icon={Award}
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 uppercase text-[10px] font-mono bg-slate-950/40">
                  <th className="py-3 px-4">Program / Target</th>
                  <th className="py-3 px-4">Finding Category</th>
                  <th className="py-3 px-4">Severity</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4 text-right">Recognition / Reward</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-sans">
                {portfolio.items.map((item, idx) => (
                  <tr key={idx} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-3 px-4">
                      <div className="font-semibold text-slate-100">{item.target_name || item.program_name}</div>
                      <div className="text-[11px] text-slate-400 font-mono mt-0.5">{item.target_domain}</div>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-300">{item.category}</td>
                    <td className="py-3 px-4">
                      <StatusIndicator status={item.severity} type="severity" />
                    </td>
                    <td className="py-3 px-4">
                      <StatusIndicator status={item.status || 'VERIFIED'} />
                    </td>
                    <td className="py-3 px-4 text-right font-mono font-bold text-emerald-400">
                      {item.reward_summary || 'Hall of Fame Credit'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
