import React, { useState } from 'react';
import { Sliders, Shield, Eye, Gauge, FileCode, Check, Save } from 'lucide-react';
import { PageHeader, PrimaryAction, SuccessMessage } from '../components/common';

export function AuditConfigurationPage() {
  const [saved, setSaved] = useState(false);
  const [config, setConfig] = useState({
    // Security
    checkHeaders: true,
    checkCors: true,
    checkTls: true,
    checkSensitiveEndpoints: true,
    // A11y
    wcagStandard: 'AA',
    contrastRatioMin: 4.5,
    checkKeyboardNav: true,
    // Performance
    lcpThresholdMs: 2500,
    clsBudget: 0.1,
    // General
    headless: true,
    timeoutMs: 30000,
  });

  const handleToggle = (key) => {
    setConfig(prev => ({ ...prev, [key]: !prev[key] }));
  };

  const handleSave = (e) => {
    e.preventDefault();
    setSaved(true);
    setTimeout(() => setSaved(false), 2500);
  };

  return (
    <div className="max-w-4xl mx-auto space-y-6">
      {/* Page Header */}
      <PageHeader
        title="Audit Configuration Matrix"
        subtitle="Configure default inspection parameters, thresholds, and execution flags across all 5 audit engines."
        breadcrumbs={[{ label: 'Settings', href: '/settings' }, { label: 'Audit Engines Configuration' }]}
        action={
          <PrimaryAction
            label={saved ? 'Configuration Saved' : 'Save Config'}
            icon={saved ? Check : Save}
            onClick={handleSave}
          />
        }
      />

      {saved && (
        <SuccessMessage message="Audit engine parameters and thresholds successfully saved locally." />
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6 font-mono text-xs">
        {/* Security Module Config */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
          <div className="flex items-center space-x-2 text-sm font-semibold text-slate-200">
            <Shield className="w-4 h-4 text-rose-400" />
            <span>Security Engine Rules</span>
          </div>
          <div className="space-y-2.5 pt-2">
            {[
              { id: 'checkHeaders', label: 'HTTP Security Headers (HSTS, CSP, X-Frame)' },
              { id: 'checkCors', label: 'CORS Origin Reflection & Credential Leaks' },
              { id: 'checkTls', label: 'TLS / Cipher Suite Protocol Verification' },
              { id: 'checkSensitiveEndpoints', label: 'Sensitive Endpoint & Exposure Probes' },
            ].map(item => (
              <label key={item.id} className="flex items-center justify-between p-2 bg-slate-950/60 border border-slate-800 rounded cursor-pointer hover:border-slate-700">
                <span className="text-slate-300 text-[11px]">{item.label}</span>
                <input
                  type="checkbox"
                  checked={config[item.id]}
                  onChange={() => handleToggle(item.id)}
                  className="rounded bg-slate-900 border-slate-700 text-cyan-500 focus:ring-0"
                />
              </label>
            ))}
          </div>
        </div>

        {/* Accessibility Module Config */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
          <div className="flex items-center space-x-2 text-sm font-semibold text-slate-200">
            <Eye className="w-4 h-4 text-purple-400" />
            <span>Accessibility Engine Rules</span>
          </div>
          <div className="space-y-3 pt-2">
            <div>
              <label className="block text-slate-400 text-[11px] mb-1">Target WCAG Standard</label>
              <select
                value={config.wcagStandard}
                onChange={(e) => setConfig({ ...config, wcagStandard: e.target.value })}
                className="w-full px-3 py-1.5 bg-slate-950 border border-slate-800 rounded text-slate-200 focus:outline-none"
              >
                <option value="A">WCAG 2.1 Level A (Basic)</option>
                <option value="AA">WCAG 2.1 Level AA (Recommended)</option>
                <option value="AAA">WCAG 2.1 Level AAA (Strict)</option>
              </select>
            </div>
            <div>
              <label className="block text-slate-400 text-[11px] mb-1">Minimum Contrast Ratio</label>
              <input
                type="number"
                step="0.1"
                value={config.contrastRatioMin}
                onChange={(e) => setConfig({ ...config, contrastRatioMin: parseFloat(e.target.value) })}
                className="w-full px-3 py-1.5 bg-slate-950 border border-slate-800 rounded text-slate-200 focus:outline-none"
              />
            </div>
          </div>
        </div>

        {/* Performance Config */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
          <div className="flex items-center space-x-2 text-sm font-semibold text-slate-200">
            <Gauge className="w-4 h-4 text-amber-400" />
            <span>Core Web Vitals Thresholds</span>
          </div>
          <div className="space-y-3 pt-2">
            <div>
              <label className="block text-slate-400 text-[11px] mb-1">LCP Target Budget (ms)</label>
              <input
                type="number"
                value={config.lcpThresholdMs}
                onChange={(e) => setConfig({ ...config, lcpThresholdMs: parseInt(e.target.value) })}
                className="w-full px-3 py-1.5 bg-slate-950 border border-slate-800 rounded text-slate-200 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-slate-400 text-[11px] mb-1">Cumulative Layout Shift (CLS) Max</label>
              <input
                type="number"
                step="0.01"
                value={config.clsBudget}
                onChange={(e) => setConfig({ ...config, clsBudget: parseFloat(e.target.value) })}
                className="w-full px-3 py-1.5 bg-slate-950 border border-slate-800 rounded text-slate-200 focus:outline-none"
              />
            </div>
          </div>
        </div>

        {/* Playwright Headless Automation */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-3">
          <div className="flex items-center space-x-2 text-sm font-semibold text-slate-200">
            <FileCode className="w-4 h-4 text-cyan-400" />
            <span>Playwright Execution Runtime</span>
          </div>
          <div className="space-y-3 pt-2">
            <div>
              <label className="block text-slate-400 text-[11px] mb-1">Operation Timeout (ms)</label>
              <input
                type="number"
                value={config.timeoutMs}
                onChange={(e) => setConfig({ ...config, timeoutMs: parseInt(e.target.value) })}
                className="w-full px-3 py-1.5 bg-slate-950 border border-slate-800 rounded text-slate-200 focus:outline-none"
              />
            </div>
            <label className="flex items-center justify-between p-2 bg-slate-950/60 border border-slate-800 rounded cursor-pointer hover:border-slate-700">
              <span className="text-slate-300 text-[11px]">Headless Background Mode</span>
              <input
                type="checkbox"
                checked={config.headless}
                onChange={() => handleToggle('headless')}
                className="rounded bg-slate-900 border-slate-700 text-cyan-500 focus:ring-0"
              />
            </label>
          </div>
        </div>
      </div>
    </div>
  );
}

