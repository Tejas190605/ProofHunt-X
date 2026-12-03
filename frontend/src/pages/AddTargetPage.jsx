import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import {
  Target,
  ArrowLeft,
  Save,
  AlertCircle,
  Upload,
  Globe,
  Search,
  CheckCircle2,
  XCircle,
  FileText,
  ShieldCheck,
  Layers,
  Sparkles,
} from 'lucide-react';
import { api } from '../services/api';
import {
  PageHeader,
  PrimaryAction,
  SecondaryAction,
  GuidedInstruction,
  AdvancedSettings,
  WorkflowStepper,
  StatusIndicator,
} from '../components/common';

export function AddTargetPage() {
  const navigate = useNavigate();
  const [activeTab, setActiveTab] = useState('single'); // 'single' or 'bulk'

  // Single Form State
  const [form, setForm] = useState({
    name: '',
    url: '',
    domain: '',
    organization: '',
    category: 'Technology',
    priority: 'MEDIUM',
    tags: '',
    description: '',
    notes: '',
    scope_type: 'IN_SCOPE',
    scope_rules: '',
    rate_limit_per_min: 60,
    probe_on_create: false,
  });

  // Pre-flight Inspection State
  const [probing, setProbing] = useState(false);
  const [probeResult, setProbeResult] = useState(null);
  const [probeError, setProbeError] = useState(null);

  // Bulk Import State
  const [bulkContent, setBulkContent] = useState('');
  const [bulkFormat, setBulkFormat] = useState('AUTO');
  const [bulkCategory, setBulkCategory] = useState('Technology');
  const [bulkPriority, setBulkPriority] = useState('MEDIUM');
  const [bulkTags, setBulkTags] = useState('');
  const [bulkProbe, setBulkProbe] = useState(false);
  const [bulkLoading, setBulkLoading] = useState(false);
  const [bulkReport, setBulkReport] = useState(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const handleChange = (e) => {
    const { name, value, type, checked } = e.target;
    setForm((prev) => ({
      ...prev,
      [name]: type === 'checkbox' ? checked : name === 'rate_limit_per_min' ? parseInt(value) || 60 : value,
    }));
  };

  // Run safe pre-flight inspection
  const handleInspectUrl = async () => {
    if (!form.url && !form.domain) {
      setProbeError('Please enter a target URL or domain first.');
      return;
    }
    setProbing(true);
    setProbeError(null);
    setProbeResult(null);

    try {
      const res = await api.analyzeTarget({
        url: form.url || form.domain,
        probe_security_txt: true,
      });

      setProbeResult(res);
      setForm((prev) => ({
        ...prev,
        url: res.normalized_url || prev.url,
        domain: res.domain || prev.domain,
        name: prev.name || res.title || res.domain,
        description: prev.description || res.description || '',
      }));
    } catch (err) {
      setProbeError(err.message || 'Inspection failed: Host unreachable or SSRF safety block.');
    } finally {
      setProbing(false);
    }
  };

  const handleSingleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError(null);

    try {
      const payload = {
        ...form,
        domain: form.domain || form.url.replace(/^https?:\/\//i, '').split('/')[0],
      };
      await api.createTarget(payload);
      navigate('/targets');
    } catch (err) {
      setError(err.message || 'Failed to create target scope.');
    } finally {
      setLoading(false);
    }
  };

  const handleBulkSubmit = async (e) => {
    e.preventDefault();
    if (!bulkContent.trim()) {
      setError('Please provide URLs to import.');
      return;
    }

    setBulkLoading(true);
    setError(null);
    setBulkReport(null);

    try {
      const res = await api.importTargets({
        content: bulkContent,
        format_type: bulkFormat,
        default_category: bulkCategory,
        default_tags: bulkTags,
        default_priority: bulkPriority,
        probe_metadata: bulkProbe,
      });
      setBulkReport(res);
    } catch (err) {
      setError(err.message || 'Bulk import failed.');
    } finally {
      setBulkLoading(false);
    }
  };

  const handleFileUpload = (e) => {
    const file = e.target.files[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
      setBulkContent(event.target.result);
      if (file.name.endsWith('.csv')) {
        setBulkFormat('CSV');
      } else if (file.name.endsWith('.txt')) {
        setBulkFormat('TXT');
      }
    };
    reader.readAsText(file);
  };

  return (
    <div className="max-w-4xl mx-auto space-y-6">
      {/* Page Header with Breadcrumbs */}
      <PageHeader
        title="Add Target Scope"
        subtitle="Register an authorized website or application domain with verified scope boundaries."
        breadcrumbs={[
          { label: 'Targets', href: '/targets' },
          { label: 'Add Target' },
        ]}
        actions={
          <div className="flex bg-slate-900 border border-slate-800 rounded-xl p-1 text-xs">
            <button
              type="button"
              onClick={() => setActiveTab('single')}
              className={`px-3 py-1.5 rounded-lg font-medium transition-colors ${
                activeTab === 'single'
                  ? 'bg-cyan-600 text-slate-950 font-bold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Manual URL Entry
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('bulk')}
              className={`px-3 py-1.5 rounded-lg font-medium transition-colors ${
                activeTab === 'bulk'
                  ? 'bg-cyan-600 text-slate-950 font-bold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Bulk Import (CSV / TXT)
            </button>
          </div>
        }
      />

      {/* Guided Instruction */}
      <GuidedInstruction
        title="Step 3 of Research Journey: Target Registration"
        variant="tip"
      >
        Enter the primary URL and click "Pre-flight Inspect". ProofHunt X will automatically check for an RFC 9116 `security.txt` file and detect the platform without making intrusive requests.
      </GuidedInstruction>

      {error && (
        <div className="p-4 bg-rose-950/40 border border-rose-800/60 rounded-xl text-xs text-rose-300 flex items-center space-x-2.5">
          <AlertCircle className="w-4 h-4 text-rose-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* TAB 1: Single URL Entry */}
      {activeTab === 'single' && (
        <form onSubmit={handleSingleSubmit} className="space-y-6">
          <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-5">
            <h3 className="card-title border-b border-slate-800 pb-3">
              1. Target URL & Pre-flight Inspection
            </h3>

            {/* URL Input with Live Probe Button */}
            <div>
              <label className="block text-slate-300 text-xs font-medium mb-1.5">
                Target URL or Root Domain *
              </label>
              <div className="flex space-x-2">
                <div className="relative flex-1">
                  <Globe className="w-4 h-4 text-slate-500 absolute left-3.5 top-3" />
                  <input
                    type="text"
                    name="url"
                    required
                    placeholder="https://example.com/ or target-domain.com"
                    value={form.url}
                    onChange={handleChange}
                    className="w-full pl-10 pr-3 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500/50 text-xs font-mono"
                  />
                </div>
                <button
                  type="button"
                  onClick={handleInspectUrl}
                  disabled={probing || (!form.url && !form.domain)}
                  className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-cyan-300 rounded-xl text-xs font-medium flex items-center space-x-1.5 transition-colors disabled:opacity-50 border border-slate-700/80"
                >
                  <Search className="w-3.5 h-3.5 text-cyan-400" />
                  <span>{probing ? 'Inspecting...' : 'Pre-flight Inspect'}</span>
                </button>
              </div>
              <p className="text-[11px] text-slate-400 mt-1.5">
                ProofHunt X normalizes URLs and enforces strict SSRF protections against private IP ranges.
              </p>
            </div>

            {/* Probe Inspection Error */}
            {probeError && (
              <div className="p-3 bg-rose-950/30 border border-rose-800/50 rounded-xl text-xs text-rose-300 flex items-center space-x-2">
                <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                <span>{probeError}</span>
              </div>
            )}

            {/* Pre-flight Inspection Preview Card */}
            {probeResult && (
              <div className="p-4 bg-slate-950/80 border border-cyan-500/30 rounded-xl space-y-2.5">
                <div className="flex items-center justify-between text-xs border-b border-slate-800 pb-2">
                  <span className="text-cyan-400 font-bold flex items-center space-x-1.5">
                    <ShieldCheck className="w-4 h-4 text-emerald-400" />
                    <span>Inspection Report: {probeResult.domain}</span>
                  </span>
                  <span className="text-[10px] px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 font-mono">
                    HTTP {probeResult.status_code}
                  </span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs pt-1">
                  <div>
                    <span className="text-slate-400">Website Title: </span>
                    <span className="text-slate-200 font-medium">{probeResult.title || '—'}</span>
                  </div>
                  <div>
                    <span className="text-slate-400">Platform: </span>
                    <span className="text-cyan-300 font-semibold">{probeResult.cms || 'Generic Web Application'}</span>
                  </div>
                  {probeResult.technologies?.length > 0 && (
                    <div className="sm:col-span-2">
                      <span className="text-slate-400 block mb-1">Detected Technologies:</span>
                      <div className="flex flex-wrap gap-1">
                        {probeResult.technologies.map((t, idx) => (
                          <span key={idx} className="px-2 py-0.5 bg-slate-900 border border-slate-800 text-slate-300 rounded text-[10px] font-mono">
                            {t.name} {t.version ? `(${t.version})` : ''}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                  {probeResult.policy_links?.security_txt_url && (
                    <div className="sm:col-span-2 text-xs text-emerald-400 flex items-center space-x-1">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                      <span>Found RFC 9116 security.txt at {probeResult.policy_links.security_txt_url}</span>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* Target Profile Details */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2">
              <div>
                <label className="block text-slate-300 text-xs font-medium mb-1.5">
                  Target Display Name *
                </label>
                <input
                  type="text"
                  name="name"
                  required
                  placeholder="e.g. Acme Production Portal"
                  value={form.name}
                  onChange={handleChange}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500/50 text-xs"
                />
              </div>
              <div>
                <label className="block text-slate-300 text-xs font-medium mb-1.5">
                  Organization / Program Name
                </label>
                <input
                  type="text"
                  name="organization"
                  placeholder="e.g. Acme Corporation"
                  value={form.organization}
                  onChange={handleChange}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500/50 text-xs"
                />
              </div>
            </div>

            {/* Categorization & Prioritization */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <div>
                <label className="block text-slate-300 text-xs font-medium mb-1.5">Category</label>
                <select
                  name="category"
                  value={form.category}
                  onChange={handleChange}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 focus:outline-none focus:border-cyan-500/50 text-xs"
                >
                  <option value="Technology">Technology</option>
                  <option value="Financial">Financial / Banking</option>
                  <option value="SaaS">SaaS Platform</option>
                  <option value="E-Commerce">E-Commerce</option>
                  <option value="Healthcare">Healthcare</option>
                  <option value="Infrastructure">Infrastructure</option>
                  <option value="Government">Government / Public</option>
                  <option value="Other">Other</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-300 text-xs font-medium mb-1.5">Priority</label>
                <select
                  name="priority"
                  value={form.priority}
                  onChange={handleChange}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 focus:outline-none focus:border-cyan-500/50 text-xs"
                >
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-300 text-xs font-medium mb-1.5">Rate Limit (req/min)</label>
                <input
                  type="number"
                  name="rate_limit_per_min"
                  min="1"
                  max="600"
                  value={form.rate_limit_per_min}
                  onChange={handleChange}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 focus:outline-none focus:border-cyan-500/50 text-xs"
                />
              </div>
            </div>
          </div>

          {/* Collapsible Advanced Target Settings */}
          <AdvancedSettings
            title="Advanced Scope Rules & Researcher Notes"
            subtitle="Configure explicit in-scope/out-of-scope paths, tags, and automated metadata probes"
          >
            <div className="space-y-4">
              <div>
                <label className="block text-slate-300 text-xs font-medium mb-1.5">
                  Scope Boundaries / Wildcards
                </label>
                <input
                  type="text"
                  name="scope_rules"
                  placeholder="e.g. *.example.com, /api/v1/*, exclude /logout"
                  value={form.scope_rules}
                  onChange={handleChange}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500/50 text-xs font-mono"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-slate-300 text-xs font-medium mb-1.5">Tags (comma-separated)</label>
                  <input
                    type="text"
                    name="tags"
                    placeholder="e.g. bug-bounty, vdp, production, api"
                    value={form.tags}
                    onChange={handleChange}
                    className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500/50 text-xs"
                  />
                </div>
                <div>
                  <label className="block text-slate-300 text-xs font-medium mb-1.5">Researcher Notes</label>
                  <input
                    type="text"
                    name="notes"
                    placeholder="Testing windows, credential references..."
                    value={form.notes}
                    onChange={handleChange}
                    className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500/50 text-xs"
                  />
                </div>
              </div>

              <div className="pt-2 flex items-center space-x-2">
                <input
                  type="checkbox"
                  id="probe_on_create"
                  name="probe_on_create"
                  checked={form.probe_on_create}
                  onChange={handleChange}
                  className="rounded border-slate-800 bg-slate-950 text-cyan-500 focus:ring-0"
                />
                <label htmlFor="probe_on_create" className="text-slate-300 text-xs cursor-pointer">
                  Automatically retrieve title, description, and technologies upon saving
                </label>
              </div>
            </div>
          </AdvancedSettings>

          {/* Action Bar */}
          <div className="flex items-center justify-end space-x-3 pt-2">
            <SecondaryAction
              label="Cancel"
              to="/targets"
            />
            <PrimaryAction
              label="Save Target Scope"
              icon={Save}
              type="submit"
              loading={loading}
            />
          </div>
        </form>
      )}

      {/* TAB 2: Bulk Import (CSV / Plain Text) */}
      {activeTab === 'bulk' && (
        <form onSubmit={handleBulkSubmit} className="space-y-6">
          <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 shadow-sm space-y-5">
            <h3 className="card-title border-b border-slate-800 pb-3">
              Bulk Target Import
            </h3>

            {/* File Upload / Drag Drop */}
            <div className="border-2 border-dashed border-slate-800 hover:border-slate-700 rounded-xl p-6 text-center transition-colors">
              <Upload className="w-8 h-8 text-cyan-400 mx-auto mb-2" />
              <p className="text-slate-200 font-medium text-xs">Upload Target List (.CSV or .TXT)</p>
              <p className="text-[11px] text-slate-400 mt-0.5">Supports CSV (with URL column) or plain text list (one URL per line)</p>
              <input
                type="file"
                accept=".csv,.txt"
                onChange={handleFileUpload}
                className="hidden"
                id="file-upload"
              />
              <label
                htmlFor="file-upload"
                className="mt-3 inline-block px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-xl text-xs font-medium cursor-pointer transition-colors border border-slate-700"
              >
                Browse File
              </label>
            </div>

            {/* Direct Textarea */}
            <div>
              <label className="block text-slate-300 text-xs font-medium mb-1.5">
                Or Paste URLs directly
              </label>
              <textarea
                rows="6"
                placeholder={`https://example1.com\nhttps://example2.com\n# or CSV: URL,Name,Priority\nhttps://example3.com,Core App,HIGH`}
                value={bulkContent}
                onChange={(e) => setBulkContent(e.target.value)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500/50 font-mono text-xs"
              />
            </div>

            {/* Import Parameters */}
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
              <div>
                <label className="block text-slate-300 text-xs font-medium mb-1.5">Format</label>
                <select
                  value={bulkFormat}
                  onChange={(e) => setBulkFormat(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 focus:outline-none focus:border-cyan-500/50 text-xs"
                >
                  <option value="AUTO">Auto Detect</option>
                  <option value="CSV">CSV Formatted</option>
                  <option value="TXT">Plain Text (1 per line)</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-300 text-xs font-medium mb-1.5">Default Category</label>
                <select
                  value={bulkCategory}
                  onChange={(e) => setBulkCategory(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 focus:outline-none focus:border-cyan-500/50 text-xs"
                >
                  <option value="Technology">Technology</option>
                  <option value="Financial">Financial / Banking</option>
                  <option value="SaaS">SaaS Platform</option>
                  <option value="E-Commerce">E-Commerce</option>
                  <option value="Infrastructure">Infrastructure</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-300 text-xs font-medium mb-1.5">Default Priority</label>
                <select
                  value={bulkPriority}
                  onChange={(e) => setBulkPriority(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 focus:outline-none focus:border-cyan-500/50 text-xs"
                >
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-300 text-xs font-medium mb-1.5">Default Tags</label>
                <input
                  type="text"
                  placeholder="e.g. batch-import"
                  value={bulkTags}
                  onChange={(e) => setBulkTags(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200 focus:outline-none focus:border-cyan-500/50 text-xs"
                />
              </div>
            </div>

            <div className="pt-1 flex items-center space-x-2">
              <input
                type="checkbox"
                id="bulk_probe"
                checked={bulkProbe}
                onChange={(e) => setBulkProbe(e.target.checked)}
                className="rounded border-slate-800 bg-slate-950 text-cyan-500 focus:ring-0"
              />
              <label htmlFor="bulk_probe" className="text-slate-300 text-xs cursor-pointer">
                Probe website title and detectable technologies during import (safe non-destructive request)
              </label>
            </div>
          </div>

          <div className="flex items-center justify-end space-x-3">
            <SecondaryAction
              label="Cancel"
              to="/targets"
            />
            <PrimaryAction
              label="Import Targets"
              icon={FileText}
              type="submit"
              loading={bulkLoading}
              disabled={!bulkContent.trim()}
            />
          </div>

          {/* Bulk Import Report */}
          {bulkReport && (
            <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-6 space-y-4 shadow-sm">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <span className="font-semibold text-slate-200 text-sm">Import Processing Summary</span>
                <span className="text-cyan-400 text-xs font-mono">{bulkReport.total_submitted} targets processed</span>
              </div>

              <div className="grid grid-cols-3 gap-3 text-center">
                <div className="p-3 bg-emerald-950/30 border border-emerald-800/40 rounded-xl">
                  <div className="text-lg font-bold text-emerald-400">{bulkReport.created_count}</div>
                  <div className="text-[10px] text-emerald-400 uppercase font-mono">Targets Created</div>
                </div>
                <div className="p-3 bg-amber-950/30 border border-amber-800/40 rounded-xl">
                  <div className="text-lg font-bold text-amber-400">{bulkReport.skipped_duplicate_count}</div>
                  <div className="text-[10px] text-amber-400 uppercase font-mono">Skipped Duplicates</div>
                </div>
                <div className="p-3 bg-rose-950/30 border border-rose-800/40 rounded-xl">
                  <div className="text-lg font-bold text-rose-400">{bulkReport.failed_count}</div>
                  <div className="text-[10px] text-rose-400 uppercase font-mono">Failed / Blocked</div>
                </div>
              </div>

              <div className="flex justify-end pt-2">
                <PrimaryAction
                  label="View in Target Explorer"
                  to="/targets"
                />
              </div>
            </div>
          )}
        </form>
      )}
    </div>
  );
}
