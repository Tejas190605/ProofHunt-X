import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  Contact2,
  ShieldCheck,
  Mail,
  Lock,
  Globe,
  Plus,
  AlertCircle,
  Search,
  ExternalLink,
  CheckCircle2,
  RefreshCw,
  Trash2,
  Copy,
  Check,
  Send,
  Sparkles,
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
  Modal,
  ConfirmationModal,
} from '../components/common';

export function ContactIntelligencePage() {
  const [targets, setTargets] = useState([]);
  const [selectedTargetId, setSelectedTargetId] = useState('');
  const [contacts, setContacts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [discovering, setDiscovering] = useState(false);
  const [copiedId, setCopiedId] = useState(null);

  // Filters
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [verifiedFilter, setVerifiedFilter] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');

  // Add Contact Modal State
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [newContact, setNewContact] = useState({
    target_id: '',
    contact_type: 'SECURITY_TXT',
    destination: '',
    source_url: '',
    is_verified: true,
    verification_notes: 'Manually verified by security researcher.',
    pgp_key_url: '',
    is_primary: false,
    notes: '',
  });

  useEffect(() => {
    loadTargets();
  }, []);

  useEffect(() => {
    loadContacts();
  }, [selectedTargetId, typeFilter, verifiedFilter]);

  const loadTargets = async () => {
    try {
      const res = await api.getTargets({ page: 1, page_size: 100 });
      const items = res?.items || [];
      setTargets(items);
      if (items.length > 0 && !selectedTargetId) {
        setSelectedTargetId(items[0].id);
        setNewContact((prev) => ({ ...prev, target_id: items[0].id }));
      }
    } catch (err) {
      console.error('Failed to load targets:', err);
    }
  };

  const loadContacts = async () => {
    setLoading(true);
    try {
      const params = { page: 1, page_size: 100 };
      if (selectedTargetId) params.target_id = selectedTargetId;
      if (typeFilter !== 'ALL') params.contact_type = typeFilter;
      if (verifiedFilter !== 'ALL') params.is_verified = verifiedFilter === 'VERIFIED';
      if (searchQuery.trim()) params.search = searchQuery.trim();

      const res = await api.getContacts(params);
      setContacts(res?.items || []);
    } catch (err) {
      console.error('Failed to load contacts:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleDiscover = async () => {
    if (!selectedTargetId) return;
    setDiscovering(true);
    try {
      const res = await api.discoverContacts({
        target_id: selectedTargetId,
        probe_security_txt: true,
        probe_dns_security: true,
      });
      alert(`Contact discovery complete: Found ${res.contacts_found_count || 0} security channels.`);
      await loadContacts();
    } catch (err) {
      alert(`Contact discovery failed: ${err.message}`);
    } finally {
      setDiscovering(false);
    }
  };

  const handleCopy = (id, text) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleAddContact = async (e) => {
    e.preventDefault();
    try {
      await api.createContact(newContact);
      setIsModalOpen(false);
      await loadContacts();
    } catch (err) {
      alert(`Failed to add contact: ${err.message}`);
    }
  };

  if (loading && contacts.length === 0) {
    return <LoadingSpinner message="Querying security contact intelligence..." />;
  }

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <PageHeader
        title="Security Contacts & VDP Intelligence"
        subtitle="Catalog of verified security response email addresses, RFC 9116 security.txt endpoints, and PGP encryption keys."
        badge={`${contacts.length} Contacts`}
        breadcrumbs={[
          { label: 'Disclosures', href: '/submissions' },
          { label: 'Security Contacts' },
        ]}
        actions={
          <PrimaryAction
            label="Add Security Contact"
            icon={Plus}
            onClick={() => setIsModalOpen(true)}
            disabled={targets.length === 0}
          />
        }
      />

      {/* Disclosures Sub-Tabs */}
      <div className="flex border-b border-slate-800 space-x-1 text-xs font-medium">
        <Link
          to="/submissions"
          className="px-4 py-2.5 border-b-2 border-transparent text-slate-400 hover:text-slate-200 transition-colors"
        >
          Submissions Tracker
        </Link>
        <Link
          to="/contacts"
          className="px-4 py-2.5 border-b-2 border-cyan-400 text-cyan-300 font-semibold transition-colors"
        >
          Security Contacts
        </Link>
        <Link
          to="/engagements"
          className="px-4 py-2.5 border-b-2 border-transparent text-slate-400 hover:text-slate-200 transition-colors"
        >
          External Engagements
        </Link>
      </div>

      {/* Discovery Tool Card */}
      <div className="bg-slate-900/90 border border-slate-800/90 rounded-2xl p-5 shadow-sm space-y-3">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <h3 className="card-title flex items-center space-x-2">
              <Sparkles className="w-4 h-4 text-cyan-400" />
              <span>Probe Target for Security Contacts</span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Inspect `/.well-known/security.txt` and DNS TXT records for verified disclosure channels
            </p>
          </div>

          <div className="flex items-center space-x-2.5">
            <select
              value={selectedTargetId}
              onChange={(e) => setSelectedTargetId(e.target.value)}
              className="px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-xs text-slate-200 focus:outline-none focus:border-cyan-500/50"
            >
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.domain})
                </option>
              ))}
            </select>
            <PrimaryAction
              label="Probe Contacts"
              icon={Search}
              onClick={handleDiscover}
              loading={discovering}
              disabled={!selectedTargetId}
            />
          </div>
        </div>
      </div>

      {/* Contacts List */}
      {contacts.length === 0 ? (
        <EmptyState
          title="No security contacts cataloged"
          description="Click 'Probe Contacts' above to scan security.txt or add a contact manually."
          actionLabel="Add Security Contact"
          onAction={() => setIsModalOpen(true)}
          icon={Contact2}
        />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {contacts.map((c) => (
            <div
              key={c.id}
              className="p-5 bg-slate-900/90 border border-slate-800/90 rounded-2xl space-y-3 shadow-sm flex flex-col justify-between"
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="px-2 py-0.5 rounded font-mono text-[10px] font-semibold bg-slate-800 text-cyan-300 border border-slate-700">
                    {c.contact_type || 'SECURITY_TXT'}
                  </span>
                  <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/80 px-2 py-0.5 rounded border border-emerald-800/60">
                    {c.is_verified ? 'Verified Channel' : 'Unconfirmed'}
                  </span>
                </div>

                <div className="font-semibold text-slate-100 text-xs font-mono break-all">
                  {c.destination || c.email}
                </div>

                <p className="text-xs text-slate-400 line-clamp-2 leading-relaxed">
                  {c.verification_notes || 'RFC 9116 security.txt contact.'}
                </p>

                {c.pgp_key_url && (
                  <div className="text-[10px] text-slate-400 font-mono truncate">
                    PGP Key: {c.pgp_key_url}
                  </div>
                )}
              </div>

              <div className="pt-3 border-t border-slate-800/80 flex items-center justify-between text-xs">
                {c.destination?.includes('@') ? (
                  <a
                    href={`mailto:${c.destination}`}
                    className="inline-flex items-center space-x-1 text-cyan-400 hover:text-cyan-300 font-medium"
                  >
                    <Mail className="w-3.5 h-3.5" />
                    <span>Open Email Client</span>
                  </a>
                ) : (
                  <a
                    href={c.destination}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center space-x-1 text-cyan-400 hover:text-cyan-300 font-medium"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                    <span>Visit Portal</span>
                  </a>
                )}

                <button
                  type="button"
                  onClick={() => handleCopy(c.id, c.destination)}
                  className="p-1 text-slate-400 hover:text-slate-200 transition-colors"
                  title="Copy address"
                >
                  {copiedId === c.id ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Add Contact Modal */}
      <Modal
        isOpen={isModalOpen}
        onClose={() => setIsModalOpen(false)}
        title="Add Security Contact"
      >
        <form onSubmit={handleAddContact} className="space-y-4 text-xs font-sans">
          <div>
            <label className="block text-slate-300 mb-1 font-medium">Target Scope</label>
            <select
              value={newContact.target_id}
              onChange={(e) => setNewContact({ ...newContact, target_id: e.target.value })}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
            >
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.domain})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-slate-300 mb-1 font-medium">Contact Destination (Email or URL)</label>
            <input
              type="text"
              required
              placeholder="security@target.com or https://target.com/security"
              value={newContact.destination}
              onChange={(e) => setNewContact({ ...newContact, destination: e.target.value })}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
            />
          </div>

          <div>
            <label className="block text-slate-300 mb-1 font-medium">PGP Key URL (Optional)</label>
            <input
              type="text"
              placeholder="https://target.com/pgp-key.asc"
              value={newContact.pgp_key_url}
              onChange={(e) => setNewContact({ ...newContact, pgp_key_url: e.target.value })}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded-xl text-slate-200"
            />
          </div>

          <div className="flex justify-end space-x-3 pt-3 border-t border-slate-800">
            <SecondaryAction
              label="Cancel"
              onClick={() => setIsModalOpen(false)}
            />
            <PrimaryAction
              label="Save Contact"
              type="submit"
            />
          </div>
        </form>
      </Modal>
    </div>
  );
}
