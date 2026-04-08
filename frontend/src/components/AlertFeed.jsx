import React, { useState, useMemo, useCallback } from 'react';
import { AlertTriangle, ChevronLeft, ChevronRight, Search, Download, CheckCircle, X, Filter } from 'lucide-react';
import MitreBadge from './MitreBadge';

const SEVERITY_CONFIG = {
    critical: { label: 'Critical', color: 'border-red-500', badgeBg: 'bg-red-600', textColor: 'text-red-400', filterBg: 'bg-red-600' },
    high: { label: 'High', color: 'border-orange-500', badgeBg: 'bg-orange-600', textColor: 'text-orange-400', filterBg: 'bg-orange-600' },
    medium: { label: 'Medium', color: 'border-yellow-500', badgeBg: 'bg-yellow-600', textColor: 'text-yellow-400', filterBg: 'bg-yellow-600' },
    low: { label: 'Low', color: 'border-blue-500', badgeBg: 'bg-blue-600', textColor: 'text-blue-400', filterBg: 'bg-blue-600' },
};

const getSeverityConfig = (severity) =>
    SEVERITY_CONFIG[(severity || '').toLowerCase()] || SEVERITY_CONFIG.low;

const AlertFeed = ({ alerts }) => {
    const [currentPage, setCurrentPage] = useState(1);
    const [searchQuery, setSearchQuery] = useState('');
    const [severityFilter, setSeverityFilter] = useState('all');
    const [acknowledged, setAcknowledged] = useState(new Set()); // local ack state
    const itemsPerPage = 5;

    // Deduplicate alerts based on title and description within 5-minute window
    const deduplicatedAlerts = useMemo(() => {
        const deduplicated = [];
        const seen = new Map();

        alerts.forEach(alert => {
            const timestamp = new Date(String(alert.timestamp).endsWith('Z') ? alert.timestamp : alert.timestamp + 'Z');
            const fiveMinuteBucket = Math.floor(timestamp.getTime() / 300000);
            const key = `${alert.title}-${alert.description}-${fiveMinuteBucket}`;

            if (seen.has(key)) {
                const existing = seen.get(key);
                existing.count++;
                existing.latestTimestamp = alert.timestamp;
            } else {
                const deduplicatedAlert = { ...alert, count: 1, latestTimestamp: alert.timestamp };
                seen.set(key, deduplicatedAlert);
                deduplicated.push(deduplicatedAlert);
            }
        });

        return deduplicated;
    }, [alerts]);

    // Filter + search
    const filteredAlerts = useMemo(() => {
        return deduplicatedAlerts.filter(alert => {
            const matchesSeverity = severityFilter === 'all' || (alert.severity || '').toLowerCase() === severityFilter;
            const q = searchQuery.toLowerCase();
            const matchesSearch = !q || (alert.title || '').toLowerCase().includes(q) || (alert.description || '').toLowerCase().includes(q);
            return matchesSeverity && matchesSearch;
        });
    }, [deduplicatedAlerts, severityFilter, searchQuery]);

    // Pagination
    const totalPages = Math.max(1, Math.ceil(filteredAlerts.length / itemsPerPage));
    const safePage = Math.min(currentPage, totalPages);
    const startIndex = (safePage - 1) * itemsPerPage;
    const currentAlerts = filteredAlerts.slice(startIndex, startIndex + itemsPerPage);

    const handleSeverityFilter = (sev) => {
        setSeverityFilter(sev);
        setCurrentPage(1);
    };

    const handleSearch = (e) => {
        setSearchQuery(e.target.value);
        setCurrentPage(1);
    };

    const handleAcknowledge = useCallback(async (alert) => {
        // Optimistic local update
        setAcknowledged(prev => {
            const next = new Set(prev);
            next.add(alert.id);
            return next;
        });
        // Send to backend if we have an ID
        if (alert.id) {
            try {
                await fetch(`http://localhost:8001/api/v1/alerts/${alert.id}/acknowledge`, { method: 'POST' });
            } catch (err) {
                console.warn('Acknowledge request failed (non-critical):', err);
            }
        }
    }, []);

    const handleExportCSV = () => {
        const rows = [
            ['Timestamp', 'Severity', 'Title', 'Description', 'Agent ID', 'Count'],
            ...filteredAlerts.map(a => [
                new Date(String(a.latestTimestamp).endsWith('Z') ? a.latestTimestamp : a.latestTimestamp + 'Z').toISOString(),
                a.severity || '',
                a.title || '',
                (a.description || '').replace(/,/g, ';'),
                a.agent_id || '',
                a.count
            ])
        ];
        const csv = rows.map(r => r.join(',')).join('\n');
        const blob = new Blob([csv], { type: 'text/csv' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `alerts_${new Date().toISOString().slice(0, 10)}.csv`;
        a.click();
        URL.revokeObjectURL(url);
    };

    const clearSearch = () => { setSearchQuery(''); setCurrentPage(1); };

    // Severity counts for filter badges
    const severityCounts = useMemo(() => {
        const counts = { all: deduplicatedAlerts.length };
        deduplicatedAlerts.forEach(a => {
            const sev = (a.severity || 'low').toLowerCase();
            counts[sev] = (counts[sev] || 0) + 1;
        });
        return counts;
    }, [deduplicatedAlerts]);

    return (
        <div className="bg-slate-800 p-4 rounded-lg shadow-lg h-full flex flex-col">
            {/* Header */}
            <div className="flex items-center justify-between mb-3">
                <h2 className="text-xl font-bold flex items-center text-slate-100">
                    <AlertTriangle className="mr-2 text-yellow-500" /> Live Alerts
                </h2>
                <div className="flex items-center gap-2">
                    {deduplicatedAlerts.length !== alerts.length && (
                        <span className="text-xs text-slate-400">
                            {deduplicatedAlerts.length} unique ({alerts.length} total)
                        </span>
                    )}
                    <button
                        onClick={handleExportCSV}
                        title="Export filtered alerts as CSV"
                        className="flex items-center gap-1 px-2 py-1 text-xs rounded bg-slate-700 hover:bg-slate-600 text-slate-300 transition-colors"
                    >
                        <Download size={13} /> Export
                    </button>
                </div>
            </div>

            {/* Search bar */}
            <div className="relative mb-3">
                <Search size={14} className="absolute left-2.5 top-2.5 text-slate-400" />
                <input
                    type="text"
                    value={searchQuery}
                    onChange={handleSearch}
                    placeholder="Search alerts…"
                    className="w-full pl-8 pr-8 py-1.5 text-sm bg-slate-700 border border-slate-600 rounded text-slate-200 placeholder-slate-400 focus:outline-none focus:border-blue-500"
                />
                {searchQuery && (
                    <button onClick={clearSearch} className="absolute right-2 top-2 text-slate-400 hover:text-white">
                        <X size={14} />
                    </button>
                )}
            </div>

            {/* Severity filter */}
            <div className="flex items-center gap-1.5 mb-3 flex-wrap">
                <Filter size={13} className="text-slate-400" />
                {['all', 'critical', 'high', 'medium', 'low'].map(sev => {
                    const cfg = sev === 'all' ? null : getSeverityConfig(sev);
                    const count = severityCounts[sev] || 0;
                    const isActive = severityFilter === sev;
                    return (
                        <button
                            key={sev}
                            onClick={() => handleSeverityFilter(sev)}
                            className={`px-2 py-0.5 rounded text-xs font-medium transition-all ${isActive
                                    ? (cfg ? `${cfg.filterBg} text-white` : 'bg-slate-400 text-white')
                                    : 'bg-slate-700 text-slate-400 hover:bg-slate-600'
                                }`}
                        >
                            {sev === 'all' ? 'All' : cfg.label}
                            {count > 0 && <span className="ml-1 opacity-75">({count})</span>}
                        </button>
                    );
                })}
            </div>

            {/* Alerts list */}
            <div className="space-y-2.5 flex-1 overflow-y-auto min-h-0">
                {filteredAlerts.length === 0 ? (
                    <div className="text-slate-500 text-center py-8">
                        {searchQuery || severityFilter !== 'all' ? 'No alerts match your filter' : 'No active alerts'}
                    </div>
                ) : (
                    currentAlerts.map((alert, idx) => {
                        const cfg = getSeverityConfig(alert.severity);
                        const isAck = acknowledged.has(alert.id) || alert.acknowledged;
                        return (
                            <div
                                key={alert.id || (startIndex + idx)}
                                className={`bg-slate-700 p-3 rounded border-l-4 ${cfg.color} hover:bg-slate-600 transition-colors ${isAck ? 'opacity-50' : ''}`}
                            >
                                <div className="flex justify-between items-start">
                                    <div className="flex items-center gap-2 flex-1 min-w-0">
                                        <h3 className={`font-semibold truncate ${cfg.textColor}`}>{alert.title}</h3>
                                        {alert.count > 1 && (
                                            <span className={`shrink-0 px-1.5 py-0.5 text-xs font-bold rounded-full ${cfg.badgeBg} text-white`}>
                                                ×{alert.count}
                                            </span>
                                        )}
                                        {isAck && <span className="shrink-0 text-xs text-slate-400 italic">acknowledged</span>}
                                    </div>
                                    <div className="flex items-center gap-1 shrink-0 ml-2">
                                        <span className="text-xs text-slate-400">
                                            {new Date(String(alert.latestTimestamp).endsWith('Z') ? alert.latestTimestamp : alert.latestTimestamp + 'Z').toLocaleString()}
                                        </span>
                                        {!isAck && (
                                            <button
                                                onClick={() => handleAcknowledge(alert)}
                                                title="Acknowledge alert"
                                                className="ml-1 p-1 rounded hover:bg-slate-500 text-slate-400 hover:text-green-400 transition-colors"
                                            >
                                                <CheckCircle size={14} />
                                            </button>
                                        )}
                                    </div>
                                </div>
                                <p className="text-sm text-slate-300 mt-1">{alert.description}</p>
                                <div className="mt-2 flex gap-2 flex-wrap items-center">
                                    <span className={`text-xs px-2 py-0.5 rounded font-semibold uppercase ${cfg.badgeBg} text-white`}>
                                        {alert.severity || 'unknown'}
                                    </span>
                                    {alert.agent_id && (
                                        <span className="text-xs px-2 py-0.5 bg-slate-900 rounded text-blue-400 font-mono">
                                            Agent: {alert.agent_id.slice(0, 8)}…
                                        </span>
                                    )}
                                    {alert.mitre && <MitreBadge mitre={alert.mitre} />}
                                </div>
                            </div>
                        );
                    })
                )}
            </div>

            {/* Pagination */}
            {filteredAlerts.length > itemsPerPage && (
                <div className="mt-3 pt-3 border-t border-slate-700">
                    <div className="text-xs text-slate-400 mb-2 text-center">
                        Showing {startIndex + 1}–{Math.min(startIndex + itemsPerPage, filteredAlerts.length)} of {filteredAlerts.length}
                    </div>
                    <div className="flex items-center justify-center gap-1">
                        <button
                            onClick={() => setCurrentPage(p => Math.max(1, p - 1))}
                            disabled={safePage === 1}
                            className="p-1.5 rounded bg-slate-700 hover:bg-slate-600 disabled:opacity-30 disabled:cursor-not-allowed transition-colors"
                        >
                            <ChevronLeft size={15} />
                        </button>

                        {(() => {
                            const pages = [];
                            if (totalPages <= 5) {
                                for (let i = 1; i <= totalPages; i++) pages.push(i);
                            } else if (safePage <= 3) {
                                pages.push(1, 2, 3, 4, '...', totalPages);
                            } else if (safePage >= totalPages - 2) {
                                pages.push(1, '...', totalPages - 3, totalPages - 2, totalPages - 1, totalPages);
                            } else {
                                pages.push(1, '...', safePage - 1, safePage, safePage + 1, '...', totalPages);
                            }
                            return pages.map((page, i) =>
                                page === '...' ? (
                                    <span key={`e${i}`} className="px-1.5 text-slate-500 text-xs">…</span>
                                ) : (
                                    <button
                                        key={page}
                                        onClick={() => setCurrentPage(page)}
                                        className={`min-w-[28px] h-7 px-1.5 rounded text-xs font-medium transition-colors ${page === safePage ? 'bg-blue-600 text-white' : 'bg-slate-700 text-slate-300 hover:bg-slate-600'
                                            }`}
                                    >
                                        {page}
                                    </button>
                                )
                            );
                        })()}

                        <button
                            onClick={() => setCurrentPage(p => Math.min(totalPages, p + 1))}
                            disabled={safePage === totalPages}
                            className="p-1.5 rounded bg-slate-700 hover:bg-slate-600 disabled:opacity-30 disabled:cursor-not-allowed transition-colors"
                        >
                            <ChevronRight size={15} />
                        </button>
                    </div>
                </div>
            )}
        </div>
    );
};

export default AlertFeed;
