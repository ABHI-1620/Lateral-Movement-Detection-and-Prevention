import React, { useState, useEffect } from 'react';

const AuthEventsFeed = ({ hostsMap = {} }) => {
    const [events, setEvents] = useState([]);
    const [currentPage, setCurrentPage] = useState(1);
    const itemsPerPage = 5;

    useEffect(() => {
        fetchAuthEvents();
        const interval = setInterval(fetchAuthEvents, 5000);
        return () => clearInterval(interval);
    }, []);

    const fetchAuthEvents = async () => {
        const isDev = window.location.hostname === 'localhost';
        const baseUrl = isDev ? 'http://localhost:8001' : '';
        try {
            const response = await fetch(`${baseUrl}/api/v1/events/auth?limit=500`);
            const data = await response.json();
            setEvents(data.events || []);
        } catch (error) {
            console.error('Error fetching auth events:', error);
        }
    };

    const getEventIdBadge = (eventId) => {
        const badges = {
            4624: { color: 'bg-green-600', label: 'Event 4624' },
            4625: { color: 'bg-red-600', label: 'Event 4625' },
            4648: { color: 'bg-yellow-600', label: 'Event 4648' },
            4672: { color: 'bg-purple-600', label: 'Event 4672' },
            1001: { color: 'bg-indigo-600', label: 'SUDO' }
        };
        const badge = badges[eventId] || { color: 'bg-blue-600', label: `Event ${eventId || 'N/A'}` };
        return <span className={`px-2 py-1 text-xs font-semibold rounded ${badge.color} text-white`}>{badge.label}</span>;
    };

    const getEventTypeDescription = (eventId) => {
        const descriptions = {
            4624: 'Successful Logon',
            4625: 'Failed Logon',
            4648: 'Logon with Explicit Credentials',
            4672: 'Special Privileges Assigned',
            1001: 'Sudo Execution'
        };
        return descriptions[eventId] || 'Authentication Event';
    };

    const getLogonTypeLabel = (logonType) => {
        const types = {
            '2': 'Interactive',
            '3': 'Network',
            '10': 'RDP',
            '5': 'Service'
        };
        return types[logonType] || logonType || 'N/A';
    };

    const deduplicateEvents = (events) => {
        const deduplicated = [];
        const seen = new Map();

        events.forEach(event => {
            const userName = event.target_user_name || event.user || 'Unknown';
            const key = `${event.event_id}-${userName}-${event.agent_id}`;

            if (seen.has(key)) {
                const existing = seen.get(key);
                existing.count++;
                if (new Date(event.timestamp) > new Date(existing.latestTime)) {
                    existing.latestTime = event.timestamp;
                }
            } else {
                const deduplicatedEvent = { ...event, count: 1, latestTime: event.timestamp };
                seen.set(key, deduplicatedEvent);
                deduplicated.push(deduplicatedEvent);
            }
        });
        return deduplicated;
    };

    const finalEvents = deduplicateEvents(events);

    // Pagination logic
    const indexOfLastItem = currentPage * itemsPerPage;
    const indexOfFirstItem = indexOfLastItem - itemsPerPage;
    const currentEvents = finalEvents.slice(indexOfFirstItem, indexOfLastItem);
    const totalPages = Math.ceil(finalEvents.length / itemsPerPage);

    const getPageNumbers = () => {
        const pages = [];
        const maxVisible = 5;
        
        if (totalPages <= maxVisible + 2) {
            for (let i = 1; i <= totalPages; i++) pages.push(i);
        } else {
            pages.push(1);
            if (currentPage > 3) pages.push('...');
            
            let start = Math.max(2, currentPage - 1);
            let end = Math.min(totalPages - 1, currentPage + 1);
            
            if (currentPage <= 3) end = 4;
            if (currentPage >= totalPages - 2) start = totalPages - 3;
            
            for (let i = start; i <= end; i++) pages.push(i);
            
            if (currentPage < totalPages - 2) pages.push('...');
            pages.push(totalPages);
        }
        return pages;
    };

    const handleExportCSV = () => {
        const rows = [
            ['Timestamp', 'Event ID', 'Domain', 'User', 'IP Address', 'Logon Type', 'Auth Package'],
            ...finalEvents.map(e => [
                new Date(String(e.timestamp).endsWith('Z') ? e.timestamp : e.timestamp + 'Z').toISOString(),
                e.event_id || '',
                e.target_domain_name || '',
                e.target_user_name || '',
                e.ip_address || '',
                getLogonTypeLabel(e.logon_type),
                e.authentication_package || '',
            ])
        ];
        const csv = rows.map(r => r.join(',')).join('\n');
        const blob = new Blob([csv], { type: 'text/csv' });
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.setAttribute('hidden', '');
        a.setAttribute('href', url);
        a.setAttribute('download', `auth_events_${new Date().toISOString().split('T')[0]}.csv`);
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
    };

    return (
        <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800">
            <div className="flex justify-between items-center mb-4">
                <h2 className="text-xl font-bold text-white">🔐 Authentication Events</h2>
                <button
                    onClick={handleExportCSV}
                    className="flex items-center gap-2 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 text-sm font-medium rounded-lg transition"
                >
                    <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />
                    </svg>
                    Export
                </button>
            </div>

            {currentEvents.length === 0 ? (
                <p className="text-slate-400 text-center py-8">No authentication events</p>
            ) : (
                <div className="space-y-3">
                    {currentEvents.map((event) => (
                        <div key={event.id} className="bg-slate-800/50 rounded-lg p-3 border border-slate-700 hover:border-slate-600 transition">
                            <div className="flex items-start justify-between mb-2">
                                <div className="flex items-center gap-2">
                                    {getEventIdBadge(event.event_id)}
                                    <span className="text-sm font-medium text-white">
                                        {hostsMap[event.agent_id] || event.hostname || event.target_user_name || 'Unknown'}
                                    </span>
                                    {event.count > 1 && (
                                        <span className="px-2 py-0.5 text-xs font-semibold rounded-full bg-slate-700 text-slate-300">
                                            ×{event.count}
                                        </span>
                                    )}
                                </div>
                                <span className="text-xs text-slate-400">
                                    {new Date(String(event.latestTime || event.timestamp).endsWith('Z') ? event.latestTime || event.timestamp : event.latestTime || event.timestamp + 'Z').toLocaleString('en-IN', {
                                        month: 'short',
                                        day: 'numeric',
                                        hour: '2-digit',
                                        minute: '2-digit',
                                        second: '2-digit',
                                        hour12: true
                                    })}
                                </span>
                            </div>

                            <div className="mb-2 flex items-center gap-2">
                                <span className="text-xs text-slate-500">Type: </span>
                                <span className="text-xs text-slate-300">{getEventTypeDescription(event.event_id)}</span>
                                {event.connection_type && (
                                    <span className="px-2 py-0.5 text-xs font-semibold rounded bg-blue-600 text-white">
                                        {event.connection_type}
                                    </span>
                                )}
                            </div>

                            <div className="grid grid-cols-2 gap-2 text-xs">
                                {event.target_user_name && (
                                    <div>
                                        <span className="text-slate-500">User:</span>
                                        <span className="text-slate-300 ml-1">{event.target_user_name}</span>
                                    </div>
                                )}
                                {event.logon_type && (
                                    <div>
                                        <span className="text-slate-500">Logon Type:</span>
                                        <span className="text-slate-300 ml-1">{getLogonTypeLabel(event.logon_type)}</span>
                                    </div>
                                )}
                                {event.authentication_package && (
                                    <div>
                                        <span className="text-slate-500">Auth:</span>
                                        <span className="text-slate-300 ml-1">{event.authentication_package}</span>
                                    </div>
                                )}
                                {event.ip_address && event.ip_address !== 'N/A' && (
                                    <div>
                                        <span className="text-slate-500">Source IP:</span>
                                        <span className="text-slate-300 ml-1">{event.ip_address}</span>
                                    </div>
                                )}
                                {event.source_workstation && event.source_workstation !== 'N/A' && (
                                    <div>
                                        <span className="text-slate-500">Workstation:</span>
                                        <span className="text-slate-300 ml-1">{event.source_workstation}</span>
                                    </div>
                                )}
                                {event.command && (
                                    <div className="col-span-2 mt-1">
                                        <span className="text-slate-500">Command:</span>
                                        <code className="text-indigo-300 ml-1 bg-slate-900/50 px-1 rounded truncate block mt-1">
                                            {event.command}
                                        </code>
                                    </div>
                                )}
                            </div>
                        </div>
                    ))}
                </div>
            )}

            {/* Professional Pagination UI */}
            {totalPages > 1 && (
                <div className="flex flex-col items-center gap-3 mt-6 pt-4 border-t border-slate-800">
                    <span className="text-xs text-slate-500 font-medium tracking-wide">
                        Showing {indexOfFirstItem + 1}–{Math.min(indexOfLastItem, finalEvents.length)} of {finalEvents.length}
                    </span>
                    <div className="flex items-center gap-1">
                        <button
                            onClick={() => setCurrentPage(p => Math.max(1, p - 1))}
                            disabled={currentPage === 1}
                            className="p-2 rounded-lg bg-slate-800/50 text-slate-400 hover:text-white disabled:opacity-30 disabled:hover:text-slate-400 transition-colors"
                            title="Previous Page"
                        >
                            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 19l-7-7 7-7" />
                            </svg>
                        </button>
                        
                        <div className="flex items-center gap-1">
                            {getPageNumbers().map((p, i) => (
                                p === '...' ? (
                                    <span key={`dots-${i}`} className="px-2 text-slate-600 text-sm">...</span>
                                ) : (
                                    <button
                                        key={p}
                                        onClick={() => setCurrentPage(p)}
                                        className={`w-9 h-9 rounded-lg text-sm font-bold transition-all ${
                                            currentPage === p 
                                                ? 'bg-blue-600 text-white shadow-lg shadow-blue-900/20' 
                                                : 'bg-slate-800/50 text-slate-400 hover:bg-slate-700/50 hover:text-slate-200'
                                        }`}
                                    >
                                        {p}
                                    </button>
                                )
                            ))}
                        </div>

                        <button
                            onClick={() => setCurrentPage(p => Math.min(totalPages, p + 1))}
                            disabled={currentPage === totalPages}
                            className="p-2 rounded-lg bg-slate-800/50 text-slate-400 hover:text-white disabled:opacity-30 disabled:hover:text-slate-400 transition-colors"
                            title="Next Page"
                        >
                            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 5l7 7-7 7" />
                            </svg>
                        </button>
                    </div>
                </div>
            )}
        </div>
    );
};

export default AuthEventsFeed;
