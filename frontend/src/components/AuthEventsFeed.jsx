import React, { useState, useEffect } from 'react';

const AuthEventsFeed = () => {
    const [events, setEvents] = useState([]);
    const [hosts, setHosts] = useState({});
    const [currentPage, setCurrentPage] = useState(1);
    const itemsPerPage = 10;

    useEffect(() => {
        fetchAuthEvents();
        fetchHosts();
        const interval = setInterval(() => {
            fetchAuthEvents();
            fetchHosts();
        }, 5000); // Real-time: refresh every 5s
        return () => clearInterval(interval);
    }, []);

    const fetchAuthEvents = async () => {
        try {
            const response = await fetch('http://localhost:8001/api/v1/events/auth?limit=50');
            const data = await response.json();
            setEvents(data.events || []);
        } catch (error) {
            console.error('Error fetching auth events:', error);
        }
    };

    const fetchHosts = async () => {
        try {
            const response = await fetch('http://localhost:8001/api/v1/hosts');
            const data = await response.json();
            const hostsMap = {};
            (data.hosts || []).forEach(host => {
                hostsMap[host.agent_id] = host.hostname;
            });
            setHosts(hostsMap);
        } catch (error) {
            console.error('Error fetching hosts:', error);
        }
    };

    const getEventIdBadge = (eventId) => {
        const badges = {
            4624: { color: 'bg-green-600', label: 'Event 4624' },
            4625: { color: 'bg-red-600', label: 'Event 4625' },
            4648: { color: 'bg-yellow-600', label: 'Event 4648' },
            4672: { color: 'bg-purple-600', label: 'Event 4672' }
        };
        const badge = badges[eventId] || { color: 'bg-blue-600', label: `Event ${eventId || 'N/A'}` };
        return <span className={`px-2 py-1 text-xs font-semibold rounded ${badge.color} text-white`}>{badge.label}</span>;
    };

    const getEventTypeDescription = (eventId) => {
        const descriptions = {
            4624: 'Successful Logon',
            4625: 'Failed Logon',
            4648: 'Logon with Explicit Credentials',
            4672: 'Special Privileges Assigned'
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

    // Deduplicate similar events within 1 minute window
    const deduplicateEvents = (events) => {
        const deduplicated = [];
        const seen = new Map();

        events.forEach(event => {
            // Create a key based on event_id, user, and rounded timestamp (1 minute buckets)
            const timestamp = new Date(event.timestamp);
            const minuteBucket = Math.floor(timestamp.getTime() / 60000); // 1 minute buckets
            const key = `${event.event_id}-${event.target_user_name}-${minuteBucket}`;

            if (seen.has(key)) {
                // Increment count for duplicate events
                seen.get(key).count++;
                seen.get(key).latestTime = event.timestamp;
            } else {
                // First occurrence of this event type
                const deduplicatedEvent = { ...event, count: 1, latestTime: event.timestamp };
                seen.set(key, deduplicatedEvent);
                deduplicated.push(deduplicatedEvent);
            }
        });

        return deduplicated;
    };

    // Apply deduplication
    const deduplicatedEvents = deduplicateEvents(events);

    // Pagination
    const indexOfLastItem = currentPage * itemsPerPage;
    const indexOfFirstItem = indexOfLastItem - itemsPerPage;
    const currentEvents = deduplicatedEvents.slice(indexOfFirstItem, indexOfLastItem);
    const totalPages = Math.ceil(deduplicatedEvents.length / itemsPerPage);

    return (
        <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800">
            <h2 className="text-xl font-bold text-white mb-4">🔐 Authentication Events</h2>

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
                                        {hosts[event.agent_id] || event.target_user_name || 'Unknown'}
                                    </span>
                                    {event.count > 1 && (
                                        <span className="px-2 py-0.5 text-xs font-semibold rounded-full bg-slate-700 text-slate-300">
                                            ×{event.count}
                                        </span>
                                    )}
                                </div>
                                <span className="text-xs text-slate-400">
                                    {new Date(event.latestTime || event.timestamp).toLocaleString('en-IN', {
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
                                {event.failure_reason && (
                                    <div className="col-span-2">
                                        <span className="text-slate-500">Reason:</span>
                                        <span className="text-red-400 ml-1">{event.failure_reason}</span>
                                    </div>
                                )}
                            </div>
                        </div>
                    ))}
                </div>
            )}

            {/* Pagination */}
            {totalPages > 1 && (
                <div className="flex items-center justify-center gap-2 mt-4 pt-4 border-t border-slate-700">
                    <button
                        onClick={() => setCurrentPage(p => Math.max(1, p - 1))}
                        disabled={currentPage === 1}
                        className="px-3 py-1 rounded bg-slate-700 text-white disabled:opacity-50 disabled:cursor-not-allowed hover:bg-slate-600"
                    >
                        ← Prev
                    </button>
                    <span className="text-sm text-slate-400">
                        Page {currentPage} of {totalPages}
                    </span>
                    <button
                        onClick={() => setCurrentPage(p => Math.min(totalPages, p + 1))}
                        disabled={currentPage === totalPages}
                        className="px-3 py-1 rounded bg-slate-700 text-white disabled:opacity-50 disabled:cursor-not-allowed hover:bg-slate-600"
                    >
                        Next →
                    </button>
                </div>
            )}
        </div>
    );
};

export default AuthEventsFeed;
