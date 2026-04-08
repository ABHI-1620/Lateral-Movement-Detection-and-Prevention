import React, { useState, useEffect } from 'react';
import { Server, Activity, ShieldAlert } from 'lucide-react';

const SEVERITY_STYLES = {
    critical: 'bg-red-900/50 text-red-300 border-red-700',
    high: 'bg-orange-900/50 text-orange-300 border-orange-700',
    medium: 'bg-yellow-900/50 text-yellow-300 border-yellow-700',
    low: 'bg-blue-900/50 text-blue-300 border-blue-700',
};

const HostDetailsPanel = ({ agentId }) => {
    const [hostDetails, setHostDetails] = useState(null);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        // Reset immediately so the previous node's data doesn't flash while loading
        setHostDetails(null);
        setLoading(true);
        fetchHostDetails();
        const interval = setInterval(fetchHostDetails, 5000);
        return () => clearInterval(interval);
    }, [agentId]);

    const fetchHostDetails = async () => {
        if (!agentId) {
            setLoading(false);
            return;
        }
        try {
            const response = await fetch(`http://localhost:8001/api/v1/hosts/${agentId}`);
            if (!response.ok) {
                // 404 = external/attacker node with no registered agent
                setHostDetails(null);
                setLoading(false);
                return;
            }
            const data = await response.json();
            setHostDetails(data);
            setLoading(false);
        } catch (error) {
            console.error('Error fetching host details:', error);
            setHostDetails(null);
            setLoading(false);
        }
    };

    // Detect if selected node is an external/attacker IP (raw IP, no agent)
    const isExternalNode = agentId && /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(agentId);
    const isExternalLabel = agentId && agentId.toLowerCase() === 'external';

    if (loading) {
        return (
            <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800">
                <h2 className="text-xl font-bold text-white mb-4 flex items-center gap-2">
                    <Server className="w-5 h-5" /> Host Details
                </h2>
                <p className="text-slate-400 text-center py-8">Loading...</p>
            </div>
        );
    }

    if (!agentId) {
        return (
            <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800">
                <h2 className="text-xl font-bold text-white mb-4 flex items-center gap-2">
                    <Server className="w-5 h-5" /> Host Details
                </h2>
                <p className="text-slate-400 text-center py-8">Click a node in the graph to view details</p>
            </div>
        );
    }

    // External attacker node — no agent installed, show attacker info
    if (!hostDetails) {
        return (
            <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800">
                <h2 className="text-xl font-bold text-white mb-4 flex items-center gap-2">
                    <Server className="w-5 h-5" /> Host Details
                </h2>
                <div className="rounded-lg bg-purple-900/30 border border-purple-700/50 p-4 space-y-2">
                    <div className="flex items-center gap-2 text-purple-300 font-semibold text-sm">
                        <ShieldAlert className="w-4 h-4" />
                        External / Attacker Node
                    </div>
                    <div className="text-xs text-slate-400">
                        <div className="mb-1"><span className="text-slate-500">Node ID:</span> <span className="text-white font-mono">{agentId}</span></div>
                        <div className="mb-1"><span className="text-slate-500">Agent:</span> <span className="text-red-400">Not registered</span></div>
                        <p className="mt-3 text-slate-500 leading-relaxed">
                            This node represents an <strong className="text-purple-300">external IP or attacker machine</strong> that
                            has no XDR agent installed. It appears in the graph because it
                            initiated authentication attempts against monitored hosts.
                        </p>
                    </div>
                </div>
            </div>
        );
    }

    const vulns = Array.isArray(hostDetails.vulnerabilities) ? hostDetails.vulnerabilities : [];
    const criticalCount = vulns.filter(v => v.severity === 'critical').length;

    return (
        <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800 space-y-4">
            <h2 className="text-xl font-bold text-white flex items-center gap-2">
                <Server className="w-5 h-5" /> Host Details
            </h2>

            {/* Host Info */}
            <div className="space-y-3">
                <div className="flex items-center gap-2">
                    <Activity className={`w-4 h-4 ${hostDetails.status === 'online' ? 'text-green-500' : 'text-red-500'}`} />
                    <span className={`text-sm font-semibold ${hostDetails.status === 'online' ? 'text-green-400' : 'text-red-400'}`}>
                        {hostDetails.status === 'online' ? 'Online' : 'Offline'}
                    </span>
                </div>
                {[
                    { label: 'Hostname', value: hostDetails.hostname },
                    { label: 'IP Address', value: hostDetails.ip_address },
                    { label: 'OS Version', value: hostDetails.os_version },
                    { label: 'Agent Version', value: hostDetails.agent_version },
                ].map(({ label, value }) => (
                    <div key={label}>
                        <div className="text-xs text-slate-500 mb-1">{label}</div>
                        <div className="text-sm text-white font-medium">{value || 'Unknown'}</div>
                    </div>
                ))}
                {hostDetails.last_seen && (
                    <div>
                        <div className="text-xs text-slate-500 mb-1">Last Seen</div>
                        <div className="text-sm text-slate-300">{new Date(String(hostDetails.last_seen).endsWith('Z') ? hostDetails.last_seen : hostDetails.last_seen + 'Z').toLocaleString()}</div>
                    </div>
                )}
            </div>

            {/* CVE Vulnerabilities */}
            <div className="pt-3 border-t border-slate-700/50">
                <div className="flex items-center justify-between mb-2">
                    <h3 className="text-sm font-semibold text-white flex items-center gap-1.5">
                        <ShieldAlert className="w-4 h-4 text-orange-400" />
                        Vulnerabilities (CVEs)
                    </h3>
                    {vulns.length > 0 && (
                        <span className={`text-xs font-bold px-2 py-0.5 rounded-full border ${criticalCount > 0 ? 'bg-red-900/60 text-red-300 border-red-700' : 'bg-orange-900/60 text-orange-300 border-orange-700'}`}>
                            {vulns.length} found
                        </span>
                    )}
                </div>

                {vulns.length === 0 ? (
                    <p className="text-xs text-slate-500 italic">No known CVEs detected on this host.</p>
                ) : (
                    <div className="space-y-2 pr-1">
                        {vulns.map((vuln, idx) => (
                            <div key={idx} className={`rounded-lg p-2 border text-xs ${SEVERITY_STYLES[vuln.severity] || SEVERITY_STYLES.low}`}>
                                <div className="flex items-center justify-between mb-0.5">
                                    <span className="font-bold tracking-wide">{vuln.cve_id}</span>
                                    <span className="font-mono font-semibold">CVSS {vuln.cvss}</span>
                                </div>
                                <div className="text-[10px] opacity-80 mb-1">{vuln.software}</div>
                                <div className="opacity-75 leading-tight mb-1.5">{vuln.description}</div>
                                {vuln.mitigation && (
                                    <div className="flex gap-1 items-start mt-1.5 pt-1.5 border-t border-current/20">
                                        <svg className="w-3 h-3 mt-0.5 shrink-0 text-green-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
                                        </svg>
                                        <span className="text-green-300 leading-tight">{vuln.mitigation}</span>
                                    </div>
                                )}
                            </div>
                        ))}
                    </div>
                )}
            </div>

            {/* Isolate Host */}
            <div className="pt-3 border-t border-slate-700/50">
                <button
                    onClick={async () => {
                        if (window.confirm("WARNING: Are you sure you want to isolate this host? This will block SMB and RDP traffic instantly.")) {
                            try {
                                const res = await fetch(`http://localhost:8001/api/v1/commands/isolate/${agentId}`, { method: 'POST' });
                                const data = await res.json();
                                alert(data.message || 'Command queued successfully');
                            } catch (err) {
                                alert('Failed to send isolation command: ' + err.message);
                            }
                        }
                    }}
                    className="w-full flex justify-center items-center gap-2 px-4 py-2 bg-red-600/20 hover:bg-red-600 text-red-500 hover:text-white rounded-lg text-sm font-semibold transition border border-red-500/30"
                >
                    <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
                    </svg>
                    ISOLATE HOST
                </button>
                <p className="text-[10px] text-slate-500 text-center mt-2 leading-tight">
                    Executes OS-level firewall rules to drop SMB/RDP traffic and contain lateral movement.
                </p>
            </div>
        </div>
    );
};

export default HostDetailsPanel;
