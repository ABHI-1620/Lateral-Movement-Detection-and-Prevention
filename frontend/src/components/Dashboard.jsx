import React, { useState, useEffect, useCallback } from 'react';
import AlertFeed from './AlertFeed';
import AttackGraph from './AttackGraph';
import HostDetailsPanel from './HostDetailsPanel';
import AuthEventsFeed from './AuthEventsFeed';
import NetworkConnectionsTable from './NetworkConnectionsTable';
import AgentListWithDetails from './AgentListWithDetails';
import VulnerabilityDashboard from './VulnerabilityDashboard';
import AlertHeatmap from './AlertHeatmap';
import MLInsightCard from './MLInsightCard';
import { Activity, Server, Shield, RefreshCw, Trash2, Wifi, WifiOff, Settings as SettingsIcon, X, ShieldAlert, BarChart2, GitFork } from 'lucide-react';
import axios from 'axios';

const API_URL = "http://localhost:8001/api/v1";

const Dashboard = () => {
    const [alerts, setAlerts] = useState([]);
    const [stats, setStats] = useState({ agents: 0, critical: 0 });
    const [lastUpdate, setLastUpdate] = useState(Date.now());
    const [hosts, setHosts] = useState([]);
    const [hostsMap, setHostsMap] = useState({});
    const [backendOnline, setBackendOnline] = useState(null);
    const [resetting, setResetting] = useState(false);
    const [selectedAgentId, setSelectedAgentId] = useState(null);
    const [hostDetails, setHostDetails] = useState(null);
    const [activeView, setActiveView] = useState('detection'); // 'detection' | 'threat-intel' | 'attack-graph'
    const [graphSelectedNode, setGraphSelectedNode] = useState(null);

    useEffect(() => {
        // Initial fetch
        fetchData();

        // WebSocket Connection
        const ws = new WebSocket("ws://localhost:8001/api/v1/ws");

        ws.onopen = () => {
            console.log("Connected to WebSocket");
        };

        ws.onmessage = (event) => {
            const message = JSON.parse(event.data);
            if (message.type === "ALERT") {
                // Instantly refresh all data when a new alert hits
                fetchData();
            }
        };

        ws.onclose = () => console.log("WebSocket Disconnected");

        // Poll for stats refresh every 5 seconds for real-time updates
        const interval = setInterval(fetchData, 5000);

        return () => {
            ws.close();
            clearInterval(interval);
        };
    }, []);

    const [savingSettings, setSavingSettings] = useState(false); // remove fetchSettings later if totally unused

    useEffect(() => {
        if (selectedAgentId) {
            fetchHostDetails();
        }
    }, [selectedAgentId]);

    const fetchHostDetails = async () => {
        if (!selectedAgentId) return;

        try {
            const response = await axios.get(`${API_URL}/hosts/${selectedAgentId}`);
            setHostDetails(response.data);
        } catch (error) {
            console.error('Error fetching host details:', error);
        }
    };
    const fetchData = async () => {
        try {
            // Unify Backend host discovery (using same logic as components)
            const isDev = window.location.hostname === 'localhost';
            const base = isDev ? API_URL : '/api/v1';

            // 1. Fetch Stats from the "TOTAL" database (stops flickering)
            const statsRes = await axios.get(`${base}/stats`);
            const totalStats = statsRes.data;

            // 2. Fetch Latest Alerts (Increased to 250 for presentation)
            const alertRes = await axios.get(`${base}/alerts?limit=250`);
            const alertData = alertRes.data;
            setAlerts(alertData);

            // 3. Fetch Active Hosts
            const hostRes = await axios.get(`${base}/hosts`);
            const hostsData = hostRes.data.hosts || hostRes.data || [];
            setHosts(hostsData);
            
            // Generate a map for child components
            const newMap = {};
            hostsData.forEach(h => {
                newMap[h.id] = h.hostname;
                newMap[h.hostname] = h.hostname;
            });
            setHostsMap(newMap);

            setStats({
                agents: totalStats.active_hosts,
                critical: totalStats.critical_alerts
            });

            setBackendOnline(true);

            if (hostsData.length > 0 && !selectedAgentId) {
                setSelectedAgentId(hostsData[0].id);
            }
            setLastUpdate(Date.now());
        } catch (e) {
            console.error("Fetch error", e);
            setBackendOnline(false);
        }
    };

    const handleReset = useCallback(async () => {
        if (!window.confirm('Reset the database? This will permanently delete ALL alerts, events, and host records.')) return;
        setResetting(true);
        try {
            await axios.delete(`${API_URL}/reset`);
            alert('Database reset successfully. The dashboard will now reload.');
            window.location.reload(); // Force hard refresh of all components
        } catch (err) {
            alert(`Reset failed: ${err.message}`);
            setResetting(false);
        }
    }, []);

    return (
        <div className="min-h-screen bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950 p-6 relative">

            {/* Header */}
            <div className="mb-6 flex items-start justify-between flex-wrap gap-4">
                <div>
                    <h1 className="text-3xl font-bold text-white mb-1">Lateral Movement Detection</h1>
                    <div className="flex items-center gap-2">
                        {backendOnline === null ? (
                            <span className="text-slate-500 text-sm">Connecting…</span>
                        ) : backendOnline ? (
                            <span className="flex items-center gap-1 text-green-400 text-sm">
                                <Wifi size={14} /> Backend online
                            </span>
                        ) : (
                            <span className="flex items-center gap-1 text-red-400 text-sm">
                                <WifiOff size={14} /> Backend offline
                            </span>
                        )}
                        <span className="text-slate-600 text-sm">•</span>
                        <span className="text-slate-400 text-sm">Graph Correlation Engine v1.0</span>
                    </div>
                </div>
                {/* Quick Actions */}
                <div className="flex items-center gap-2">
                    <button
                        onClick={handleReset}
                        disabled={resetting}
                        className="flex items-center gap-1.5 px-3 py-1.5 text-sm rounded-lg bg-red-900/40 hover:bg-red-800/60 text-red-300 border border-red-800 transition-colors disabled:opacity-50"
                    >
                        <Trash2 size={14} /> {resetting ? 'Resetting…' : 'Reset DB'}
                    </button>
                </div>
            </div>

            {/* Tab Bar */}
            <div className="flex gap-1 mb-6 bg-slate-900/60 border border-slate-800 rounded-xl p-1 w-fit">
                <button
                    onClick={() => setActiveView('detection')}
                    className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-all ${
                        activeView === 'detection'
                            ? 'bg-slate-700 text-white shadow'
                            : 'text-slate-400 hover:text-slate-200'
                    }`}
                >
                    <BarChart2 size={15} /> Detection
                </button>
                <button
                    onClick={() => { setActiveView('attack-graph'); setGraphSelectedNode(null); }}
                    className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-all ${
                        activeView === 'attack-graph'
                            ? 'bg-blue-800/80 text-blue-200 shadow'
                            : 'text-slate-400 hover:text-slate-200'
                    }`}
                >
                    <GitFork size={15} /> Attack Graph
                </button>
                <button
                    onClick={() => setActiveView('threat-intel')}
                    className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-all ${
                        activeView === 'threat-intel'
                            ? 'bg-purple-800/80 text-purple-200 shadow'
                            : 'text-slate-400 hover:text-slate-200'
                    }`}
                >
                    <ShieldAlert size={15} /> Threat Intel
                </button>
            </div>

            {/* ── DETECTION VIEW ────────────────────────────────────────────── */}
            {activeView === 'detection' && (
                <>
                    {/* Top Stats Row */}
                    <div className="grid grid-cols-2 gap-4 mb-6">
                        <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800 flex items-center gap-4">
                            <div className="p-3 bg-red-600/20 rounded-lg">
                                <Shield className="w-6 h-6 text-red-400" />
                            </div>
                            <div>
                                <p className="text-slate-400 text-sm">Critical Alerts</p>
                                <p className="text-2xl font-bold text-white">{stats.critical}</p>
                            </div>
                        </div>

                        <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800 flex items-center gap-4">
                            <div className="p-3 bg-blue-600/20 rounded-lg">
                                <Server className="w-6 h-6 text-blue-400" />
                            </div>
                            <div>
                                <p className="text-slate-400 text-sm">Active Agents</p>
                                <p className="text-2xl font-bold text-white">{stats.agents}</p>
                            </div>
                        </div>
                    </div>

                    {/* Agent List with Details */}
                    <div className="mb-6">
                        <AgentListWithDetails agents={hosts} loading={resetting} />
                    </div>

                    {/* Telemetry Row */}
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
                        <AuthEventsFeed hostsMap={hostsMap} />
                        <NetworkConnectionsTable />
                    </div>

                    {/* Alerts Row */}
                    <div className="grid grid-cols-1 gap-6">
                        <AlertFeed alerts={alerts} />
                    </div>
                </>
            )}

            {/* ── ATTACK GRAPH VIEW ─────────────────────────────────────────── */}
            {activeView === 'attack-graph' && (
                <div
                    className="flex flex-col lg:flex-row gap-4"
                    style={{ height: 'calc(100vh - 196px)', minHeight: '520px' }}
                >
                    {/* Graph Canvas — fills all remaining space */}
                    <div className="flex-1 min-h-0 min-w-0 bg-slate-900/50 rounded-xl border border-slate-800 flex flex-col overflow-hidden">
                        <div className="px-4 py-2.5 border-b border-slate-800 flex items-center gap-2 bg-slate-900 shrink-0">
                            <GitFork size={15} className="text-blue-400" />
                            <h2 className="text-sm font-bold text-white">Lateral Movement Attack Graph</h2>
                            <span className="text-xs text-slate-500 ml-auto hidden sm:block">
                                {graphSelectedNode ? '← Node selected' : 'Click a node to inspect →'}
                            </span>
                        </div>
                        {/* min-h-0 is critical: lets the flex child shrink below content height */}
                        <div className="flex-1 min-h-0 relative">
                            <AttackGraph updateTrigger={lastUpdate} onNodeSelect={setGraphSelectedNode} />
                        </div>
                    </div>

                    {/* Host Details Panel — fixed width on desktop, full-width strip on mobile when node selected */}
                    <div className={`
                        shrink-0 bg-slate-900/50 rounded-xl border border-slate-800 flex flex-col
                        lg:w-[400px] xl:w-[440px]
                        ${graphSelectedNode
                            ? 'h-72 lg:h-full overflow-y-auto'
                            : 'hidden lg:flex lg:h-full overflow-y-auto'
                        }
                    `}>
                        <div className="px-4 py-2.5 border-b border-slate-800 bg-slate-900 shrink-0">
                            <h2 className="text-sm font-bold text-white flex items-center gap-2">
                                <Server size={14} className="text-slate-400" />
                                {graphSelectedNode ? 'Node Details' : 'Select a Node'}
                                {graphSelectedNode && (
                                    <button
                                        onClick={() => setGraphSelectedNode(null)}
                                        className="ml-auto text-slate-500 hover:text-white transition text-xs"
                                    >
                                        ✕ close
                                    </button>
                                )}
                            </h2>
                        </div>
                        <div className="flex-1 p-4 min-h-0 overflow-y-auto">
                            {graphSelectedNode ? (
                                <HostDetailsPanel agentId={graphSelectedNode} />
                            ) : (
                                <div className="flex flex-col items-center justify-center h-full text-center py-12">
                                    <GitFork size={36} className="text-slate-700 mb-3" />
                                    <p className="text-slate-500 text-sm leading-relaxed max-w-[200px]">
                                        Click any node to inspect host details, CVEs, and isolate the host.
                                    </p>
                                </div>
                            )}
                        </div>
                    </div>
                </div>
            )}

            {/* ── THREAT INTEL VIEW ─────────────────────────────────────────── */}
            {activeView === 'threat-intel' && (
                <div className="space-y-6">
                    {/* ML Anomaly + Heatmap side-by-side */}
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                        {/* Alert Heatmap */}
                        <AlertHeatmap />

                        {/* ML Anomaly Score */}
                        <MLInsightCard />
                    </div>

                    {/* CVE Vulnerability Dashboard */}
                    <div className="bg-slate-900/50 rounded-xl p-5 border border-slate-800">
                        <div className="flex items-center gap-2 mb-4">
                            <ShieldAlert className="w-5 h-5 text-orange-400" />
                            <h2 className="text-lg font-bold text-white">Vulnerability Exposure</h2>
                            <span className="text-xs text-slate-500 ml-2">CVE data from all connected hosts</span>
                        </div>
                        <VulnerabilityDashboard />
                    </div>
                </div>
            )}
        </div>
    );
};

export default Dashboard;
