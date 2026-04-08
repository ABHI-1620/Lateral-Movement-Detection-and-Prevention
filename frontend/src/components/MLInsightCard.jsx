import React, { useState, useEffect, useRef } from 'react';
import { Brain, RefreshCw, AlertTriangle, CheckCircle, Zap, Database, Clock, Activity, Trash2 } from 'lucide-react';

const getApiUrl = () => {
    const isDev = window.location.hostname === 'localhost';
    return isDev ? 'http://localhost:8001/api/v1' : '/api/v1';
};
const API_URL = getApiUrl();

// ── Colour ramp: normal (green) → suspicious (yellow) → anomalous (red) ──
function scoreToColor(score) {
    // IsolationForest: 0 = very normal, -1 = very anomalous
    const t = Math.max(0, Math.min(1, (-score) / 0.5)); // normalise to [0,1]
    if (t < 0.4) return { stroke: '#22c55e', glow: '#16a34a', label: 'Normal',      bg: 'from-green-900/30 to-transparent' };
    if (t < 0.7) return { stroke: '#f59e0b', glow: '#d97706', label: 'Suspicious',  bg: 'from-yellow-900/30 to-transparent' };
    return           { stroke: '#ef4444', glow: '#dc2626', label: 'Anomalous',    bg: 'from-red-900/30 to-transparent' };
}

// ── SVG arc gauge ─────────────────────────────────────────────────────────
function AnomalyGauge({ score }) {
    const R = 54;
    const cx = 70, cy = 70;
    const startAngle = -210;
    const totalDeg   = 240;

    // Normalise score: 0 = best, 1 = worst
    const t = Math.max(0, Math.min(1, (-score) / 0.5));
    const fillDeg = totalDeg * t;

    function polar(angle, r) {
        const a = (angle * Math.PI) / 180;
        return [cx + r * Math.cos(a), cy + r * Math.sin(a)];
    }

    function arc(fromDeg, toDeg, r) {
        const [x1, y1] = polar(fromDeg, r);
        const [x2, y2] = polar(toDeg,   r);
        const large = Math.abs(toDeg - fromDeg) > 180 ? 1 : 0;
        return `M ${x1} ${y1} A ${r} ${r} 0 ${large} 1 ${x2} ${y2}`;
    }

    const { stroke, glow, label } = scoreToColor(score);
    const fillEnd = startAngle + fillDeg;

    return (
        <div className="flex flex-col items-center">
            <svg width="140" height="110" viewBox="0 0 140 110">
                <defs>
                    <filter id="glow-filter">
                        <feGaussianBlur stdDeviation="3" result="blur" />
                        <feMerge>
                            <feMergeNode in="blur" />
                            <feMergeNode in="SourceGraphic" />
                        </feMerge>
                    </filter>
                </defs>
                {/* Track */}
                <path d={arc(startAngle, startAngle + totalDeg, R)}
                    stroke="#1e293b" strokeWidth="10" fill="none" strokeLinecap="round" />
                {/* Fill */}
                {fillDeg > 2 && (
                    <path d={arc(startAngle, fillEnd, R)}
                        stroke={stroke} strokeWidth="10" fill="none"
                        strokeLinecap="round" filter="url(#glow-filter)"
                        style={{ transition: 'all 0.8s ease' }}
                    />
                )}
                {/* Needle dot */}
                {fillDeg > 1 && (() => {
                    const [nx, ny] = polar(fillEnd, R);
                    return <circle cx={nx} cy={ny} r="5" fill={stroke} filter="url(#glow-filter)" />;
                })()}
                {/* Centre score */}
                <text x={cx} y={cy - 4} textAnchor="middle" fill="white"
                    fontSize="18" fontWeight="bold" fontFamily="monospace">
                    {score.toFixed(3)}
                </text>
                <text x={cx} y={cy + 14} textAnchor="middle" fill={stroke}
                    fontSize="10" fontWeight="600">
                    {label}
                </text>
            </svg>
            <div className="flex gap-3 text-xs mt-1">
                <span className="flex items-center gap-1 text-green-400"><span className="w-2 h-2 rounded-full bg-green-500 inline-block"/>Normal</span>
                <span className="flex items-center gap-1 text-yellow-400"><span className="w-2 h-2 rounded-full bg-yellow-500 inline-block"/>Suspicious</span>
                <span className="flex items-center gap-1 text-red-400"><span className="w-2 h-2 rounded-full bg-red-500 inline-block"/>Anomalous</span>
            </div>
        </div>
    );
}

// ── Feature bar ────────────────────────────────────────────────────────────
function FeatureBar({ name, value, max }) {
    const pct = Math.min(100, Math.max(0, (value / max) * 100));
    const color = pct > 70 ? 'bg-red-500' : pct > 40 ? 'bg-yellow-500' : 'bg-green-500';
    return (
        <div className="flex items-center gap-2 text-xs">
            <span className="text-slate-400 w-40 truncate" title={name}>{name}</span>
            <div className="flex-1 bg-slate-800 rounded-full h-1.5 overflow-hidden">
                <div className={`h-full rounded-full ${color} transition-all duration-700`}
                    style={{ width: `${pct}%` }} />
            </div>
            <span className="text-slate-300 w-12 text-right font-mono">{value.toFixed(2)}</span>
        </div>
    );
}

// ── Feature maximums for bar scaling ──────────────────────────────────────
const FEATURE_MAX = {
    'Login interval mean (s)':     300,
    'Login interval std-dev (s)':  100,
    'Burst count (last 60 s)':     20,
    'Hour of day':                 23,
    'Unique target hosts':         10,
    'Unique users':                10,
    'NTLM ratio':                  1,
    'Logon-type-3 ratio':          1,
};

// ── Main component ─────────────────────────────────────────────────────────
const MLInsightCard = () => {
    const [status, setStatus] = useState(null);
    const [liveScore, setLiveScore] = useState(null);
    const [training, setTraining] = useState(false);
    const [resetting, setResetting] = useState(false);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState(null);
    const [lastRefresh, setLastRefresh] = useState(null);
    const [toast, setToast] = useState(null); // { msg, type: 'success'|'error' }
    const intervalRef = useRef(null);

    const showToast = (msg, type = 'success') => {
        setToast({ msg, type });
        setTimeout(() => setToast(null), 3000);
    };

    const fetchAll = async () => {
        try {
            const [statusRes, scoreRes] = await Promise.all([
                fetch(`${API_URL}/ml/status`),
                fetch(`${API_URL}/ml/score`),
            ]);
            const statusData = await statusRes.json();
            const scoreData  = await scoreRes.json();
            setStatus(statusData);
            setLiveScore(scoreData);
            setError(null);
            setLastRefresh(new Date());
        } catch (e) {
            setError('Could not reach ML service');
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        fetchAll();
        intervalRef.current = setInterval(fetchAll, 30000); // refresh every 30 s
        return () => clearInterval(intervalRef.current);
    }, []);

    const handleForceRetrain = async () => {
        setTraining(true);
        try {
            const res = await fetch(`${API_URL}/ml/train`, { method: 'POST' });
            const data = await res.json();
            if (data.status === 'error') {
                showToast(`Training failed: ${data.detail || 'unknown error'}`, 'error');
            } else {
                showToast(`Model trained on ${data.events_used ?? 0} events`, 'success');
                setStatus(data);
            }
            await fetchAll();
        } catch (e) {
            showToast('Training failed — backend unreachable', 'error');
        } finally {
            setTraining(false);
        }
    };

    const handleResetML = async () => {
        if (!window.confirm('Reset the ML baseline? The model will be wiped from memory and disk. It will retrain from scratch on next data cycle.')) return;
        setResetting(true);
        try {
            const res = await fetch(`${API_URL}/ml/reset`, { method: 'POST' });
            const data = await res.json();
            if (data.status === 'error') {
                showToast(`Reset failed: ${data.detail || 'unknown error'}`, 'error');
            } else {
                showToast('ML baseline cleared — model will retrain on next cycle', 'success');
                setStatus(prev => ({ ...prev, model_trained: false, trained_at: null, training_samples: 0 }));
                setLiveScore(null);
            }
            await fetchAll();
        } catch (e) {
            showToast('Reset failed — backend unreachable', 'error');
        } finally {
            setResetting(false);
        }
    };

    const isAnomaly  = liveScore?.is_anomaly ?? false;
    const score      = liveScore?.score      ?? 0;
    const features   = liveScore?.features   ?? {};
    const eventCount = liveScore?.event_count ?? 0;
    const colorInfo  = scoreToColor(score);

    return (
        <div className={`bg-gradient-to-b ${colorInfo.bg} bg-slate-900/60 border ${isAnomaly ? 'border-red-700' : 'border-slate-700'} rounded-xl p-5 transition-all duration-700 relative`}>
            {/* Toast notification */}
            {toast && (
                <div className={`absolute top-3 right-3 z-20 flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-medium shadow-xl transition-all animate-fade-in
                    ${toast.type === 'success' ? 'bg-green-900/90 border border-green-700 text-green-300' : 'bg-red-900/90 border border-red-700 text-red-300'}`}>
                    {toast.type === 'success' ? <CheckCircle size={12} /> : <AlertTriangle size={12} />}
                    {toast.msg}
                </div>
            )}
            {/* Header */}
            <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-2">
                    <div className={`p-2 rounded-lg ${isAnomaly ? 'bg-red-600/20' : 'bg-blue-600/20'}`}>
                        <Brain className={`w-5 h-5 ${isAnomaly ? 'text-red-400' : 'text-blue-400'}`} />
                    </div>
                    <div>
                        <h3 className="text-white font-bold text-sm">Behavioral Analytics Engine</h3>
                        <p className="text-slate-500 text-xs">Isolation Forest · UEBA-001</p>
                    </div>
                </div>
                <div className="flex items-center gap-2">
                    {isAnomaly && (
                        <span className="flex items-center gap-1 px-2 py-0.5 bg-red-900/50 border border-red-700 rounded-full text-red-300 text-xs font-bold animate-pulse">
                            <AlertTriangle size={10} /> ANOMALY
                        </span>
                    )}
                    <button
                        onClick={fetchAll}
                        title="Refresh live score"
                        className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-700 transition"
                    >
                        <RefreshCw size={13} />
                    </button>
                </div>
            </div>

            {loading ? (
                <div className="text-slate-500 text-sm text-center py-8 animate-pulse">Loading Behavioral Analytics model…</div>
            ) : error ? (
                <div className="text-red-400 text-sm text-center py-4">{error}</div>
            ) : (
                <>
                    {/* Gauge */}
                    <div className="flex justify-center mb-4">
                        <AnomalyGauge score={score} />
                    </div>

                    {/* Reason banner */}
                    {liveScore?.reason && liveScore.reason !== 'No recent events' && (
                        <div className={`text-xs p-3 rounded-lg mb-4 ${isAnomaly ? 'bg-red-950/60 border border-red-800 text-red-300' : 'bg-slate-800/60 border border-slate-700 text-slate-400'}`}>
                            <Activity size={11} className="inline mr-1 mb-0.5" />
                            {liveScore.reason}
                        </div>
                    )}
                    {(!liveScore?.reason || liveScore.reason === 'No recent events') && (
                        <div className="text-xs p-3 rounded-lg mb-4 bg-slate-800/40 border border-slate-700 text-slate-500 text-center">
                            No auth events in the last 10 minutes — model idle.
                        </div>
                    )}

                    {/* Feature bars */}
                    {Object.keys(features).length > 0 && (
                        <div className="space-y-1.5 mb-4">
                            <p className="text-xs text-slate-500 font-medium mb-2 uppercase tracking-wide">Feature Vector</p>
                            {Object.entries(features).map(([name, val]) => (
                                <FeatureBar
                                    key={name}
                                    name={name}
                                    value={typeof val === 'number' ? val : 0}
                                    max={FEATURE_MAX[name] ?? 10}
                                />
                            ))}
                        </div>
                    )}

                    {/* Model metadata */}
                    <div className="border-t border-slate-800 pt-3 space-y-2">
                        <div className="grid grid-cols-2 gap-2 text-xs">
                            <div className="flex items-center gap-1.5 text-slate-400">
                                <Database size={11} />
                                <span>Training samples:</span>
                                <span className="text-white font-mono">{status?.training_samples ?? '—'}</span>
                            </div>
                            <div className="flex items-center gap-1.5 text-slate-400">
                                <Zap size={11} />
                                <span>Events (10 min):</span>
                                <span className="text-white font-mono">{eventCount}</span>
                            </div>
                            <div className="flex items-center gap-1.5 text-slate-400 col-span-2">
                                <Clock size={11} />
                                <span>Model trained:</span>
                                <span className="text-white font-mono">
                                    {status?.trained_at
                                        ? new Date(status.trained_at + 'Z').toLocaleString()
                                        : 'Not yet trained'}
                                </span>
                            </div>
                        </div>

                        {/* Model status pill */}
                        <div className="flex items-center justify-between">
                            {status?.model_trained ? (
                                <span className="flex items-center gap-1 text-xs text-green-400">
                                    <CheckCircle size={11} /> Model active
                                </span>
                            ) : (
                                <span className="flex items-center gap-1 text-xs text-yellow-400">
                                    <AlertTriangle size={11} /> {status?.sklearn_available ? 'Not yet trained' : 'scikit-learn not installed'}
                                </span>
                            )}
                            <div className="flex items-center gap-2">
                                <button
                                    onClick={handleForceRetrain}
                                    disabled={training || resetting}
                                    className="flex items-center gap-1 px-2.5 py-1 text-xs rounded-lg bg-purple-900/50 hover:bg-purple-800/60 text-purple-300 border border-purple-800 transition disabled:opacity-50"
                                >
                                    <Brain size={11} />
                                    {training ? 'Training…' : 'Retrain now'}
                                </button>
                                <button
                                    onClick={handleResetML}
                                    disabled={training || resetting}
                                    className="flex items-center gap-1 px-2.5 py-1 text-xs rounded-lg bg-red-900/50 hover:bg-red-800/60 text-red-300 border border-red-800 transition disabled:opacity-50"
                                    title="Wipe the ML model and start learning from scratch"
                                >
                                    <Trash2 size={11} />
                                    {resetting ? 'Resetting…' : 'Reset Baseline'}
                                </button>
                            </div>
                        </div>

                        {lastRefresh && (
                            <p className="text-xs text-slate-600 text-right">
                                Live score refreshes every 15 s · last: {lastRefresh.toLocaleTimeString()}
                            </p>
                        )}
                    </div>
                </>
            )}
        </div>
    );
};

export default MLInsightCard;
