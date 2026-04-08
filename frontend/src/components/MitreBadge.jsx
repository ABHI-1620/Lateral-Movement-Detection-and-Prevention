import React from 'react';

/**
 * MitreBadge — displays a clickable MITRE ATT&CK® tactic + technique tag.
 * Props: { tactic, technique, technique_id, url }
 */
const TACTIC_COLORS = {
    'Lateral Movement':   'bg-purple-900/60 border-purple-600 text-purple-300',
    'Credential Access':  'bg-red-900/60 border-red-600 text-red-300',
    'Privilege Escalation': 'bg-orange-900/60 border-orange-600 text-orange-300',
    'Execution':          'bg-yellow-900/60 border-yellow-600 text-yellow-300',
    'Discovery':          'bg-blue-900/60 border-blue-600 text-blue-300',
    'Persistence':        'bg-teal-900/60 border-teal-600 text-teal-300',
    'Defense Evasion':    'bg-slate-700/80 border-slate-500 text-slate-300',
    'Command and Control':'bg-pink-900/60 border-pink-600 text-pink-300',
};

const MitreBadge = ({ mitre }) => {
    if (!mitre) return null;
    const { tactic, technique, technique_id, url } = mitre;
    const colorClass = TACTIC_COLORS[tactic] || 'bg-slate-700/60 border-slate-500 text-slate-300';

    return (
        <a
            href={url}
            target="_blank"
            rel="noopener noreferrer"
            title={`MITRE ATT&CK® — ${tactic}: ${technique}`}
            className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[10px] font-semibold tracking-wide transition-opacity hover:opacity-80 ${colorClass}`}
            onClick={e => e.stopPropagation()}
        >
            {/* MITRE shield icon */}
            <svg className="w-2.5 h-2.5 shrink-0" viewBox="0 0 24 24" fill="currentColor">
                <path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z" />
            </svg>
            <span className="opacity-70">{tactic}</span>
            <span className="opacity-30">·</span>
            <span>{technique_id}</span>
        </a>
    );
};

export default MitreBadge;
