// ════════════════════════════════════════════
//   GLOBAL DATA
// ════════════════════════════════════════════
const TASKS = [
    { t: 1, cls: 10, n: 10, noR: 78, ganU: 79, perB: 80, perC: 81 },
    { t: 2, cls: 11, n: 1, noR: 58, ganU: 66, perB: 68, perC: 71 },
    { t: 3, cls: 12, n: 1, noR: 44, ganU: 57, perB: 60, perC: 64 },
    { t: 4, cls: 13, n: 1, noR: 36, ganU: 50, perB: 54, perC: 58 },
    { t: 5, cls: 14, n: 1, noR: 29, ganU: 45, perB: 49, perC: 54 },
    { t: 6, cls: 15, n: 1, noR: 24, ganU: 40, perB: 44, perC: 49 },
    { t: 7, cls: 16, n: 1, noR: 21, ganU: 36, perB: 40, perC: 45 },
    { t: 8, cls: 17, n: 1, noR: 19, ganU: 33, perB: 37, perC: 41 },
    { t: 9, cls: 18, n: 1, noR: 17, ganU: 29, perB: 33, perC: 37 },
    { t: 10, cls: 19, n: 1, noR: 16, ganU: 27, perB: 30, perC: 34 },
    { t: 11, cls: 20, n: 1, noR: 14.9, ganU: 24.9, perB: 27.9, perC: 30.9 },
];

const FAMILIES = [
    { name: 'Ransomware-A', cat: 'Ransomware', icon: '🔒', color: '#EF4444', desc: 'Encrypts user files and demands payment for decryption key.', behavior: 'File encryption, ransom note creation, shadow copy deletion.', example: 'WannaCry, LockBit' },
    { name: 'Ransomware-B', cat: 'Ransomware', icon: '🔐', color: '#EF4444', desc: 'Advanced ransomware with double extortion capability.', behavior: 'Data exfiltration before encryption, C2 communication.', example: 'REvil, BlackCat' },
    { name: 'Trojan-C', cat: 'Trojan', icon: '🐴', color: '#F59E0B', desc: 'Disguises as legitimate software to gain system access.', behavior: 'Hidden execution, backdoor installation, credential theft.', example: 'Emotet, Zeus' },
    { name: 'Trojan-D', cat: 'Trojan', icon: '🎭', color: '#F59E0B', desc: 'Banking trojan targeting financial credentials.', behavior: 'Browser injection, keylogging, form grabbing.', example: 'TrickBot, Dridex' },
    { name: 'Worm-E', cat: 'Worm', icon: '🪱', color: '#8B5CF6', desc: 'Self-replicating malware that spreads across networks.', behavior: 'Network scanning, self-propagation, exploit deployment.', example: 'Conficker, Stuxnet' },
    { name: 'Spyware-F', cat: 'Spyware', icon: '👁', color: '#0EA5E9', desc: 'Silently monitors user activity and exfiltrates data.', behavior: 'Keylogging, screenshot capture, microphone access.', example: 'FinFisher, Pegasus' },
    { name: 'Adware-G', cat: 'Adware', icon: '📢', color: '#10B981', desc: 'Displays unwanted ads and collects browsing data.', behavior: 'Browser hijacking, popup generation, tracking.', example: 'Fireball, DollarRevenue' },
    { name: 'Rootkit-H', cat: 'Rootkit', icon: '🦷', color: '#6366F1', desc: 'Hides malicious processes and maintains persistent access.', behavior: 'Kernel manipulation, process hiding, privilege escalation.', example: 'TDSS, ZeroAccess' },
    { name: 'Backdoor-I', cat: 'Backdoor', icon: '🚪', color: '#EC4899', desc: 'Provides unauthorized remote access to the system.', behavior: 'Remote shell, file transfer, command execution.', example: 'NetCat, SubSeven' },
    { name: 'Keylogger-J', cat: 'Spyware', icon: '⌨️', color: '#0EA5E9', desc: 'Records keystrokes to steal passwords and sensitive data.', behavior: 'Input capture, clipboard monitoring, screenshot logging.', example: 'Ardamax, Refog' },
    { name: 'Dropper-K', cat: 'Dropper', icon: '💧', color: '#F97316', desc: 'Installs other malware components on the system.', behavior: 'Payload decryption, installation, self-deletion.', example: 'TrojanDropper, Upatre' },
    { name: 'Banker-L', cat: 'Trojan', icon: '💰', color: '#F59E0B', desc: 'Steals banking credentials and financial information.', behavior: 'Web injection, transaction hijacking, OTP interception.', example: 'Carbanak, Gozi' },
    { name: 'RAT-M', cat: 'RAT', icon: '🐀', color: '#94A3B8', desc: 'Remote Access Trojan giving full control to attacker.', behavior: 'Remote desktop, webcam access, file management.', example: 'DarkComet, NanoCore' },
    { name: 'Miner-N', cat: 'Miner', icon: '⛏', color: '#84CC16', desc: 'Uses system resources to mine cryptocurrency.', behavior: 'CPU/GPU hijacking, network throttling, persistence.', example: 'XMRig, WannaMine' },
    { name: 'Botnet-O', cat: 'Botnet', icon: '🤖', color: '#6366F1', desc: 'Enslaves machines for DDoS attacks or spam campaigns.', behavior: 'C2 registration, DDoS execution, spam relay.', example: 'Mirai, Necurs' },
    { name: 'Exploit-P', cat: 'Exploit', icon: '💥', color: '#EF4444', desc: 'Exploits software vulnerabilities to execute code.', behavior: 'Memory corruption, privilege escalation, shellcode injection.', example: 'EternalBlue, BlueKeep' },
    { name: 'Stealer-Q', cat: 'Stealer', icon: '🦝', color: '#F97316', desc: 'Extracts credentials, cookies, and sensitive files.', behavior: 'Browser data theft, crypto wallet extraction, FTP credentials.', example: 'RedLine, Vidar' },
    { name: 'Loader-R', cat: 'Dropper', icon: '📦', color: '#F97316', desc: 'Downloads and executes additional malicious payloads.', behavior: 'HTTP download, payload execution, anti-analysis.', example: 'Smoke Loader, GuLoader' },
    { name: 'Fileless-S', cat: 'Fileless', icon: '👻', color: '#8B5CF6', desc: 'Operates entirely in memory without writing to disk.', behavior: 'PowerShell abuse, living-off-the-land, registry persistence.', example: 'PowerSploit, Cobalt Strike' },
    { name: 'Polymorphic-T', cat: 'Advanced', icon: '🔮', color: '#EC4899', desc: 'Changes its code signature on each infection to evade detection.', behavior: 'Code mutation, encryption layer rotation, signature evasion.', example: 'Storm Worm, Virut' },
];

const PRESETS = {
    packed: [45056, 7.6, 68, 9, 312, 45],
    ransomware: [524288, 7.2, 48, 6, 220, 80],
    trojan: [102400, 6.1, 55, 7, 180, 120],
    clean: [2097152, 3.2, 15, 4, 45, 320],
    script: [8192, 4.8, 8, 1, 60, 200],
    suspicious: [65536, 5.5, 35, 5, 130, 100],
};

// ════════════════════════════════════════════
//   NAVIGATION
// ════════════════════════════════════════════
const PAGE_TITLES = {
    home: 'Overview',
    scanner: 'File Scanner',
    dashboard: 'Results Dashboard',
    continual: 'Continual Learning',
    replay: 'Replay Lab',
    research: 'Research',
    explorer: 'Malware Explorer',
    intel: 'Threat Intelligence',
    api: 'API Docs'
};

let currentPage = 'home';

function nav(id) {
    document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
    document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
    const page = document.getElementById('page-' + id);
    if (!page) return;
    page.classList.add('active');
    document.querySelectorAll('.nav-item').forEach(n => {
        if (n.getAttribute('onclick') && n.getAttribute('onclick').includes("'" + id + "'"))
            n.classList.add('active');
    });
    document.getElementById('topbar-title').textContent = PAGE_TITLES[id] || id;
    currentPage = id;
    if (id === 'dashboard') initDashboard();
    if (id === 'continual') initContinual();
    if (id === 'replay') initReplay();
    if (id === 'explorer') initExplorer();
    if (id === 'intel') initIntel();
    window.scrollTo(0, 0);
}

// ════════════════════════════════════════════
//   GLOBAL HELPERS
// ════════════════════════════════════════════
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

function fmtBytes(b) {
    return b < 1024 ? b + ' B'
        : b < 1048576 ? (b / 1024).toFixed(1) + ' KB'
            : (b / 1048576).toFixed(2) + ' MB';
}

function sLabel(s) {
    return {
        perclass: 'Per-Class Logits',
        perbatch: 'Per-Batch Logits',
        unfiltered: 'GAN Unfiltered',
        noreplay: 'No Replay'
    }[s];
}

async function sha256(str) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}
