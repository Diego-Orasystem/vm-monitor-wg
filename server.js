const http = require('http');
const https = require('https');
const crypto = require('crypto');
const { exec } = require('child_process');
const { promisify } = require('util');
const execAsync = promisify(exec);
const path = require('path');
const fs = require('fs');
const net = require('net');
const url = require('url');

const PORT = parseInt(process.env.PORT, 10) || 8080;
const PUBLIC_DIR = path.join(__dirname, 'public');

// Función auxiliar para convertir CIDR a máscara de subred
function cidrToSubnetMask(cidr) {
    const mask = [];
    for (let i = 0; i < 4; i++) {
        const bits = Math.min(8, Math.max(0, cidr - i * 8));
        mask.push(256 - Math.pow(2, 8 - bits));
    }
    return mask.join('.');
}

// Función para ejecutar comandos shell de forma segura
async function execCommand(command, timeout = 10000, cwd = null) {
    try {
        const options = { timeout: timeout };
        if (cwd) {
            options.cwd = cwd;
        }
        const { stdout, stderr } = await execAsync(command, options);
        if (stderr && !stderr.includes('Warning') && !stderr.includes('already exists')) {
            console.warn(`[WARN] ${command}: ${stderr}`);
        }
        // Si hay stderr pero también stdout, combinar ambos
        const output = stdout.trim();
        const errorOutput = stderr.trim();
        if (errorOutput && !errorOutput.includes('Warning') && !errorOutput.includes('already exists')) {
            // Si hay error pero también hay salida, incluir ambos
            return output + (output ? '\n' : '') + errorOutput;
        }
        return output;
    } catch (error) {
        // Incluir stderr en el mensaje de error si está disponible
        const stderrMsg = error.stderr ? error.stderr.trim() : '';
        const stdoutMsg = error.stdout ? error.stdout.trim() : '';
        const errorMsg = stderrMsg || stdoutMsg || error.message;
        console.error(`[ERROR] ${command}: ${errorMsg}`);
        const enhancedError = new Error(errorMsg);
        enhancedError.stderr = stderrMsg;
        enhancedError.stdout = stdoutMsg;
        throw enhancedError;
    }
}

// ==================== SSH HELPERS ====================
function escapeSingleQuotes(value) {
    return String(value || '').replace(/'/g, `'\"'\"'`);
}

function escapeForDoubleQuotes(value) {
    return String(value || '')
        .replace(/\\/g, '\\\\')
        .replace(/"/g, '\\"')
        .replace(/\$/g, '\\$')
        .replace(/`/g, '\\`');
}

function isValidIPv4(value) {
    const ip = String(value || '').trim();
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
        return false;
    }
    return ip.split('.').every(part => {
        const num = Number(part);
        return num >= 0 && num <= 255;
    });
}

function isValidUser(value) {
    return /^[a-zA-Z0-9._-]+$/.test(String(value || '').trim());
}

function isValidServiceName(value) {
    return /^[a-zA-Z0-9@._:-]+$/.test(String(value || '').trim());
}

function isValidSignal(value) {
    const signal = String(value || '').toUpperCase();
    return ['TERM', 'KILL', 'HUP', 'INT', 'QUIT', 'STOP'].includes(signal);
}

const DEFAULT_VM_SSH_CREDENTIALS = {
    'debian12-wg': {
        user: 'vmadmin',
        password: 'CHANGE_ME',
        ip: '192.168.122.50',
        sudoPassword: ''
    }
};

const VM_SSH_STATE_FILE = path.join(__dirname, 'data', 'vm-ssh-credentials.json');
const DEPLOY_STATE_FILE = path.join(__dirname, 'data', 'deploy.json');
const APPS_STATE_FILE = path.join(__dirname, 'data', 'apps.json');
const APPS_BACKUP_STATE_FILE = path.join(__dirname, 'data', 'apps-backup.json');
const DOMAINS_STATE_FILE = path.join(__dirname, 'data', 'domains.json');
const DEV_ACCESS_STATE_FILE = path.join(__dirname, 'data', 'dev-access.json');
const DEV_BRANCH_STATE_FILE = path.join(__dirname, 'data', 'dev-branches.json');
const DEV_ACCESS_BASE_DIR = '/tmp/dev-access';
const DEV_ACCESS_PORT_RANGE = { start: 12000, end: 12100 };
const DEV_ACCESS_MIN_MINUTES = 1;
const DEV_ACCESS_MAX_MINUTES = 1440;
const DEV_ACCESS_CLEANUP_INTERVAL_MS = 60000;

const DOMAINS_SSH_HOST = '129.151.110.209';
const DOMAINS_SSH_USER = 'ubuntu';
const DOMAINS_SSH_KEY_PATH = '/home/vmadmin/ssh-key-2025-04-13-3.pem';
const DOMAINS_CADDYFILE = '/etc/caddy/Caddyfile';
const DOMAINS_CADDY_INCLUDE = '/etc/caddy/vm-monitor-domains.caddy';

const APPS_HOSTS = [
    {
        id: 'sapflowfront',
        name: 'sapflowfront',
        host: '10.90.0.176',
        user: 'develop',
        password: 'CHANGE_ME',
        sudoPassword: 'CHANGE_ME'
    }
];

function ensureVmSshStateFile() {
    const dir = path.dirname(VM_SSH_STATE_FILE);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
    if (!fs.existsSync(VM_SSH_STATE_FILE)) {
        fs.writeFileSync(VM_SSH_STATE_FILE, JSON.stringify({ vms: {} }, null, 2));
    }
}

function readVmSshState() {
    ensureVmSshStateFile();
    try {
        const raw = fs.readFileSync(VM_SSH_STATE_FILE, 'utf8');
        const parsed = JSON.parse(raw);
        if (!parsed.vms) parsed.vms = {};
        return parsed;
    } catch (error) {
        console.error('[SSH] Error leyendo credenciales:', error.message);
        return { vms: {} };
    }
}

function writeVmSshState(state) {
    ensureVmSshStateFile();
    fs.writeFileSync(VM_SSH_STATE_FILE, JSON.stringify(state, null, 2));
}

function ensureDeployStateFile() {
    const dir = path.dirname(DEPLOY_STATE_FILE);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
    if (!fs.existsSync(DEPLOY_STATE_FILE)) {
        fs.writeFileSync(DEPLOY_STATE_FILE, JSON.stringify({ vms: {} }, null, 2));
    }
}

function readDeployState() {
    ensureDeployStateFile();
    try {
        const raw = fs.readFileSync(DEPLOY_STATE_FILE, 'utf8');
        const parsed = JSON.parse(raw);
        if (!parsed.vms) parsed.vms = {};
        let updated = false;
        for (const vmName of Object.keys(parsed.vms)) {
            if (ensureVmDeployState(parsed, vmName)) {
                updated = true;
            }
        }
        if (updated) {
            writeDeployState(parsed);
        }
        return parsed;
    } catch (error) {
        console.error('[Deploy] Error leyendo estado:', error.message);
        return { vms: {} };
    }
}

function writeDeployState(state) {
    ensureDeployStateFile();
    fs.writeFileSync(DEPLOY_STATE_FILE, JSON.stringify(state, null, 2));
}

function ensureAppsStateFile() {
    const dir = path.dirname(APPS_STATE_FILE);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
    if (!fs.existsSync(APPS_STATE_FILE)) {
        fs.writeFileSync(APPS_STATE_FILE, JSON.stringify({
            apps: {},
            favorites: [],
            categories: [],
            testPool: []
        }, null, 2));
    }
}

function normalizeAppsState(state) {
    const next = state && typeof state === 'object' ? state : {};
    if (!next.apps || typeof next.apps !== 'object' || Array.isArray(next.apps)) {
        next.apps = {};
    }
    if (!Array.isArray(next.favorites)) {
        next.favorites = [];
    }
    if (!Array.isArray(next.categories)) {
        next.categories = [];
    }
    if (!Array.isArray(next.testPool)) {
        next.testPool = [];
    }
    return next;
}

function readAppsState() {
    ensureAppsStateFile();
    try {
        const raw = fs.readFileSync(APPS_STATE_FILE, 'utf8');
        const parsed = JSON.parse(raw);
        return normalizeAppsState(parsed);
    } catch (error) {
        console.error('[Apps] Error leyendo estado:', error.message);
        return normalizeAppsState({});
    }
}

function writeAppsState(state) {
    ensureAppsStateFile();
    const normalized = normalizeAppsState(state);
    fs.writeFileSync(APPS_STATE_FILE, JSON.stringify(normalized, null, 2));
}

function ensureAppsBackupStateFile() {
    const dir = path.dirname(APPS_BACKUP_STATE_FILE);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
    if (!fs.existsSync(APPS_BACKUP_STATE_FILE)) {
        fs.writeFileSync(APPS_BACKUP_STATE_FILE, JSON.stringify({ apps: {}, deployments: {} }, null, 2));
    }
}

function normalizeAppsBackupState(state = {}) {
    const next = state && typeof state === 'object' ? { ...state } : {};
    if (!next.apps || typeof next.apps !== 'object' || Array.isArray(next.apps)) {
        next.apps = {};
    }
    if (!next.deployments || typeof next.deployments !== 'object' || Array.isArray(next.deployments)) {
        next.deployments = {};
    }
    return next;
}

function readAppsBackupState() {
    ensureAppsBackupStateFile();
    try {
        const raw = fs.readFileSync(APPS_BACKUP_STATE_FILE, 'utf8');
        const parsed = JSON.parse(raw);
        return normalizeAppsBackupState(parsed);
    } catch (error) {
        console.error('[AppsBackup] Error leyendo estado:', error.message);
        return normalizeAppsBackupState({});
    }
}

function writeAppsBackupState(state) {
    ensureAppsBackupStateFile();
    const normalized = normalizeAppsBackupState(state);
    fs.writeFileSync(APPS_BACKUP_STATE_FILE, JSON.stringify(normalized, null, 2));
}

function normalizeAppsBackupTags(tagsInput) {
    const raw = Array.isArray(tagsInput)
        ? tagsInput
        : String(tagsInput || '')
            .split(',')
            .map(item => item.trim())
            .filter(Boolean);
    return Array.from(new Set(raw.map(item => String(item).trim()).filter(Boolean)));
}

function ensureDomainsStateFile() {
    const dir = path.dirname(DOMAINS_STATE_FILE);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
    if (!fs.existsSync(DOMAINS_STATE_FILE)) {
        fs.writeFileSync(DOMAINS_STATE_FILE, JSON.stringify({ domains: [] }, null, 2));
    }
}

function normalizeDomainsState(state = {}) {
    const next = state && typeof state === 'object' ? { ...state } : {};
    if (!Array.isArray(next.domains)) {
        next.domains = [];
    }
    return next;
}

function readDomainsState() {
    ensureDomainsStateFile();
    try {
        const raw = fs.readFileSync(DOMAINS_STATE_FILE, 'utf8');
        const parsed = JSON.parse(raw);
        return normalizeDomainsState(parsed);
    } catch (error) {
        console.error('[Domains] Error leyendo estado:', error.message);
        return normalizeDomainsState({});
    }
}

function writeDomainsState(state) {
    ensureDomainsStateFile();
    const normalized = normalizeDomainsState(state);
    fs.writeFileSync(DOMAINS_STATE_FILE, JSON.stringify(normalized, null, 2));
}

function isValidDomain(value) {
    const domain = String(value || '').trim().toLowerCase();
    if (!domain) return false;
    if (domain.length > 253) return false;
    return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/.test(domain);
}

function isValidHost(value) {
    const host = String(value || '').trim().toLowerCase();
    if (!host) return false;
    if (isValidIPv4(host)) return true;
    return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/.test(host);
}

function isValidRoutePath(value) {
    const path = String(value || '').trim();
    if (!path) return false;
    if (!path.startsWith('/')) return false;
    if (path.includes('{') || path.includes('}')) return false;
    return true;
}

function normalizeCaddyDirectives(value) {
    const raw = String(value || '')
        .split('\n')
        .map(line => line.trim())
        .filter(Boolean);
    const safe = raw.filter(line => !line.includes('{') && !line.includes('}'));
    return safe.join('\n');
}

function normalizeDomainRoutes(routesInput) {
    const routes = Array.isArray(routesInput) ? routesInput : [];
    const normalized = [];
    for (const route of routes) {
        const path = String(route?.path || '').trim();
        const targetHost = String(route?.targetHost || '').trim();
        const targetPortRaw = String(route?.targetPort || '').trim();
        const hasAny = path || targetHost || targetPortRaw;
        if (!hasAny) continue;
        if (!isValidRoutePath(path)) {
            throw new Error('Ruta inválida');
        }
        if (!isValidHost(targetHost)) {
            throw new Error('Host de ruta inválido');
        }
        const targetPort = parseInt(targetPortRaw, 10);
        if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
            throw new Error('Puerto de ruta inválido');
        }
        normalized.push({ path, targetHost, targetPort });
    }
    return normalized;
}

function normalizeDomainEntry(data = {}, existing = null) {
    const domain = String(data.domain || existing?.domain || '').trim().toLowerCase();
    const targetHost = String(data.targetHost || existing?.targetHost || '').trim();
    const targetPort = parseInt(data.targetPort || existing?.targetPort || '', 10);
    let targetPath = String(data.targetPath || existing?.targetPath || '').trim();
    if (targetPath && !targetPath.startsWith('/')) {
        targetPath = `/${targetPath}`;
    }
    const enabled = data.enabled !== undefined ? !!data.enabled : (existing?.enabled ?? true);
    const notes = String(data.notes || existing?.notes || '').trim();
    const routesSource = data.routes !== undefined ? data.routes : existing?.routes;
    const routes = normalizeDomainRoutes(routesSource);
    const directivesSource = data.caddyDirectives !== undefined ? data.caddyDirectives : existing?.caddyDirectives;
    const caddyDirectives = normalizeCaddyDirectives(directivesSource);
    if (!isValidDomain(domain)) {
        throw new Error('Dominio inválido');
    }
    if (!isValidHost(targetHost)) {
        throw new Error('Host destino inválido');
    }
    if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
        throw new Error('Puerto inválido');
    }
    return {
        id: existing?.id || String(data.id || '').trim() || `dom-${createHistoryId()}`,
        domain,
        targetHost,
        targetPort,
        targetPath,
        enabled,
        notes,
        routes,
        caddyDirectives,
        updatedAt: new Date().toISOString()
    };
}

function ensureDevAccessStateFile() {
    const dir = path.dirname(DEV_ACCESS_STATE_FILE);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
    if (!fs.existsSync(DEV_ACCESS_STATE_FILE)) {
        fs.writeFileSync(DEV_ACCESS_STATE_FILE, JSON.stringify({ sessions: {} }, null, 2));
    }
}

function normalizeDevAccessState(state = {}) {
    const next = { ...state };
    if (!next.sessions || typeof next.sessions !== 'object') {
        next.sessions = {};
    }
    return next;
}

function readDevAccessState() {
    ensureDevAccessStateFile();
    try {
        const raw = fs.readFileSync(DEV_ACCESS_STATE_FILE, 'utf8');
        const parsed = JSON.parse(raw);
        return normalizeDevAccessState(parsed);
    } catch (error) {
        console.error('[DevAccess] Error leyendo estado:', error.message);
        return normalizeDevAccessState({});
    }
}

function writeDevAccessState(state) {
    ensureDevAccessStateFile();
    const normalized = normalizeDevAccessState(state);
    fs.writeFileSync(DEV_ACCESS_STATE_FILE, JSON.stringify(normalized, null, 2));
}

function ensureDevBranchStateFile() {
    const dir = path.dirname(DEV_BRANCH_STATE_FILE);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
    if (!fs.existsSync(DEV_BRANCH_STATE_FILE)) {
        fs.writeFileSync(DEV_BRANCH_STATE_FILE, JSON.stringify({ apps: {} }, null, 2));
    }
}

function normalizeDevBranchState(state = {}) {
    const next = { ...state };
    if (!next.apps || typeof next.apps !== 'object') {
        next.apps = {};
    }
    return next;
}

function readDevBranchState() {
    ensureDevBranchStateFile();
    try {
        const raw = fs.readFileSync(DEV_BRANCH_STATE_FILE, 'utf8');
        const parsed = JSON.parse(raw);
        return normalizeDevBranchState(parsed);
    } catch (error) {
        console.error('[DevBranch] Error leyendo estado:', error.message);
        return normalizeDevBranchState({});
    }
}

function writeDevBranchState(state) {
    ensureDevBranchStateFile();
    const normalized = normalizeDevBranchState(state);
    fs.writeFileSync(DEV_BRANCH_STATE_FILE, JSON.stringify(normalized, null, 2));
}

function getAppsHostById(hostId) {
    return APPS_HOSTS.find(h => h.id === hostId) || null;
}

function createAppId(hostId, containerName) {
    return `${hostId}:${containerName}`;
}

function parseDockerListOutput(output) {
    const lines = String(output || '')
        .split('\n')
        .map(line => line.trim())
        .filter(line => line && !line.includes('[sudo]'));
    return lines.map(line => {
        const parts = line.split('||');
        return {
            name: (parts[0] || '').trim(),
            image: (parts[1] || '').trim(),
            status: (parts[2] || '').trim(),
            ports: (parts[3] || '').trim()
        };
    }).filter(item => item.name);
}

async function getContainerLabels(hostConfig, containerName) {
    if (!isSafeContainerName(containerName)) {
        return {};
    }
    const cmd = `docker inspect --format '{{json .Config.Labels}}' ${containerName}`;
    const output = await runSshCommand({
        host: hostConfig.host,
        user: hostConfig.user,
        password: hostConfig.password,
        command: cmd,
        sudoPassword: hostConfig.sudoPassword,
        requireSudo: true
    });
    if (!output) return {};
    const cleaned = String(output)
        .split('\n')
        .filter(line => line && !line.includes('[sudo]'))
        .join('\n')
        .trim();
    if (!cleaned) return {};
    const jsonStart = cleaned.indexOf('{');
    const jsonEnd = cleaned.lastIndexOf('}');
    if (jsonStart === -1 || jsonEnd === -1) return {};
    const jsonText = cleaned.slice(jsonStart, jsonEnd + 1);
    try {
        return JSON.parse(jsonText);
    } catch (error) {
        return {};
    }
}

async function getRepoOrigin(hostConfig, repoPath) {
    if (!repoPath || !isSafePath(repoPath)) {
        return '';
    }
    const safePath = escapeSingleQuotes(repoPath);
    const cmd = `bash -lc "cd '${safePath}' && git remote get-url origin 2>/dev/null || true"`;
    const output = await runSshCommand({
        host: hostConfig.host,
        user: hostConfig.user,
        password: hostConfig.password,
        command: cmd,
        sudoPassword: hostConfig.sudoPassword,
        requireSudo: false
    });
    return String(output || '').trim();
}

async function guessComposeFile(hostConfig, repoPath) {
    if (!repoPath || !isSafePath(repoPath)) {
        return '';
    }
    const safePath = escapeSingleQuotes(repoPath);
    const cmd = `bash -lc "cd '${safePath}' && ls -1 docker-compose.yml docker-compose.yaml compose.yml compose.yaml 2>/dev/null | head -n 1"`;
    const output = await runSshCommand({
        host: hostConfig.host,
        user: hostConfig.user,
        password: hostConfig.password,
        command: cmd,
        sudoPassword: hostConfig.sudoPassword,
        requireSudo: false
    });
    return String(output || '').trim();
}

async function listAppsContainers() {
    const state = readAppsState();
    const apps = [];
    for (const hostConfig of APPS_HOSTS) {
        const listCmd = "docker ps --format '{{.Names}}||{{.Image}}||{{.Status}}||{{.Ports}}'";
        const output = await runSshCommand({
            host: hostConfig.host,
            user: hostConfig.user,
            password: hostConfig.password,
            command: listCmd,
            sudoPassword: hostConfig.sudoPassword,
            requireSudo: true
        });
        const containers = parseDockerListOutput(output);
        for (const container of containers) {
            const labels = await getContainerLabels(hostConfig, container.name);
            const repoPath = labels['com.docker.compose.project.working_dir'] || '';
            const repoUrl = repoPath ? await getRepoOrigin(hostConfig, repoPath) : '';
            const composeFile = repoPath ? await guessComposeFile(hostConfig, repoPath) : '';
            const appId = createAppId(hostConfig.id, container.name);
            const app = {
                id: appId,
                hostId: hostConfig.id,
                host: hostConfig.host,
                container: container.name,
                image: container.image,
                status: container.status,
                ports: container.ports,
                repoPath: repoPath,
                repoUrl: repoUrl,
                composeFile: composeFile
            };
            state.apps[appId] = { ...(state.apps[appId] || {}), ...app };
            apps.push(app);
        }
    }
    writeAppsState(state);
    return apps;
}

function createDevAccessId() {
    return `dev-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
}

function generateDevAccessPassword() {
    return crypto.randomBytes(6).toString('hex');
}

async function isCommandAvailable(commandName) {
    try {
        await execCommand(`command -v ${commandName}`);
        return true;
    } catch (error) {
        return false;
    }
}

async function ensureDevAccessDependencies() {
    const hasCodeServer = await isCommandAvailable('code-server');
    if (!hasCodeServer) {
        throw new Error('code-server no está instalado en debian12-wg. Instálalo con: curl -fsSL https://code-server.dev/install.sh | sh');
    }
    const hasSshfs = await isCommandAvailable('sshfs');
    if (!hasSshfs) {
        throw new Error('sshfs no está instalado en debian12-wg. Instálalo con: sudo apt-get install -y sshfs');
    }
}

function getDevAccessHostFromRequest(req) {
    const header = String(req.headers.host || '').trim();
    if (header) {
        return header.split(':')[0];
    }
    const fallback = DEFAULT_VM_SSH_CREDENTIALS['debian12-wg'];
    return (fallback && fallback.ip) ? fallback.ip : '127.0.0.1';
}

function normalizeHostAddress(value) {
    const raw = String(value || '').trim();
    if (!raw) return '';
    if (raw.startsWith('::ffff:')) {
        return raw.replace('::ffff:', '');
    }
    if (raw === '::1') return '127.0.0.1';
    return raw;
}

function getDevAccessHostCandidates(req) {
    const publicHost = getDevAccessHostFromRequest(req);
    const localAddress = normalizeHostAddress(req.socket?.localAddress || '');
    const fallback = DEFAULT_VM_SSH_CREDENTIALS['debian12-wg'];
    const localHost = isValidIPv4(localAddress)
        ? localAddress
        : ((fallback && fallback.ip) ? fallback.ip : '127.0.0.1');
    return { publicHost, localHost };
}

function getDevAccessProxyOrigin(req) {
    const hostHeader = String(req.headers.host || '').trim();
    if (hostHeader) {
        return `http://${hostHeader}`;
    }
    const fallback = DEFAULT_VM_SSH_CREDENTIALS['debian12-wg'];
    const host = (fallback && fallback.ip) ? fallback.ip : '127.0.0.1';
    return `http://${host}:${PORT}`;
}

function isProcessAlive(pid) {
    if (!pid || !Number.isInteger(pid)) return false;
    try {
        process.kill(pid, 0);
        return true;
    } catch (error) {
        return false;
    }
}

async function findFreePort(start = DEV_ACCESS_PORT_RANGE.start, end = DEV_ACCESS_PORT_RANGE.end) {
    return new Promise((resolve, reject) => {
        let port = start;
        const tryPort = () => {
            if (port > end) {
                reject(new Error('No hay puertos disponibles para code-server'));
                return;
            }
            const tester = net.createServer()
                .once('error', () => {
                    port += 1;
                    tryPort();
                })
                .once('listening', () => {
                    tester.close(() => resolve(port));
                })
                .listen(port, '0.0.0.0');
            tester.unref();
        };
        tryPort();
    });
}

async function mountDevAccessPath(hostConfig, remotePath, mountPath) {
    if (!hostConfig || !hostConfig.user || !hostConfig.password || !hostConfig.host) {
        throw new Error('Credenciales del host incompletas');
    }
    if (!isSafePath(remotePath)) {
        throw new Error('Ruta inválida');
    }
    const safeRemote = escapeSingleQuotes(remotePath);
    await runSshCommand({
        host: hostConfig.host,
        user: hostConfig.user,
        password: hostConfig.password,
        command: `bash -lc "test -d '${safeRemote}'"`,
        sudoPassword: hostConfig.sudoPassword,
        requireSudo: false
    });
    const passEsc = escapeSingleQuotes(hostConfig.password);
    const userEsc = escapeSingleQuotes(hostConfig.user);
    const hostEsc = escapeSingleQuotes(hostConfig.host);
    const remoteEsc = escapeSingleQuotes(remotePath);
    const mountEsc = escapeSingleQuotes(mountPath);
    const cmd = `bash -lc "mkdir -p '${mountEsc}' && printf '%s\\n' '${passEsc}' | sshfs -o password_stdin -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o reconnect -o ServerAliveInterval=15 -o ServerAliveCountMax=3 ${userEsc}@${hostEsc}:'${remoteEsc}' '${mountEsc}'"`;
    await execCommand(cmd, 20000);
}

async function unmountDevAccessPath(mountPath) {
    if (!mountPath || !isSafePath(mountPath)) return;
    const mountEsc = escapeSingleQuotes(mountPath);
    const cmd = `bash -lc "fusermount -u '${mountEsc}' 2>/dev/null || umount -l '${mountEsc}' 2>/dev/null || true"`;
    await execCommand(cmd, 10000);
}

async function startCodeServerSession({ mountPath, dataPath, port, password }) {
    const mountEsc = escapeSingleQuotes(mountPath);
    const dataEsc = escapeSingleQuotes(dataPath);
    const passEsc = escapeSingleQuotes(password);
    const logPath = path.join(dataPath, 'code-server.log');
    const logEsc = escapeSingleQuotes(logPath);
    const pidPath = path.join(dataPath, 'code-server.pid');
    const pidEsc = escapeSingleQuotes(pidPath);
    const cmd = `bash -lc "mkdir -p '${dataEsc}' && (PASSWORD='${passEsc}' nohup code-server --bind-addr 0.0.0.0:${port} --auth password --disable-telemetry --trusted-origins '*' --user-data-dir '${dataEsc}' --extensions-dir '${dataEsc}/extensions' '${mountEsc}' > '${logEsc}' 2>&1 < /dev/null & pid=$!; echo $pid > '${pidEsc}'; echo $pid)"`;
    const output = await execCommand(cmd, 10000);
    const pidRaw = String(output || '').trim();
    let pid = parseInt(pidRaw, 10);
    if (!pid || Number.isNaN(pid)) {
        const lookupCmd = `bash -lc "sleep 1; pgrep -f 'code-server.*:${port}' | awk 'NR==1 {print $1}'"`;
        const lookupOut = await execCommand(lookupCmd, 5000);
        const lookupPid = parseInt(String(lookupOut || '').trim(), 10);
        if (lookupPid && !Number.isNaN(lookupPid)) {
            pid = lookupPid;
        }
    }
    if (!pid || Number.isNaN(pid)) {
        if (pidRaw) {
            throw new Error(`No se pudo iniciar code-server: ${pidRaw}`);
        }
        throw new Error('No se pudo iniciar code-server');
    }
    return pid;
}

async function stopDevAccessSession(session) {
    if (!session) return;
    if (session.pid) {
        await execCommand(`bash -lc "kill ${session.pid} 2>/dev/null || true"`, 5000);
    }
    if (session.mountPath) {
        await unmountDevAccessPath(session.mountPath);
    }
    if (session.rootPath && isSafePath(session.rootPath)) {
        const rootEsc = escapeSingleQuotes(session.rootPath);
        await execCommand(`bash -lc "rm -rf '${rootEsc}'"`, 10000);
    }
}

async function cleanupExpiredDevAccessSessions() {
    const state = readDevAccessState();
    const sessions = state.sessions || {};
    const now = Date.now();
    let updated = false;
    for (const [id, session] of Object.entries(sessions)) {
        const expired = session.expiresAt && now >= session.expiresAt;
        const alive = session.pid ? isProcessAlive(session.pid) : false;
        if (expired || !alive) {
            try {
                await stopDevAccessSession(session);
            } catch (error) {
                console.error('[DevAccess] Error limpiando sesión:', error.message);
            }
            if (session.appId) {
                markDevBranchReady(session.appId);
            }
            delete sessions[id];
            updated = true;
        }
    }
    if (updated) {
        writeDevAccessState(state);
    }
}

function getActiveDevAccessSession(sessionId) {
    const state = readDevAccessState();
    const session = state.sessions[sessionId] || null;
    if (!session) return null;
    const now = Date.now();
    const expired = session.expiresAt && now >= session.expiresAt;
    if (expired) {
        return null;
    }
    return session;
}

function buildProxyHeaderLines(headers) {
    return Object.entries(headers || {})
        .map(([key, value]) => {
            const normalized = Array.isArray(value) ? value.join(', ') : String(value);
            return `${key}: ${normalized}`;
        })
        .join('\r\n');
}

function getDevAccessProxyHeaders(req, session, isUpgrade = false) {
    const headers = { ...req.headers };
    headers.host = `127.0.0.1:${session.port}`;
    headers.origin = `http://127.0.0.1:${session.port}`;
    headers.referer = `http://127.0.0.1:${session.port}/`;
    if (isUpgrade) {
        headers.connection = 'Upgrade';
        headers.upgrade = 'websocket';
    }
    return headers;
}

async function createDevAccessSession(requestData, req) {
    const appId = String(requestData.appId || '').trim();
    if (!appId) {
        throw new Error('App inválida');
    }
    const minutes = parseInt(requestData.minutes, 10);
    if (!Number.isInteger(minutes) || minutes < DEV_ACCESS_MIN_MINUTES || minutes > DEV_ACCESS_MAX_MINUTES) {
        throw new Error(`Tiempo inválido (min: ${DEV_ACCESS_MIN_MINUTES}, max: ${DEV_ACCESS_MAX_MINUTES})`);
    }
    const state = readAppsState();
    const app = state.apps[appId];
    if (!app) {
        throw new Error('App no encontrada');
    }
    const targetVm = pickRandomItem(state.testPool || []);
    if (!targetVm) {
        throw new Error('Pool de VMs vacío');
    }
    const targetCreds = await resolveVmSshCredentials(targetVm, {});
    const hostConfig = getAppsHostById(app.hostId);
    if (!hostConfig) {
        throw new Error('Host de app no configurado');
    }
    let repoUrl = app.repoUrl;
    if (!repoUrl && app.repoPath) {
        repoUrl = await getRepoOrigin(hostConfig, app.repoPath);
    }
    if (!repoUrl) {
        throw new Error('Repo git no disponible para esta app');
    }

    await ensureDevAccessDependencies();
    await cleanupExpiredDevAccessSessions();

    const sessionId = createDevAccessId();
    const port = await findFreePort();
    const rootPath = path.join(DEV_ACCESS_BASE_DIR, sessionId);
    const mountPath = path.join(rootPath, 'repo');
    const dataPath = path.join(rootPath, 'data');
    const password = String(requestData.password || '').trim() || generateDevAccessPassword();
    let mounted = false;

    try {
        const repoName = repoNameFromUrl(repoUrl, app.repoPath);
        const repoDir = await ensureRepoOnVm(targetCreds, repoUrl, repoName);
        const baseBranch = await detectBaseBranch(targetCreds, repoDir);
        const branchName = `dev-access/${sessionId}`;
        await ensureDevBranch(targetCreds, repoDir, branchName, baseBranch);
        const mountConfig = {
            host: targetCreds.host,
            user: targetCreds.user,
            password: targetCreds.password,
            sudoPassword: targetCreds.sudoPassword
        };
        await mountDevAccessPath(mountConfig, repoDir, mountPath);
        mounted = true;
        const pid = await startCodeServerSession({ mountPath, dataPath, port, password });
        const expiresAt = Date.now() + minutes * 60 * 1000;
        const hosts = getDevAccessHostCandidates(req);
        const proxyOrigin = getDevAccessProxyOrigin(req);
        const urlValue = `${proxyOrigin}/dev-access/${sessionId}/`;
        const urlLocal = hosts.localHost
            ? `http://${hosts.localHost}:${port}`
            : '';
        const devState = readDevAccessState();
        devState.sessions[sessionId] = {
            id: sessionId,
            appId,
            hostId: app.hostId,
            container: app.container,
            repoPath: repoDir,
            vmName: targetVm,
            branch: branchName,
            baseBranch,
            rootPath,
            mountPath,
            dataPath,
            port,
            pid,
            password,
            createdAt: Date.now(),
            expiresAt,
            url: urlValue,
            urlLocal: urlLocal
        };
        writeDevAccessState(devState);
        setDevBranchEntry(appId, {
            appId,
            vmName: targetVm,
            repoDir,
            repoUrl,
            baseBranch,
            branch: branchName,
            createdAt: Date.now(),
            expiresAt,
            status: 'active',
            mergedAt: null
        });
        return { id: sessionId, url: urlValue, urlLocal, password, expiresAt };
    } catch (error) {
        if (mounted) {
            try {
                await unmountDevAccessPath(mountPath);
            } catch (mountError) {
                console.error('[DevAccess] Error desmontando:', mountError.message);
            }
        }
        if (isSafePath(rootPath)) {
            const rootEsc = escapeSingleQuotes(rootPath);
            try {
                await execCommand(`bash -lc "rm -rf '${rootEsc}'"`, 10000);
            } catch (cleanupError) {
                console.error('[DevAccess] Error limpiando ruta:', cleanupError.message);
            }
        }
        throw error;
    }
}

async function revokeDevAccessSession(sessionId) {
    const id = String(sessionId || '').trim();
    if (!id) {
        throw new Error('Sesión inválida');
    }
    const state = readDevAccessState();
    const session = state.sessions[id];
    if (!session) {
        throw new Error('Sesión no encontrada');
    }
    await stopDevAccessSession(session);
    if (session.appId) {
        markDevBranchReady(session.appId);
    }
    delete state.sessions[id];
    writeDevAccessState(state);
    return { id };
}

function scheduleDevAccessCleanup() {
    cleanupExpiredDevAccessSessions().catch(error => {
        console.error('[DevAccess] Error en limpieza inicial:', error.message);
    });
    setInterval(() => {
        cleanupExpiredDevAccessSessions().catch(error => {
            console.error('[DevAccess] Error en limpieza periódica:', error.message);
        });
    }, DEV_ACCESS_CLEANUP_INTERVAL_MS);
}

function pickRandomItem(items = []) {
    if (!items.length) return null;
    return items[Math.floor(Math.random() * items.length)];
}

function repoNameFromUrl(urlValue, fallbackPath) {
    if (urlValue) {
        const sanitized = urlValue.replace(/\.git$/, '').split('/').pop();
        if (sanitized) return sanitized;
    }
    if (fallbackPath) {
        const parts = String(fallbackPath).split('/').filter(Boolean);
        return parts[parts.length - 1] || 'app';
    }
    return 'app';
}

function getDevBranchStatus(entry) {
    if (!entry) return 'unknown';
    if (entry.status === 'merged') return 'merged';
    if (entry.status === 'ready') return 'ready';
    if (entry.mergedAt) return 'merged';
    if (entry.expiresAt && Date.now() >= entry.expiresAt) return 'ready';
    return 'active';
}

function setDevBranchEntry(appId, entry) {
    const state = readDevBranchState();
    state.apps[appId] = { ...(state.apps[appId] || {}), ...entry };
    writeDevBranchState(state);
}

function markDevBranchReady(appId) {
    const state = readDevBranchState();
    const entry = state.apps[appId];
    if (!entry || entry.mergedAt) return;
    entry.status = 'ready';
    entry.readyAt = entry.readyAt || Date.now();
    state.apps[appId] = entry;
    writeDevBranchState(state);
}

async function ensureRepoOnVm(targetCreds, repoUrl, repoName) {
    const targetBase = `/home/${targetCreds.user}/apps-test`;
    const targetDir = `${targetBase}/${repoName}`;
    if (!isSafePath(targetBase) || !isSafePath(targetDir)) {
        throw new Error('Ruta de repo inválida');
    }
    const safeRepoUrl = escapeSingleQuotes(repoUrl);
    const safeDir = escapeSingleQuotes(targetDir);
    const safeBase = escapeSingleQuotes(targetBase);
    const prepCmd = `bash -lc "mkdir -p '${safeBase}' && chown -R ${targetCreds.user}:${targetCreds.user} '${safeBase}'"`;
    await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: prepCmd,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: true,
        timeoutMs: 20000
    });
    const existsCmd = `bash -lc "if [ -d '${safeDir}' ]; then echo yes; fi"`;
    const existsOutput = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: existsCmd,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 10000
    });
    if (String(existsOutput || '').trim() === 'yes') {
        const chownCmd = `bash -lc "chown -R ${targetCreds.user}:${targetCreds.user} '${safeDir}'"`;
        await runSshCommand({
            host: targetCreds.host,
            user: targetCreds.user,
            password: targetCreds.password,
            command: chownCmd,
            sudoPassword: targetCreds.sudoPassword,
            requireSudo: true,
            timeoutMs: 20000
        });
    }
    const cmd = `bash -lc "mkdir -p '${safeBase}' && if [ -d '${safeDir}/.git' ]; then git -c safe.directory='${safeDir}' -C '${safeDir}' fetch origin --prune; else GIT_TERMINAL_PROMPT=0 git clone '${safeRepoUrl}' '${safeDir}'; fi"`;
    await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: cmd,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 180000
    });
    return targetDir;
}

async function detectBaseBranch(targetCreds, repoDir) {
    if (!isSafePath(repoDir)) {
        throw new Error('Ruta de repo inválida');
    }
    const safeDir = escapeSingleQuotes(repoDir);
    const headCmd = `bash -lc "git -c safe.directory='${safeDir}' -C '${safeDir}' remote set-head origin -a >/dev/null 2>&1 || true; git -c safe.directory='${safeDir}' -C '${safeDir}' symbolic-ref --short refs/remotes/origin/HEAD 2>/dev/null | sed 's@^origin/@@'"`;
    const output = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: headCmd,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 20000
    });
    const baseLines = String(output || '')
        .split('\n')
        .map(line => line.trim())
        .filter(Boolean);
    let base = baseLines[baseLines.length - 1] || '';
    if (!base) {
        const fallbackCmd = `bash -lc "git -c safe.directory='${safeDir}' -C '${safeDir}' show-ref --verify --quiet refs/remotes/origin/main && echo main || (git -c safe.directory='${safeDir}' -C '${safeDir}' show-ref --verify --quiet refs/remotes/origin/master && echo master || echo main)"`;
        const fallbackOut = await runSshCommand({
            host: targetCreds.host,
            user: targetCreds.user,
            password: targetCreds.password,
            command: fallbackCmd,
            sudoPassword: targetCreds.sudoPassword,
            requireSudo: false,
            timeoutMs: 20000
        });
        const fallbackLines = String(fallbackOut || '')
            .split('\n')
            .map(line => line.trim())
            .filter(Boolean);
        base = fallbackLines[fallbackLines.length - 1] || '';
    }
    if (!base || !isSafeGitRef(base)) {
        throw new Error('No se pudo detectar rama base');
    }
    return base;
}

async function ensureDevBranch(targetCreds, repoDir, branchName, baseBranch) {
    if (!isSafeGitRef(branchName) || !isSafeGitRef(baseBranch)) {
        throw new Error('Rama inválida');
    }
    if (!isSafePath(repoDir)) {
        throw new Error('Ruta de repo inválida');
    }
    const safeDir = escapeSingleQuotes(repoDir);
    const safeBranch = escapeSingleQuotes(branchName);
    const safeBase = escapeSingleQuotes(baseBranch);
    const cmd = `bash -lc "cd '${safeDir}' && git -c safe.directory='${safeDir}' fetch origin --prune >/dev/null 2>&1 || true; if git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/remotes/origin/${safeBase}; then git -c safe.directory='${safeDir}' checkout -B '${safeBranch}' 'origin/${safeBase}'; else git -c safe.directory='${safeDir}' checkout -B '${safeBranch}' '${safeBase}'; fi"`;
    await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: cmd,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 20000
    });
}

async function getDevBranchChanges(targetCreds, repoDir, baseBranch, branchName) {
    if (!isSafeGitRef(branchName) || !isSafeGitRef(baseBranch) || !isSafePath(repoDir)) {
        return { diff: [], status: [], commits: [] };
    }
    const safeDir = escapeSingleQuotes(repoDir);
    const safeBase = escapeSingleQuotes(baseBranch);
    const safeBranch = escapeSingleQuotes(branchName);
    const cmd = `bash -lc "cd '${safeDir}' && baseRef='${safeBase}'; if git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/remotes/origin/${safeBase}; then baseRef=origin/${safeBase}; fi; echo '---DIFF---'; git -c safe.directory='${safeDir}' diff --stat $baseRef...${safeBranch} || true; echo '---STATUS---'; git -c safe.directory='${safeDir}' status --porcelain || true; echo '---LOG---'; git -c safe.directory='${safeDir}' log --oneline $baseRef..${safeBranch} -n 5 || true"`;
    const output = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: cmd,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 20000
    });
    const lines = String(output || '').split('\n');
    const diff = [];
    const status = [];
    const commits = [];
    let section = '';
    for (const line of lines) {
        if (line.startsWith('---DIFF---')) {
            section = 'diff';
            continue;
        }
        if (line.startsWith('---STATUS---')) {
            section = 'status';
            continue;
        }
        if (line.startsWith('---LOG---')) {
            section = 'log';
            continue;
        }
        if (!line.trim()) continue;
        if (section === 'diff') diff.push(line.trim());
        if (section === 'status') status.push(line.trim());
        if (section === 'log') commits.push(line.trim());
    }
    return { diff, status, commits };
}

async function deployTestApp(appId, vmNameOverride) {
    const state = readAppsState();
    const app = state.apps[appId];
    if (!app) {
        throw new Error('App no encontrada');
    }
    const targetVm = vmNameOverride || pickRandomItem(state.testPool || []);
    if (!targetVm) {
        throw new Error('Pool de VMs vacío');
    }
    const targetCreds = await resolveVmSshCredentials(targetVm, {});
    const hostConfig = getAppsHostById(app.hostId);
    if (!hostConfig) {
        throw new Error('Host de app no configurado');
    }
    let repoUrl = app.repoUrl;
    if (!repoUrl && app.repoPath) {
        repoUrl = await getRepoOrigin(hostConfig, app.repoPath);
    }
    if (!repoUrl) {
        throw new Error('Repo git no disponible para esta app');
    }
    const repoName = repoNameFromUrl(repoUrl, app.repoPath);
    const targetBase = `/home/${targetCreds.user}/apps-test`;
    const targetDir = `${targetBase}/${repoName}`;
    const safeRepoUrl = escapeSingleQuotes(repoUrl);
    const safeDir = escapeSingleQuotes(targetDir);
    const safeBase = escapeSingleQuotes(targetBase);
    const cmd = `bash -lc "mkdir -p '${safeBase}' && if [ -d '${safeDir}/.git' ]; then git -C '${safeDir}' pull; else git clone '${safeRepoUrl}' '${safeDir}'; fi && cd '${safeDir}' && if docker compose version >/dev/null 2>&1; then docker compose up -d --build; elif command -v docker-compose >/dev/null 2>&1; then docker-compose up -d --build; else echo 'docker compose no disponible' >&2; exit 1; fi"`;
    const output = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: cmd,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: true,
        timeoutMs: 180000
    });
    return { vmName: targetVm, repoUrl, output };
}

async function deployTestRepo(repoUrl, vmNameOverride) {
    const state = readAppsState();
    const targetVm = vmNameOverride || pickRandomItem(state.testPool || []);
    if (!targetVm) {
        throw new Error('Pool de VMs vacío');
    }
    const targetCreds = await resolveVmSshCredentials(targetVm, {});
    const cleanRepo = String(repoUrl || '').trim();
    if (!cleanRepo) {
        throw new Error('Repo inválido');
    }
    const repoName = repoNameFromUrl(cleanRepo);
    const targetBase = `/home/${targetCreds.user}/apps-test`;
    const targetDir = `${targetBase}/${repoName}`;
    const safeRepoUrl = escapeSingleQuotes(cleanRepo);
    const safeDir = escapeSingleQuotes(targetDir);
    const safeBase = escapeSingleQuotes(targetBase);
    const cmd = `bash -lc "mkdir -p '${safeBase}' && if [ -d '${safeDir}/.git' ]; then git -C '${safeDir}' pull; else git clone '${safeRepoUrl}' '${safeDir}'; fi && cd '${safeDir}' && if docker compose version >/dev/null 2>&1; then docker compose up -d --build; elif command -v docker-compose >/dev/null 2>&1; then docker-compose up -d --build; else echo 'docker compose no disponible' >&2; exit 1; fi"`;
    const output = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: cmd,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: true,
        timeoutMs: 180000
    });
    return { vmName: targetVm, repoUrl: cleanRepo, output };
}

async function listDevBranches() {
    const devState = readDevBranchState();
    const appsState = readAppsState();
    const branches = [];
    let updated = false;
    for (const [appId, entry] of Object.entries(devState.apps || {})) {
        if (!entry || !entry.repoDir || !entry.vmName || !entry.branch || !entry.baseBranch) {
            continue;
        }
        const status = getDevBranchStatus(entry);
        if (status !== entry.status) {
            entry.status = status;
            updated = true;
        }
        let changes = [];
        let commits = [];
        let statusLines = [];
        try {
            const targetCreds = await resolveVmSshCredentials(entry.vmName, {});
            const info = await getDevBranchChanges(targetCreds, entry.repoDir, entry.baseBranch, entry.branch);
            changes = info.diff;
            statusLines = info.status;
            commits = info.commits;
        } catch (error) {
            changes = [`Error obteniendo cambios: ${error.message}`];
        }
        if (!changes.length && statusLines.length) {
            changes = statusLines.map(line => `WIP ${line}`);
        }
        if (!changes.length) {
            changes = ['Sin cambios'];
        }
        const app = appsState.apps[appId] || {};
        branches.push({
            appId,
            container: app.container || '',
            vmName: entry.vmName,
            repoDir: entry.repoDir,
            repoUrl: entry.repoUrl || '',
            baseBranch: entry.baseBranch,
            branch: entry.branch,
            status,
            expiresAt: entry.expiresAt || null,
            mergedAt: entry.mergedAt || null,
            changes,
            commits
        });
    }
    if (updated) {
        writeDevBranchState(devState);
    }
    return branches;
}

async function mergeDevBranch(appId) {
    const devState = readDevBranchState();
    const entry = devState.apps[appId];
    if (!entry) {
        throw new Error('Rama no encontrada');
    }
    if (!entry.repoDir || !entry.vmName || !entry.branch || !entry.baseBranch) {
        throw new Error('Datos incompletos de rama');
    }
    const targetCreds = await resolveVmSshCredentials(entry.vmName, {});
    const safeDir = escapeSingleQuotes(entry.repoDir);
    const safeBase = escapeSingleQuotes(entry.baseBranch);
    const safeBranch = escapeSingleQuotes(entry.branch);
    const cmd = `bash -lc "cd '${safeDir}' && git -c safe.directory='${safeDir}' fetch origin --prune >/dev/null 2>&1 || true; if git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/heads/${safeBranch}; then git -c safe.directory='${safeDir}' checkout '${safeBranch}'; elif git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/remotes/origin/${safeBranch}; then git -c safe.directory='${safeDir}' checkout -b '${safeBranch}' 'origin/${safeBranch}'; else git -c safe.directory='${safeDir}' checkout -b '${safeBranch}'; fi; if git -c safe.directory='${safeDir}' status --porcelain | grep -q .; then git -c safe.directory='${safeDir}' add -A && git -c safe.directory='${safeDir}' -c user.email='dev-access@local' -c user.name='dev-access' commit -m 'chore: auto-commit before merge'; fi; if git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/heads/${safeBase}; then git -c safe.directory='${safeDir}' checkout '${safeBase}'; elif git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/remotes/origin/${safeBase}; then git -c safe.directory='${safeDir}' checkout -b '${safeBase}' 'origin/${safeBase}'; else git -c safe.directory='${safeDir}' checkout -b '${safeBase}'; fi; if git -c safe.directory='${safeDir}' -c user.email='dev-access@local' -c user.name='dev-access' merge '${safeBranch}'; then true; else git -c safe.directory='${safeDir}' merge --abort || true; echo 'Conflicto de merge' 1>&2; exit 1; fi"`;
    const output = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: cmd,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 60000
    });
    entry.mergedAt = Date.now();
    entry.status = 'merged';
    devState.apps[appId] = entry;
    writeDevBranchState(devState);
    return { appId, output };
}

function buildCaddyDomainConfig(domains) {
    const lines = ['# Managed by vm-monitor', ''];
    (domains || [])
        .filter(entry => entry && entry.enabled)
        .forEach(entry => {
            const routes = Array.isArray(entry.routes) ? entry.routes.filter(route => route && route.path) : [];
            const directives = normalizeCaddyDirectives(entry.caddyDirectives || '');
            lines.push(`http://${entry.domain} {`);
            lines.push(`  redir https://{host}{uri} 308`);
            lines.push('}');
            lines.push('');
            lines.push(`https://${entry.domain} {`);
            if (directives) {
                directives.split('\n').forEach(line => {
                    lines.push(`  ${line}`);
                });
            }
            routes.forEach(route => {
                lines.push(`  handle ${route.path} {`);
                lines.push(`    reverse_proxy ${route.targetHost}:${route.targetPort}`);
                lines.push('  }');
            });
            if (entry.targetPath) {
                const safePath = entry.targetPath.endsWith('/') ? entry.targetPath : `${entry.targetPath}/`;
                lines.push(`  handle {`);
                lines.push(`    uri replace ^/ ${safePath}`);
                lines.push(`    reverse_proxy ${entry.targetHost}:${entry.targetPort}`);
                lines.push(`  }`);
            } else {
                if (routes.length) {
                    lines.push(`  handle {`);
                    lines.push(`    reverse_proxy ${entry.targetHost}:${entry.targetPort}`);
                    lines.push(`  }`);
                } else {
                    lines.push(`  reverse_proxy ${entry.targetHost}:${entry.targetPort}`);
                }
            }
            lines.push('}');
            lines.push('');
        });
    return lines.join('\n').trim() + '\n';
}

async function ensureCaddyImport() {
    const current = await runKeySshCommand({
        host: DOMAINS_SSH_HOST,
        user: DOMAINS_SSH_USER,
        keyPath: DOMAINS_SSH_KEY_PATH,
        command: `sudo -n cat '${DOMAINS_CADDYFILE}'`
    });
    if (String(current || '').includes(DOMAINS_CADDY_INCLUDE)) {
        return;
    }
    const nextContent = `${String(current || '').trim()}\n\nimport ${DOMAINS_CADDY_INCLUDE}\n`;
    const encoded = Buffer.from(nextContent, 'utf8').toString('base64');
    await runKeySshCommand({
        host: DOMAINS_SSH_HOST,
        user: DOMAINS_SSH_USER,
        keyPath: DOMAINS_SSH_KEY_PATH,
        command: `echo '${encoded}' | base64 -d | sudo -n tee '${DOMAINS_CADDYFILE}' >/dev/null`
    });
}

async function writeCaddyDomainsConfig(content) {
    const encoded = Buffer.from(content, 'utf8').toString('base64');
    await runKeySshCommand({
        host: DOMAINS_SSH_HOST,
        user: DOMAINS_SSH_USER,
        keyPath: DOMAINS_SSH_KEY_PATH,
        command: `echo '${encoded}' | base64 -d | sudo -n tee '${DOMAINS_CADDY_INCLUDE}' >/dev/null`
    });
}

async function applyCaddyDomainsConfig(content) {
    await ensureCaddyImport();
    await writeCaddyDomainsConfig(content);
    await runKeySshCommand({
        host: DOMAINS_SSH_HOST,
        user: DOMAINS_SSH_USER,
        keyPath: DOMAINS_SSH_KEY_PATH,
        command: `sudo -n caddy validate --config '${DOMAINS_CADDYFILE}'`
    });
    await runKeySshCommand({
        host: DOMAINS_SSH_HOST,
        user: DOMAINS_SSH_USER,
        keyPath: DOMAINS_SSH_KEY_PATH,
        command: `sudo -n systemctl reload caddy`
    });
}

function ensureVmDeployState(state, vmName) {
    if (!state.vms) {
        state.vms = {};
    }
    let updated = false;
    if (!state.vms[vmName] || typeof state.vms[vmName] !== 'object' || Array.isArray(state.vms[vmName])) {
        state.vms[vmName] = { selection: null, history: [], healthChecks: [] };
        return true;
    }
    const vmState = state.vms[vmName];
    if (vmState.path || vmState.composeFile) {
        state.vms[vmName] = {
            selection: { path: vmState.path || '', composeFile: vmState.composeFile || '' },
            history: [],
            healthChecks: []
        };
        return true;
    }
    if (!Object.prototype.hasOwnProperty.call(vmState, 'selection')) {
        vmState.selection = null;
        updated = true;
    }
    if (!Array.isArray(vmState.history)) {
        vmState.history = [];
        updated = true;
    }
    if (!Array.isArray(vmState.healthChecks)) {
        vmState.healthChecks = [];
        updated = true;
    }
    return updated;
}

function getDeploySelection(vmName) {
    const state = readDeployState();
    const updated = ensureVmDeployState(state, vmName);
    if (updated) {
        writeDeployState(state);
    }
    return state.vms[vmName].selection || null;
}

function setDeploySelection(vmName, selection) {
    const state = readDeployState();
    ensureVmDeployState(state, vmName);
    state.vms[vmName].selection = selection;
    writeDeployState(state);
}

function getDeployHistory(vmName) {
    const state = readDeployState();
    const updated = ensureVmDeployState(state, vmName);
    if (updated) {
        writeDeployState(state);
    }
    return state.vms[vmName].history || [];
}

function addDeployHistory(vmName, entry) {
    const state = readDeployState();
    ensureVmDeployState(state, vmName);
    const history = state.vms[vmName].history || [];
    history.unshift(entry);
    state.vms[vmName].history = history.slice(0, 50);
    writeDeployState(state);
}

function getHealthChecks(vmName) {
    const state = readDeployState();
    const updated = ensureVmDeployState(state, vmName);
    if (updated) {
        writeDeployState(state);
    }
    return state.vms[vmName].healthChecks || [];
}

function writeHealthChecks(vmName, checks) {
    const state = readDeployState();
    ensureVmDeployState(state, vmName);
    state.vms[vmName].healthChecks = checks;
    writeDeployState(state);
}

function isSafePath(value) {
    return /^\/[A-Za-z0-9._\/-]+$/.test(String(value || '').trim());
}

function isSafeContainerName(value) {
    return /^[a-zA-Z0-9][a-zA-Z0-9_.-]+$/.test(String(value || '').trim());
}

function isSafeGitRef(value) {
    return /^[A-Za-z0-9._\/-]+$/.test(String(value || '').trim());
}

function isSafeHealthUrl(value) {
    try {
        const url = new URL(String(value || '').trim());
        return url.protocol === 'http:' || url.protocol === 'https:';
    } catch (error) {
        return false;
    }
}

function createHistoryId() {
    return `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

function truncateOutput(value, limit = 4000) {
    const text = String(value || '');
    if (text.length <= limit) {
        return text;
    }
    return `${text.slice(0, limit)}\n...[salida truncada]`;
}

function requireDirectCredentials(credentials) {
    if (!credentials || !credentials.user || !credentials.password) {
        throw new Error('Se requieren credenciales SSH ingresadas por el usuario');
    }
}

function getStoredVmCredentials(vmName) {
    const state = readVmSshState();
    return state.vms[vmName] || null;
}

function setStoredVmCredentials(vmName, creds) {
    const state = readVmSshState();
    state.vms[vmName] = creds;
    writeVmSshState(state);
}

function clearStoredVmCredentials(vmName) {
    const state = readVmSshState();
    if (state.vms[vmName]) {
        delete state.vms[vmName];
        writeVmSshState(state);
    }
}

function normalizeVmCredentials(input = {}) {
    const user = String(input.user || '').trim();
    const password = input.password || '';
    const ip = String(input.ip || '').trim();
    const sudoPassword = input.sudoPassword || '';
    if (!user || !password) {
        return null;
    }
    if (!isValidUser(user)) {
        throw new Error('Usuario SSH inválido');
    }
    if (ip && !isValidIPv4(ip)) {
        throw new Error('IP inválida');
    }
    return { user, password, ip, sudoPassword };
}

async function resolveVmIp(vmName, overrideIp = null) {
    if (overrideIp && isValidIPv4(overrideIp)) {
        return overrideIp;
    }
    const vmInfo = await getVMInfo(vmName);
    if (vmInfo && vmInfo.ip && isValidIPv4(vmInfo.ip)) {
        return vmInfo.ip;
    }
    return null;
}

async function runSshCommand({ host, user, password, command, sudoPassword = null, requireSudo = false, timeoutMs = 20000 }) {
    if (!host || !user || !password) {
        throw new Error('Credenciales SSH incompletas');
    }
    if (!isValidIPv4(host)) {
        throw new Error('IP inválida');
    }
    if (!isValidUser(user)) {
        throw new Error('Usuario SSH inválido');
    }
    const passEsc = escapeSingleQuotes(password);
    let remoteCommand = command;
    if (requireSudo) {
        if (sudoPassword) {
            const sudoEsc = escapeSingleQuotes(sudoPassword);
            remoteCommand = `printf '%s\\n' '${sudoEsc}' | sudo -S -p '' ${remoteCommand}`;
        } else {
            remoteCommand = `sudo -n ${remoteCommand}`;
        }
    }
    const remoteEscaped = escapeForDoubleQuotes(remoteCommand);
    const sshCommand = `sshpass -p '${passEsc}' ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=6 ${user}@${host} \"${remoteEscaped}\"`;
    return await execCommand(sshCommand, timeoutMs);
}

async function runKeySshCommand({ host, user, keyPath, command, timeoutMs = 20000 }) {
    if (!host || !user || !keyPath) {
        throw new Error('Datos SSH incompletos');
    }
    if (!isValidIPv4(host)) {
        throw new Error('IP inválida');
    }
    if (!isValidUser(user)) {
        throw new Error('Usuario SSH inválido');
    }
    if (!isSafePath(keyPath)) {
        throw new Error('Ruta de llave inválida');
    }
    const keyEsc = escapeSingleQuotes(keyPath);
    const remoteEscaped = escapeForDoubleQuotes(command);
    const sshCommand = `ssh -i '${keyEsc}' -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8 ${user}@${host} \"${remoteEscaped}\"`;
    return await execCommand(sshCommand, timeoutMs);
}

async function resolveVmSshCredentials(vmName, requestData = {}) {
    const requested = (() => {
        try {
            return normalizeVmCredentials(requestData);
        } catch (error) {
            throw error;
        }
    })();
    const stored = getStoredVmCredentials(vmName);
    const defaults = DEFAULT_VM_SSH_CREDENTIALS[vmName] || null;

    const selected = requested || stored || defaults;
    if (!selected || !selected.user || !selected.password) {
        throw new Error('No hay credenciales SSH disponibles para esta VM');
    }

    const ipCandidate = [requestData.ip, selected.ip, stored?.ip, defaults?.ip].find(ip => isValidIPv4(ip));
    const host = await resolveVmIp(vmName, ipCandidate || null);
    if (!host) {
        throw new Error('No se pudo resolver IP de la VM');
    }

    return {
        host,
        user: selected.user,
        password: selected.password,
        sudoPassword: requestData.sudoPassword || selected.sudoPassword || selected.password,
        source: requested ? 'request' : (stored ? 'stored' : 'default')
    };
}

async function listVmProcesses(vmName, credentials) {
    const resolved = await resolveVmSshCredentials(vmName, credentials);
    const limit = Math.min(Math.max(parseInt(credentials.limit || 30, 10) || 30, 1), 200);
    const includePid = credentials.includePid ? parseInt(credentials.includePid, 10) : null;
    const psCommand = `ps -eo pid,user,pcpu,pmem,etime,args --sort=-pcpu --no-headers | head -n ${limit}`;
    const output = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: psCommand,
        sudoPassword: resolved.sudoPassword,
        requireSudo: false
    });

    const processes = output.split('\n').map(line => line.trim()).filter(Boolean).map(line => {
        const parts = line.split(/\s+/, 6);
        if (parts.length < 5) return null;
        const [pid, user, cpu, mem, etime, command] = parts;
        return {
            pid: parseInt(pid, 10),
            user,
            cpu: parseFloat(cpu),
            mem: parseFloat(mem),
            etime,
            command: command || ''
        };
    }).filter(Boolean);

    if (includePid && Number.isInteger(includePid)) {
        const alreadyIncluded = processes.some(proc => proc.pid === includePid);
        if (!alreadyIncluded) {
            try {
                const extraOutput = await runSshCommand({
                    host: resolved.host,
                    user: resolved.user,
                    password: resolved.password,
                    command: `ps -p ${includePid} -o pid,user,pcpu,pmem,etime,args --no-headers`,
                    sudoPassword: resolved.sudoPassword,
                    requireSudo: false
                });
                const extraLine = extraOutput.split('\n').map(line => line.trim()).filter(Boolean)[0];
                if (extraLine) {
                    const parts = extraLine.split(/\s+/, 6);
                    if (parts.length >= 5) {
                        const [pid, user, cpu, mem, etime, command] = parts;
                        processes.unshift({
                            pid: parseInt(pid, 10),
                            user,
                            cpu: parseFloat(cpu),
                            mem: parseFloat(mem),
                            etime,
                            command: command || ''
                        });
                    }
                }
            } catch (e) {
                // Si no existe el proceso, ignorar
            }
        }
    }

    return { host: resolved.host, processes, source: resolved.source };
}

async function killVmProcess(vmName, credentials, pid, signal) {
    const resolved = await resolveVmSshCredentials(vmName, credentials);
    if (!Number.isInteger(pid) || pid <= 1) {
        throw new Error('PID inválido');
    }
    const safeSignal = isValidSignal(signal) ? signal.toUpperCase() : 'TERM';
    const cmd = `kill -${safeSignal} ${pid}`;
    await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: cmd,
        sudoPassword: resolved.sudoPassword,
        requireSudo: true
    });
    return { host: resolved.host, source: resolved.source };
}

async function controlVmService(vmName, credentials, serviceName, action) {
    const resolved = await resolveVmSshCredentials(vmName, credentials);
    if (!isValidServiceName(serviceName)) {
        throw new Error('Nombre de servicio inválido');
    }
    const allowedActions = ['start', 'stop', 'restart', 'status'];
    const safeAction = allowedActions.includes(action) ? action : 'status';
    const cmd = `systemctl ${safeAction} ${serviceName}`;
    const output = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: cmd,
        sudoPassword: resolved.sudoPassword,
        requireSudo: true,
        timeoutMs: 180000
    });
    return { host: resolved.host, output, source: resolved.source };
}

async function createVmSleepProcess(vmName, credentials, seconds) {
    const resolved = await resolveVmSshCredentials(vmName, credentials);
    const sleepSeconds = parseInt(seconds, 10);
    if (!Number.isInteger(sleepSeconds) || sleepSeconds < 1 || sleepSeconds > 3600) {
        throw new Error('El tiempo debe estar entre 1 y 3600 segundos');
    }
    const cmd = `bash -lc "exec -a vm-monitor-sleep sleep ${sleepSeconds} >/tmp/vm-monitor-sleep-${Date.now()}.log 2>&1 & echo \\$!"`;
    const output = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: cmd,
        sudoPassword: resolved.sudoPassword,
        requireSudo: false
    });
    const pid = parseInt(String(output || '').trim(), 10);
    if (!pid || pid <= 0) {
        throw new Error('No se pudo obtener el PID del proceso');
    }
    return { host: resolved.host, pid, seconds: sleepSeconds, source: resolved.source };
}

async function listDockerContainers(vmName, credentials) {
    requireDirectCredentials(credentials);
    const resolved = await resolveVmSshCredentials(vmName, credentials);
    const cmd = `docker ps -a --format "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"`;
    const output = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: cmd,
        sudoPassword: resolved.sudoPassword,
        requireSudo: true
    });
    const containers = output.split('\n').map(line => line.trim()).filter(Boolean).map(line => {
        const parts = line.split('\t');
        return {
            id: parts[0] || '',
            name: parts[1] || '',
            image: parts[2] || '',
            status: parts[3] || '',
            ports: parts[4] || ''
        };
    });
    return { host: resolved.host, containers };
}

async function controlDockerContainer(vmName, credentials, container, action) {
    requireDirectCredentials(credentials);
    const resolved = await resolveVmSshCredentials(vmName, credentials);
    const safeAction = ['start', 'stop', 'restart'].includes(action) ? action : null;
    if (!safeAction) {
        throw new Error('Acción Docker inválida');
    }
    if (!isSafeContainerName(container)) {
        throw new Error('Nombre de contenedor inválido');
    }
    const cmd = `docker ${safeAction} ${container}`;
    const output = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: cmd,
        sudoPassword: resolved.sudoPassword,
        requireSudo: true
    });
    return { host: resolved.host, output };
}

async function getDockerLogs(vmName, credentials, container, tail) {
    requireDirectCredentials(credentials);
    const resolved = await resolveVmSshCredentials(vmName, credentials);
    if (!isSafeContainerName(container)) {
        throw new Error('Nombre de contenedor inválido');
    }
    const limit = Math.min(Math.max(parseInt(tail || 200, 10) || 200, 1), 2000);
    const cmd = `docker logs --tail ${limit} ${container}`;
    const output = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: cmd,
        sudoPassword: resolved.sudoPassword,
        requireSudo: true
    });
    return { host: resolved.host, logs: output };
}

async function execDockerCommand(vmName, credentials, container, command) {
    requireDirectCredentials(credentials);
    const resolved = await resolveVmSshCredentials(vmName, credentials);
    if (!isSafeContainerName(container)) {
        throw new Error('Nombre de contenedor inválido');
    }
    if (!command || !String(command).trim()) {
        throw new Error('Comando inválido');
    }
    const safeCommand = escapeSingleQuotes(command);
    const cmd = `docker exec ${container} sh -lc '${safeCommand}'`;
    const output = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: cmd,
        sudoPassword: resolved.sudoPassword,
        requireSudo: true
    });
    return { host: resolved.host, output };
}

async function discoverDeployRepos(vmName, credentials) {
    requireDirectCredentials(credentials);
    const resolved = await resolveVmSshCredentials(vmName, credentials);
    const listCmd = 'ls -d /home/* /home/*/* /opt/* /opt/*/* /srv/* /srv/*/* 2>/dev/null || true';
    const listOutput = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: listCmd,
        sudoPassword: resolved.sudoPassword,
        requireSudo: false
    });
    const candidates = Array.from(new Set(listOutput.split('\n').map(line => line.trim()).filter(Boolean)));
    const repos = [];
    for (const dir of candidates.slice(0, 200)) {
        if (!isSafePath(dir)) continue;
        const safeDir = escapeSingleQuotes(dir);
        const gitCheck = await runSshCommand({
            host: resolved.host,
            user: resolved.user,
            password: resolved.password,
            command: `test -d '${safeDir}/.git' && echo yes || echo no`,
            sudoPassword: resolved.sudoPassword,
            requireSudo: false
        });
        if (gitCheck.trim() !== 'yes') continue;
        const branch = await runSshCommand({
            host: resolved.host,
            user: resolved.user,
            password: resolved.password,
            command: `git -C '${safeDir}' rev-parse --abbrev-ref HEAD 2>/dev/null || echo ""`,
            sudoPassword: resolved.sudoPassword,
            requireSudo: false
        });
        let composeFile = '';
        for (const file of ['docker-compose.yml', 'docker-compose.yaml', 'compose.yml', 'compose.yaml']) {
            const fileCheck = await runSshCommand({
                host: resolved.host,
                user: resolved.user,
                password: resolved.password,
                command: `test -f '${safeDir}/${file}' && echo yes || echo no`,
                sudoPassword: resolved.sudoPassword,
                requireSudo: false
            });
            if (fileCheck.trim() === 'yes') {
                composeFile = `${dir}/${file}`;
                break;
            }
        }
        repos.push({
            path: dir,
            branch: (branch || '').trim(),
            composeFile: composeFile
        });
    }
    return { host: resolved.host, repos };
}

async function runDeploy(vmName, credentials, selection) {
    requireDirectCredentials(credentials);
    const resolved = await resolveVmSshCredentials(vmName, credentials);
    const path = selection?.path || '';
    const composeFile = selection?.composeFile || '';
    if (!path || !isSafePath(path)) {
        throw new Error('Ruta de proyecto inválida');
    }
    if (composeFile && !isSafePath(composeFile)) {
        throw new Error('Ruta de compose inválida');
    }
    if (composeFile && !composeFile.startsWith(path)) {
        throw new Error('El compose no pertenece al proyecto');
    }
    const safePath = escapeSingleQuotes(path);
    const composeArg = composeFile ? `-f '${escapeSingleQuotes(composeFile)}' up -d --build` : 'up -d --build';
    const cmd = `bash -lc "cd '${safePath}' && git pull && if docker compose version >/dev/null 2>&1; then docker compose ${composeArg}; elif command -v docker-compose >/dev/null 2>&1; then docker-compose ${composeArg}; else echo 'docker compose no disponible' >&2; exit 1; fi"`;
    const output = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: cmd,
        sudoPassword: resolved.sudoPassword,
        requireSudo: true
    });
    return { host: resolved.host, output };
}

async function getGitHead(vmName, credentials, repoPath) {
    requireDirectCredentials(credentials);
    if (!repoPath || !isSafePath(repoPath)) {
        return '';
    }
    const resolved = await resolveVmSshCredentials(vmName, credentials);
    const safePath = escapeSingleQuotes(repoPath);
    const cmd = `bash -lc "cd '${safePath}' && git rev-parse HEAD 2>/dev/null || echo ''"`;
    const output = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: cmd,
        sudoPassword: resolved.sudoPassword,
        requireSudo: false
    });
    return (output || '').trim();
}

async function getGitBranch(vmName, credentials, repoPath) {
    requireDirectCredentials(credentials);
    if (!repoPath || !isSafePath(repoPath)) {
        return '';
    }
    const resolved = await resolveVmSshCredentials(vmName, credentials);
    const safePath = escapeSingleQuotes(repoPath);
    const cmd = `bash -lc "cd '${safePath}' && git rev-parse --abbrev-ref HEAD 2>/dev/null || echo ''"`;
    const output = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: cmd,
        sudoPassword: resolved.sudoPassword,
        requireSudo: false
    });
    return (output || '').trim();
}

async function runRollback(vmName, credentials, selection, targetSha, branch) {
    requireDirectCredentials(credentials);
    const resolved = await resolveVmSshCredentials(vmName, credentials);
    const path = selection?.path || '';
    const composeFile = selection?.composeFile || '';
    if (!path || !isSafePath(path)) {
        throw new Error('Ruta de proyecto inválida');
    }
    if (!targetSha || !isSafeGitRef(targetSha)) {
        throw new Error('Commit inválido para rollback');
    }
    if (composeFile && !isSafePath(composeFile)) {
        throw new Error('Ruta de compose inválida');
    }
    if (composeFile && !composeFile.startsWith(path)) {
        throw new Error('El compose no pertenece al proyecto');
    }
    const safePath = escapeSingleQuotes(path);
    const safeSha = escapeSingleQuotes(targetSha);
    const composeArg = composeFile ? `-f '${escapeSingleQuotes(composeFile)}' up -d --build` : 'up -d --build';
    const safeBranch = branch && branch !== 'HEAD' && isSafeGitRef(branch) ? branch : '';
    const branchCmd = safeBranch ? `git checkout ${escapeSingleQuotes(safeBranch)}` : '';
    const gitCmd = `bash -lc "cd '${safePath}' && ${branchCmd ? `${branchCmd} && ` : ''}git reset --hard ${safeSha}"`;
    const gitOutput = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: gitCmd,
        sudoPassword: resolved.sudoPassword,
        requireSudo: false
    });
    const composeCmd = `bash -lc "cd '${safePath}' && if docker compose version >/dev/null 2>&1; then docker compose ${composeArg}; elif command -v docker-compose >/dev/null 2>&1; then docker-compose ${composeArg}; else echo 'docker compose no disponible' >&2; exit 1; fi"`;
    let composeOutput = '';
    try {
        composeOutput = await runSshCommand({
            host: resolved.host,
            user: resolved.user,
            password: resolved.password,
            command: composeCmd,
            sudoPassword: resolved.sudoPassword,
            requireSudo: false,
            timeoutMs: 180000
        });
    } catch (error) {
        try {
            composeOutput = await runSshCommand({
                host: resolved.host,
                user: resolved.user,
                password: resolved.password,
                command: composeCmd,
                sudoPassword: resolved.sudoPassword,
                requireSudo: true,
                timeoutMs: 180000
            });
        } catch (error2) {
            throw new Error([error.message, error2.message].filter(Boolean).join('\n'));
        }
    }
    const output = [gitOutput, composeOutput].filter(Boolean).join('\n');
    return { host: resolved.host, output };
}

function normalizeHealthCheckInput(data, existing = {}) {
    const name = String(data?.name || existing.name || '').trim();
    if (!name) {
        throw new Error('Nombre requerido');
    }
    const url = String(data?.url || existing.url || '').trim();
    if (!isSafeHealthUrl(url)) {
        throw new Error('URL inválida');
    }
    const method = String(data?.method || existing.method || 'GET').toUpperCase();
    if (!['GET', 'HEAD'].includes(method)) {
        throw new Error('Método inválido');
    }
    const timeoutRaw = parseInt(data?.timeoutMs || data?.timeout || existing.timeoutMs || 5000, 10);
    const timeoutMs = Math.min(Math.max(timeoutRaw || 5000, 1000), 30000);
    return {
        id: existing.id || createHistoryId(),
        name,
        url,
        method,
        timeoutMs,
        lastResult: existing.lastResult || null
    };
}

function performHealthCheckRequest(check) {
    return new Promise(resolve => {
        const startTime = Date.now();
        let urlObj;
        try {
            urlObj = new URL(check.url);
        } catch (error) {
            resolve({
                ok: false,
                status: null,
                durationMs: 0,
                error: 'URL inválida',
                timestamp: new Date().toISOString()
            });
            return;
        }
        const client = urlObj.protocol === 'https:' ? https : http;
        const options = {
            method: check.method || 'GET',
            hostname: urlObj.hostname,
            port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80),
            path: `${urlObj.pathname}${urlObj.search}`,
            headers: { 'User-Agent': 'vm-monitor' }
        };
        const req = client.request(options, res => {
            res.on('data', () => {});
            res.on('end', () => {});
            const durationMs = Date.now() - startTime;
            resolve({
                ok: res.statusCode >= 200 && res.statusCode < 400,
                status: res.statusCode || null,
                durationMs,
                timestamp: new Date().toISOString()
            });
        });
        req.on('error', error => {
            const durationMs = Date.now() - startTime;
            resolve({
                ok: false,
                status: null,
                durationMs,
                error: error.message,
                timestamp: new Date().toISOString()
            });
        });
        req.setTimeout(check.timeoutMs || 5000, () => {
            req.destroy(new Error('Timeout'));
        });
        req.end();
    });
}

async function getVmWireGuardStatus(vmName, requestData = {}) {
    const resolved = await resolveVmSshCredentials(vmName, requestData);
    const dumpOutput = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: 'wg show all dump',
        sudoPassword: resolved.sudoPassword,
        requireSudo: true
    });

    const interfacesMap = {};
    const lines = dumpOutput.split('\n').map(line => line.trim()).filter(Boolean);
    for (const line of lines) {
        const parts = line.split('\t');
        if (parts.length === 5) {
            const [iface, privateKey, publicKey, listenPort, fwmark] = parts;
            if (!iface) continue;
            interfacesMap[iface] = {
                name: iface,
                publicKey: publicKey || '',
                listenPort: listenPort && listenPort !== '0' ? listenPort : '',
                fwmark: fwmark && fwmark !== 'off' ? fwmark : '',
                peers: [],
                addresses: []
            };
        } else if (parts.length >= 8) {
            const [iface, publicKey, presharedKey, endpoint, allowedIps, latestHandshake, transferRx, transferTx, persistentKeepalive] = parts;
            if (!iface) continue;
            if (!interfacesMap[iface]) {
                interfacesMap[iface] = {
                    name: iface,
                    publicKey: '',
                    listenPort: '',
                    fwmark: '',
                    peers: [],
                    addresses: []
                };
            }
            interfacesMap[iface].peers.push({
                publicKey: publicKey || '',
                presharedKey: presharedKey && presharedKey !== '(none)' ? presharedKey : '',
                endpoint: endpoint && endpoint !== '(none)' ? endpoint : '',
                allowedIps: allowedIps || '',
                latestHandshake: latestHandshake || '',
                transferRx: transferRx || '',
                transferTx: transferTx || '',
                persistentKeepalive: persistentKeepalive && persistentKeepalive !== 'off' ? persistentKeepalive : ''
            });
        }
    }

    if (Object.keys(interfacesMap).length === 0) {
        return { host: resolved.host, interfaces: [], source: resolved.source };
    }

    const addrOutput = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: 'ip -o addr show',
        sudoPassword: resolved.sudoPassword,
        requireSudo: false
    });
    const addrLines = addrOutput.split('\n').map(line => line.trim()).filter(Boolean);
    for (const line of addrLines) {
        const parts = line.split(/\s+/);
        if (parts.length < 4) continue;
        const iface = parts[1];
        const family = parts[2];
        const addrWithPrefix = parts[3];
        if (!interfacesMap[iface]) continue;
        const [addr, prefix] = addrWithPrefix.split('/');
        interfacesMap[iface].addresses.push({
            family,
            address: addr,
            prefix: prefix || ''
        });
    }

    return {
        host: resolved.host,
        interfaces: Object.values(interfacesMap),
        source: resolved.source
    };
}

// ==================== WIREGUARD STORAGE ====================
const WG_DATA_DIR = path.join(__dirname, 'data');
const WG_STATE_FILE = path.join(WG_DATA_DIR, 'wireguard.json');

function ensureWireGuardStateFile() {
    if (!fs.existsSync(WG_DATA_DIR)) {
        fs.mkdirSync(WG_DATA_DIR, { recursive: true });
    }
    if (!fs.existsSync(WG_STATE_FILE)) {
        fs.writeFileSync(WG_STATE_FILE, JSON.stringify({ interfaces: [] }, null, 2));
    }
}

function readWireGuardState() {
    ensureWireGuardStateFile();
    try {
        const raw = fs.readFileSync(WG_STATE_FILE, 'utf8');
        const parsed = JSON.parse(raw);
        if (!parsed.interfaces) {
            parsed.interfaces = [];
        }
        return parsed;
    } catch (error) {
        console.error('[WireGuard] Error leyendo estado:', error.message);
        return { interfaces: [] };
    }
}

function writeWireGuardState(state) {
    ensureWireGuardStateFile();
    fs.writeFileSync(WG_STATE_FILE, JSON.stringify(state, null, 2));
}

function parseWireGuardConfigContent(content) {
    const result = {
        address: '',
        listenPort: '',
        privateKey: '',
        peers: []
    };
    if (!content) return result;

    const lines = content.split('\n');
    let section = '';
    let currentPeer = null;

    const pushPeer = () => {
        if (currentPeer && currentPeer.publicKey) {
            result.peers.push(currentPeer);
        }
        currentPeer = null;
    };

    for (const rawLine of lines) {
        let line = rawLine.trim();
        if (!line) continue;
        if (line.startsWith('#') || line.startsWith(';')) continue;
        line = line.split('#')[0].split(';')[0].trim();
        if (!line) continue;

        if (line.startsWith('[') && line.endsWith(']')) {
            const nextSection = line.slice(1, -1).toLowerCase();
            if (section === 'peer') {
                pushPeer();
            }
            section = nextSection;
            if (section === 'peer') {
                currentPeer = { publicKey: '', allowedIPs: [], endpoint: '', persistentKeepalive: '' };
            }
            continue;
        }

        const parts = line.split('=');
        if (parts.length < 2) continue;
        const key = parts[0].trim().toLowerCase();
        const value = parts.slice(1).join('=').trim();

        if (section === 'interface') {
            if (key === 'address' && value) {
                const first = value.split(',')[0].trim();
                result.address = first;
            }
            if (key === 'listenport' && value) {
                result.listenPort = value;
            }
            if (key === 'privatekey' && value) {
                result.privateKey = value;
            }
        } else if (section === 'peer' && currentPeer) {
            if (key === 'publickey' && value) {
                currentPeer.publicKey = value;
            }
            if (key === 'allowedips' && value) {
                currentPeer.allowedIPs = value.split(',').map(v => v.trim()).filter(Boolean);
            }
            if (key === 'endpoint' && value) {
                currentPeer.endpoint = value;
            }
            if (key === 'persistentkeepalive' && value) {
                currentPeer.persistentKeepalive = value;
            }
        }
    }

    if (section === 'peer') {
        pushPeer();
    }
    return result;
}

async function syncWireGuardStateFromSystem() {
    let filesOutput = '';
    try {
        filesOutput = await execCommand('sudo /bin/ls /etc/wireguard 2>/dev/null || true');
    } catch (error) {
        return;
    }
    const files = filesOutput
        .split('\n')
        .map(line => line.trim())
        .filter(line => line && line.endsWith('.conf'));
    if (files.length === 0) return;

    const state = readWireGuardState();
    let changed = false;

    for (const filePath of files) {
        const ifaceName = sanitizeInterfaceName(path.basename(filePath, '.conf'));
        if (!ifaceName) continue;

        const content = await readWireGuardConfig(ifaceName);
        if (!content) continue;
        const parsed = parseWireGuardConfigContent(content);

        let iface = state.interfaces.find(i => i.name === ifaceName);
        if (!iface) {
            iface = {
                name: ifaceName,
                peers: [],
                createdAt: new Date().toISOString()
            };
            state.interfaces.push(iface);
            changed = true;
        }

        if (parsed.address && !iface.address) {
            const normalized = normalizeInterfaceAddress(parsed.address);
            if (normalized) {
                iface.address = normalized.serverAddress;
                iface.networkCidr = normalized.networkCidr;
                changed = true;
            }
        }
        if (parsed.listenPort && !iface.listenPort) {
            const port = parseInt(parsed.listenPort, 10);
            if (!Number.isNaN(port)) {
                iface.listenPort = port;
                changed = true;
            }
        }
        if (parsed.privateKey && !iface.privateKey) {
            iface.privateKey = parsed.privateKey;
            changed = true;
        }
        if (!iface.publicKey && (iface.privateKey || parsed.privateKey)) {
            const keySource = iface.privateKey || parsed.privateKey;
            try {
                const pub = await execCommand(`printf '%s' '${escapeSingleQuotes(keySource)}' | wg pubkey`);
                if (pub) {
                    iface.publicKey = pub.trim();
                    changed = true;
                }
            } catch (error) {
                // Ignorar si no se puede generar la pública
            }
        }

        iface.peers = Array.isArray(iface.peers) ? iface.peers : [];
        const peerMap = new Map(iface.peers.map(peer => [peer.publicKey, peer]));

        for (const peer of parsed.peers || []) {
            if (!peer.publicKey) continue;
            const existing = peerMap.get(peer.publicKey);
            const hasSapflowfront = (peer.allowedIPs || []).includes('10.8.0.2/32');
            if (!existing) {
                iface.peers.push({
                    name: hasSapflowfront ? 'sapflowfront' : peer.publicKey.substring(0, 10),
                    publicKey: peer.publicKey,
                    allowedIPs: peer.allowedIPs || [],
                    endpoint: peer.endpoint || '',
                    persistentKeepalive: peer.persistentKeepalive || '',
                    deviceHost: '',
                    deviceUser: '',
                    clientPrivateKey: '',
                    clientPublicKey: peer.publicKey
                });
                changed = true;
            } else {
                if ((!existing.name || existing.name === existing.publicKey?.substring(0, 10)) && hasSapflowfront) {
                    existing.name = 'sapflowfront';
                    changed = true;
                }
                if ((!existing.allowedIPs || existing.allowedIPs.length === 0) && peer.allowedIPs && peer.allowedIPs.length) {
                    existing.allowedIPs = peer.allowedIPs;
                    changed = true;
                }
                if (!existing.endpoint && peer.endpoint) {
                    existing.endpoint = peer.endpoint;
                    changed = true;
                }
                if (!existing.persistentKeepalive && peer.persistentKeepalive) {
                    existing.persistentKeepalive = peer.persistentKeepalive;
                    changed = true;
                }
            }
        }
    }

    if (changed) {
        state.interfaces.forEach(iface => {
            iface.updatedAt = new Date().toISOString();
        });
        writeWireGuardState(state);
    }
}

function sanitizeInterfaceName(name) {
    return String(name || '').trim().replace(/[^a-zA-Z0-9_-]/g, '');
}

function ipToInt(ip) {
    return ip.split('.').reduce((acc, oct) => (acc << 8) + (parseInt(oct, 10) || 0), 0) >>> 0;
}

function intToIp(int) {
    return [
        (int >>> 24) & 255,
        (int >>> 16) & 255,
        (int >>> 8) & 255,
        int & 255
    ].join('.');
}

function subnetMaskToCidr(mask) {
    const parts = mask.split('.').map(n => parseInt(n, 10));
    if (parts.length !== 4 || parts.some(n => isNaN(n))) {
        return null;
    }
    return parts.reduce((sum, part) => sum + part.toString(2).split('1').length - 1, 0);
}

function getNetworkAddress(ip, cidr) {
    const mask = cidr === 0 ? 0 : (~((1 << (32 - cidr)) - 1)) >>> 0;
    const ipInt = ipToInt(ip);
    return intToIp(ipInt & mask);
}

function normalizeInterfaceAddress(input) {
    const raw = String(input || '').trim();
    if (!raw) {
        return null;
    }
    let ip = raw;
    let cidr = 24;
    if (raw.includes('/')) {
        const [addr, cidrStr] = raw.split('/');
        ip = addr.trim();
        const parsed = parseInt(cidrStr, 10);
        cidr = Number.isInteger(parsed) ? parsed : 24;
    } else if (raw.includes(' ')) {
        const parts = raw.split(/\s+/);
        ip = parts[0].trim();
        const maskCidr = subnetMaskToCidr(parts[1]);
        cidr = maskCidr || 24;
    }
    const network = getNetworkAddress(ip, cidr);
    let serverIp = ip;
    if (ip === network) {
        const networkInt = ipToInt(network);
        serverIp = intToIp(networkInt + 1);
    }
    return {
        networkCidr: `${network}/${cidr}`,
        serverAddress: `${serverIp}/${cidr}`
    };
}

function parseAllowedIPs(value) {
    if (!value) return [];
    if (Array.isArray(value)) {
        return value.map(v => v.trim()).filter(v => v);
    }
    return String(value)
        .split(',')
        .map(v => v.trim())
        .filter(v => v);
}

function allocatePeerAddress(networkCidr, usedSet) {
    const [netIp, cidrStr] = String(networkCidr).split('/');
    const cidr = parseInt(cidrStr, 10) || 24;
    const networkInt = ipToInt(netIp);
    const maxHosts = Math.pow(2, 32 - cidr);
    for (let i = 2; i < maxHosts - 1; i += 1) {
        const candidate = `${intToIp(networkInt + i)}/32`;
        if (!usedSet.has(candidate)) {
            return candidate;
        }
    }
    return null;
}

function buildWireGuardConfig(iface) {
    let config = `[Interface]\n`;
    config += `Address = ${iface.address}\n`;
    if (iface.listenPort) {
        config += `ListenPort = ${iface.listenPort}\n`;
    }
    config += `PrivateKey = ${iface.privateKey}\n`;
    if (iface.dns) {
        config += `DNS = ${iface.dns}\n`;
    }
    if (iface.peers && iface.peers.length > 0) {
        iface.peers.forEach(peer => {
            config += `\n[Peer]\n`;
            config += `PublicKey = ${peer.publicKey}\n`;
            const allowed = peer.allowedIPs && peer.allowedIPs.length ? peer.allowedIPs.join(', ') : '';
            if (allowed) {
                config += `AllowedIPs = ${allowed}\n`;
            }
            if (peer.endpoint) {
                config += `Endpoint = ${peer.endpoint}\n`;
            }
            if (peer.persistentKeepalive) {
                config += `PersistentKeepalive = ${peer.persistentKeepalive}\n`;
            }
        });
    }
    return config.trim() + '\n';
}

async function writeWireGuardConfig(iface) {
    await execCommand('sudo mkdir -p /etc/wireguard');
    const tmpPath = `/tmp/wg-${iface.name}.conf`;
    fs.writeFileSync(tmpPath, buildWireGuardConfig(iface));
    await execCommand(`sudo mv ${tmpPath} /etc/wireguard/${iface.name}.conf`);
    await execCommand(`sudo chmod 600 /etc/wireguard/${iface.name}.conf`);
}

async function controlWireGuardInterface(ifaceName, action) {
    const cleanName = sanitizeInterfaceName(ifaceName);
    if (!cleanName) {
        return { success: false, error: 'Nombre de interfaz inválido' };
    }
    try {
        if (action === 'up') {
            const active = await execCommand(`systemctl is-active wg-quick@${cleanName} 2>/dev/null || echo "inactive"`);
            if (active.trim() === 'active') {
                await execCommand(`sudo systemctl restart wg-quick@${cleanName}`);
            } else {
                await execCommand(`sudo systemctl enable --now wg-quick@${cleanName}`);
            }
        } else if (action === 'down') {
            await execCommand(`sudo systemctl stop wg-quick@${cleanName}`);
        } else {
            return { success: false, error: 'Acción inválida' };
        }
        return { success: true };
    } catch (error) {
        return { success: false, error: error.message };
    }
}

async function readWireGuardConfig(ifaceName) {
    try {
        const content = await execCommand(`sudo cat /etc/wireguard/${ifaceName}.conf 2>/dev/null || echo ""`);
        return content;
    } catch (error) {
        return '';
    }
}

function formatHandshakeRelative(epochSeconds) {
    if (!epochSeconds || String(epochSeconds) === '0') {
        return 'Nunca';
    }
    const now = Math.floor(Date.now() / 1000);
    const diff = Math.max(0, now - parseInt(epochSeconds, 10));
    if (diff < 60) {
        return `${diff} seconds ago`;
    }
    if (diff < 3600) {
        return `${Math.floor(diff / 60)} minutes ago`;
    }
    if (diff < 86400) {
        return `${Math.floor(diff / 3600)} hours ago`;
    }
    return `${Math.floor(diff / 86400)} days ago`;
}

async function getWireGuardInterfaceInfo(interfaceName) {
    const cleanName = sanitizeInterfaceName(interfaceName);
    const state = readWireGuardState();
    const stateIface = state.interfaces.find(i => i.name === cleanName);
    let dumpOutput = '';
    try {
        dumpOutput = await execCommand(`sudo wg show ${cleanName} dump`);
    } catch (error) {
        dumpOutput = '';
    }
    let isUp = false;
    try {
        const active = await execCommand(`systemctl is-active wg-quick@${cleanName} 2>/dev/null || echo "inactive"`);
        isUp = active.trim() === 'active';
    } catch (error) {
        isUp = false;
    }

    let iface = stateIface ? { ...stateIface } : { name: cleanName, peers: [] };
    if (dumpOutput) {
        const lines = dumpOutput.split('\n').filter(l => l.trim());
        const ifaceLine = lines.shift();
        if (ifaceLine) {
            const parts = ifaceLine.split('\t');
            iface.publicKey = parts[1] || iface.publicKey;
            const listenPort = parseInt(parts[2], 10);
            if (!Number.isNaN(listenPort)) {
                iface.listenPort = listenPort;
            }
        }
        const peers = [];
        lines.forEach(line => {
            const parts = line.split('\t');
            if (parts.length < 8) return;
            const peerPublicKey = parts[0];
            const endpoint = parts[2] && parts[2] !== '(none)' ? parts[2] : '';
            const allowedIPs = parts[3] ? parts[3].split(',').map(v => v.trim()).filter(v => v) : [];
            const lastHandshake = formatHandshakeRelative(parts[4]);
            const transferRx = parseInt(parts[5], 10) || 0;
            const transferTx = parseInt(parts[6], 10) || 0;
            const persistentKeepalive = parts[7] && parts[7] !== 'off' ? parseInt(parts[7], 10) : null;
            const metaPeer = (stateIface && stateIface.peers || []).find(p => p.publicKey === peerPublicKey);
            peers.push({
                name: metaPeer?.name || peerPublicKey.substring(0, 10),
                publicKey: peerPublicKey,
                endpoint: endpoint,
                allowedIPs: allowedIPs,
                lastHandshake: lastHandshake,
                transferRx: transferRx,
                transferTx: transferTx,
                persistentKeepalive: persistentKeepalive,
                deviceHost: metaPeer?.deviceHost || '',
                deviceUser: metaPeer?.deviceUser || '',
                clientPrivateKey: metaPeer?.clientPrivateKey || '',
                clientPublicKey: metaPeer?.clientPublicKey || peerPublicKey
            });
        });
        iface.peers = peers;
    } else if (stateIface && stateIface.peers) {
        iface.peers = stateIface.peers;
    }
    iface.isUp = isUp;
    return iface;
}

async function getAllWireGuardInterfaces() {
    await syncWireGuardStateFromSystem();
    const state = readWireGuardState();
    const results = [];
    for (const iface of state.interfaces) {
        const info = await getWireGuardInterfaceInfo(iface.name);
        results.push({
            ...iface,
            ...info,
            peers: info.peers || iface.peers || []
        });
    }
    return results;
}

function mapWireGuardInterfaceToOpenVPN(iface) {
    const peers = iface.peers || [];
    const clients = peers.map(peer => ({
        name: peer.name || peer.publicKey.substring(0, 10),
        ip: peer.allowedIPs && peer.allowedIPs.length ? peer.allowedIPs[0] : '',
        bytesRx: peer.transferRx || 0,
        bytesTx: peer.transferTx || 0,
        connectedSince: peer.lastHandshake || '',
        isConnected: peer.lastHandshake && peer.lastHandshake !== 'Nunca' && peer.lastHandshake !== 'Never',
        publicKey: peer.publicKey,
        allowedIPs: peer.allowedIPs || [],
        endpoint: peer.endpoint || '',
        persistentKeepalive: peer.persistentKeepalive || null,
        lastHandshake: peer.lastHandshake || '',
        transferRx: peer.transferRx || 0,
        transferTx: peer.transferTx || 0
    }));
    return {
        name: iface.name,
        port: iface.listenPort || 51820,
        protocol: 'udp',
        dev: iface.name,
        server: iface.networkCidr || iface.address || '',
        ipAddress: iface.address || '',
        publicKey: iface.publicKey || '',
        clients: clients,
        peers: peers,
        isUp: iface.isUp || false
    };
}

async function createWireGuardInterface(name, config) {
    const ifaceName = sanitizeInterfaceName(name);
    if (!ifaceName) {
        return { success: false, error: 'Nombre de interfaz inválido' };
    }
    const state = readWireGuardState();
    if (state.interfaces.find(i => i.name === ifaceName)) {
        return { success: false, error: 'La interfaz ya existe' };
    }
    const normalized = normalizeInterfaceAddress(config.address || config.server || '');
    if (!normalized) {
        return { success: false, error: 'Dirección inválida' };
    }
    const listenPort = parseInt(config.listenPort || config.port || 51820, 10) || 51820;
    let privateKey = (config.privateKey || '').trim();
    if (!privateKey) {
        privateKey = (await execCommand('wg genkey')).trim();
    }
    const publicKey = (await execCommand(`printf '%s' '${privateKey}' | wg pubkey`)).trim();
    const iface = {
        name: ifaceName,
        address: normalized.serverAddress,
        networkCidr: normalized.networkCidr,
        listenPort: listenPort,
        dns: config.dns || '',
        privateKey: privateKey,
        publicKey: publicKey,
        serverEndpoint: config.serverEndpoint || '',
        peers: [],
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString()
    };
    state.interfaces.push(iface);
    writeWireGuardState(state);
    await writeWireGuardConfig(iface);
    await controlWireGuardInterface(ifaceName, 'up');
    return { success: true, interface: iface };
}

async function addWireGuardPeer(interfaceName, peerData) {
    const ifaceName = sanitizeInterfaceName(interfaceName);
    const state = readWireGuardState();
    const iface = state.interfaces.find(i => i.name === ifaceName);
    if (!iface) {
        return { success: false, error: 'Interfaz no encontrada' };
    }
    let publicKey = (peerData.publicKey || '').trim();
    let clientPrivateKey = (peerData.clientPrivateKey || '').trim();
    let clientPublicKey = (peerData.clientPublicKey || '').trim();
    if (!publicKey) {
        clientPrivateKey = clientPrivateKey || (await execCommand('wg genkey')).trim();
        clientPublicKey = clientPublicKey || (await execCommand(`printf '%s' '${clientPrivateKey}' | wg pubkey`)).trim();
        publicKey = clientPublicKey;
    }
    if (iface.peers.find(p => p.publicKey === publicKey)) {
        return { success: false, error: 'El peer ya existe' };
    }
    const used = new Set();
    iface.peers.forEach(peer => {
        (peer.allowedIPs || []).forEach(ip => used.add(ip));
    });
    let allowedIPs = parseAllowedIPs(peerData.allowedIPs);
    if (allowedIPs.length === 0) {
        const allocated = allocatePeerAddress(iface.networkCidr, used);
        if (!allocated) {
            return { success: false, error: 'No hay IPs disponibles' };
        }
        allowedIPs = [allocated];
    }
    const peer = {
        name: peerData.name || publicKey.substring(0, 10),
        publicKey: publicKey,
        allowedIPs: allowedIPs,
        endpoint: peerData.endpoint || '',
        persistentKeepalive: peerData.persistentKeepalive ? parseInt(peerData.persistentKeepalive, 10) : null,
        deviceHost: peerData.deviceHost || '',
        deviceUser: peerData.deviceUser || '',
        clientPrivateKey: clientPrivateKey,
        clientPublicKey: clientPublicKey || publicKey
    };
    iface.peers.push(peer);
    iface.updatedAt = new Date().toISOString();
    writeWireGuardState(state);
    await writeWireGuardConfig(iface);
    try {
        await execCommand(`sudo wg set ${ifaceName} peer ${publicKey} allowed-ips ${allowedIPs.join(',')}`);
    } catch (error) {
        // Ignorar si la interfaz no está arriba todavía
    }
    await controlWireGuardInterface(ifaceName, 'up');
    return { success: true, peer: peer, interface: iface };
}

async function updateWireGuardPeer(interfaceName, oldPublicKey, peerData) {
    const ifaceName = sanitizeInterfaceName(interfaceName);
    const state = readWireGuardState();
    const iface = state.interfaces.find(i => i.name === ifaceName);
    if (!iface) {
        return { success: false, error: 'Interfaz no encontrada' };
    }
    const idx = iface.peers.findIndex(p => p.publicKey === oldPublicKey);
    if (idx === -1) {
        return { success: false, error: 'Peer no encontrado' };
    }
    const updatedPublicKey = (peerData.publicKey || oldPublicKey || '').trim();
    const allowedIPs = parseAllowedIPs(peerData.allowedIPs);
    const peer = iface.peers[idx];
    peer.publicKey = updatedPublicKey;
    peer.allowedIPs = allowedIPs.length ? allowedIPs : peer.allowedIPs;
    peer.endpoint = peerData.endpoint || '';
    peer.persistentKeepalive = peerData.persistentKeepalive ? parseInt(peerData.persistentKeepalive, 10) : null;
    peer.name = peerData.name || peer.name;
    peer.deviceHost = peerData.deviceHost || peer.deviceHost || '';
    peer.deviceUser = peerData.deviceUser || peer.deviceUser || '';
    iface.updatedAt = new Date().toISOString();
    iface.peers[idx] = peer;
    writeWireGuardState(state);
    try {
        if (oldPublicKey && oldPublicKey !== updatedPublicKey) {
            await execCommand(`sudo wg set ${ifaceName} peer ${oldPublicKey} remove`);
        }
        await execCommand(`sudo wg set ${ifaceName} peer ${updatedPublicKey} allowed-ips ${peer.allowedIPs.join(',')}`);
        if (peer.endpoint) {
            await execCommand(`sudo wg set ${ifaceName} peer ${updatedPublicKey} endpoint ${peer.endpoint}`);
        }
        if (peer.persistentKeepalive) {
            await execCommand(`sudo wg set ${ifaceName} peer ${updatedPublicKey} persistent-keepalive ${peer.persistentKeepalive}`);
        }
    } catch (error) {
        // Continuar, se aplicará con restart
    }
    await writeWireGuardConfig(iface);
    await controlWireGuardInterface(ifaceName, 'up');
    return { success: true, peer: peer };
}

async function removeWireGuardPeer(interfaceName, publicKey) {
    const ifaceName = sanitizeInterfaceName(interfaceName);
    const state = readWireGuardState();
    const iface = state.interfaces.find(i => i.name === ifaceName);
    if (!iface) {
        return { success: false, error: 'Interfaz no encontrada' };
    }
    const idx = iface.peers.findIndex(p => p.publicKey === publicKey);
    if (idx === -1) {
        return { success: false, error: 'Peer no encontrado' };
    }
    iface.peers.splice(idx, 1);
    iface.updatedAt = new Date().toISOString();
    writeWireGuardState(state);
    try {
        await execCommand(`sudo wg set ${ifaceName} peer ${publicKey} remove`);
    } catch (error) {
        // Continuar
    }
    await writeWireGuardConfig(iface);
    await controlWireGuardInterface(ifaceName, 'up');
    return { success: true };
}

async function deleteWireGuardInterface(interfaceName) {
    const ifaceName = sanitizeInterfaceName(interfaceName);
    const state = readWireGuardState();
    const idx = state.interfaces.findIndex(i => i.name === ifaceName);
    if (idx === -1) {
        return { success: false, error: 'Interfaz no encontrada' };
    }
    state.interfaces.splice(idx, 1);
    writeWireGuardState(state);
    try {
        await execCommand(`sudo systemctl stop wg-quick@${ifaceName} 2>/dev/null || true`);
        await execCommand(`sudo rm -f /etc/wireguard/${ifaceName}.conf`);
    } catch (error) {
        // Ignorar
    }
    return { success: true };
}

// Obtener discos del sistema físico (KVM host)
async function getSystemDisks() {
    try {
        // Obtener todos los bloques del sistema usando lsblk (sin caracteres especiales)
        const output = await execCommand('lsblk -b -n -o NAME,SIZE,TYPE,MOUNTPOINT,FSTYPE,UUID 2>/dev/null');
        const lines = output.split('\n').filter(line => line.trim());
        
        const disks = [];
        const processedDevices = new Set();
        
        for (const line of lines) {
            // Limpiar caracteres especiales de lsblk (├─, └─, etc.)
            const cleanLine = line.replace(/[├└│─]/g, '').trim();
            if (!cleanLine) continue;
            
            const parts = cleanLine.split(/\s+/);
            if (parts.length < 3) continue;
            
            const name = parts[0];
            const sizeBytes = parseInt(parts[1]) || 0;
            const type = parts[2];
            const mountpoint = parts[3] || '';
            const fstype = parts[4] || '';
            const uuid = parts[5] || '';
            
            // Solo procesar discos físicos (no loops ni otros tipos)
            if (type === 'disk' || type === 'part') {
                // Saltar dispositivos loop
                if (name.startsWith('loop')) continue;
                
                const devicePath = `/dev/${name}`;
                
                // Evitar procesar el mismo dispositivo dos veces
                if (processedDevices.has(devicePath)) continue;
                processedDevices.add(devicePath);
                
                // Verificar si el dispositivo existe (solo para discos, no particiones)
                if (type === 'disk') {
                    try {
                        const exists = await execCommand(`test -b "${devicePath}" && echo "exists" || echo "not_exists"`);
                        if (exists !== 'exists') {
                            console.log(`[DEBUG] Dispositivo ${devicePath} no existe como bloque`);
                            continue;
                        }
                    } catch (e) {
                        console.log(`[DEBUG] Error verificando ${devicePath}:`, e.message);
                        continue;
                    }
                }
                
                // Verificar con blkid para más precisión
                let formatted = fstype.length > 0;
                let filesystem = fstype || null;
                let diskUuid = uuid || null;
                
                try {
                    const blkidOutput = await execCommand(`blkid "${devicePath}" 2>/dev/null || echo ""`);
                    if (blkidOutput.trim().length > 0) {
                        formatted = true;
                        const fsMatch = blkidOutput.match(/TYPE="([^"]+)"/);
                        const uuidMatch = blkidOutput.match(/UUID="([^"]+)"/);
                        if (fsMatch) filesystem = fsMatch[1];
                        if (uuidMatch) diskUuid = uuidMatch[1];
                    }
                } catch (e) {
                    // Si blkid falla, usar los datos de lsblk
                }
                
                // Verificar montaje correctamente
                let mounted = false;
                let mountpointValue = mountpoint || null;
                
                // Verificar que mountpoint sea una ruta válida (empieza con /)
                if (mountpoint && mountpoint.startsWith('/')) {
                    mounted = true;
                    mountpointValue = mountpoint;
                } else {
                    // Verificar con mount si realmente está montado
                    try {
                        const mountCheck = await execCommand(`mount | grep "^${devicePath}" || echo ""`);
                        if (mountCheck.trim().length > 0) {
                            const mountMatch = mountCheck.match(/on\s+(\S+)/);
                            if (mountMatch) {
                                mounted = true;
                                mountpointValue = mountMatch[1];
                            }
                        }
                    } catch (e) {
                        mounted = false;
                    }
                }
                
                const diskInfo = {
                    name: name,
                    path: devicePath,
                    sizeBytes: sizeBytes,
                    sizeGB: (sizeBytes / (1024 * 1024 * 1024)).toFixed(2),
                    type: type,
                    formatted: formatted,
                    filesystem: filesystem,
                    mounted: mounted,
                    mountpoint: mountpointValue,
                    uuid: diskUuid
                };
                
                // Identificar disco fantasma: existe pero no está formateado ni montado
                diskInfo.isGhost = !diskInfo.formatted && !diskInfo.mounted && sizeBytes > 0;
                
                disks.push(diskInfo);
            }
        }
        
        console.log(`[DEBUG] Discos encontrados: ${disks.length}`);
        return disks;
    } catch (error) {
        console.error('Error obteniendo discos del sistema:', error);
        return [];
    }
}

function parseLibvirtHostFromUri(uri) {
    if (!uri) return null;
    const cleaned = String(uri).trim();
    const matchSsh = cleaned.match(/qemu\+ssh:\/\/[^@]+@([^/:?]+)(?::\d+)?/i);
    if (matchSsh && matchSsh[1]) return matchSsh[1];
    const matchTcp = cleaned.match(/qemu\+tcp:\/\/([^/:?]+)(?::\d+)?/i);
    if (matchTcp && matchTcp[1]) return matchTcp[1];
    return null;
}

function parseNodeinfo(nodeinfoOutput) {
    const info = { cpus: null, memoryKiB: null };
    if (!nodeinfoOutput) return info;
    for (const line of nodeinfoOutput.split('\n')) {
        if (line.startsWith('CPU(s):')) {
            const value = parseInt(line.split(':')[1].trim(), 10);
            if (!isNaN(value)) info.cpus = value;
        }
        if (line.startsWith('Memory size:')) {
            const value = parseInt(line.split(':')[1].trim().split(' ')[0], 10);
            if (!isNaN(value)) info.memoryKiB = value;
        }
    }
    return info;
}

function formatMemoryFromKiB(kib) {
    if (!kib || kib <= 0) return 'N/A';
    const gb = kib / 1024 / 1024;
    return `${gb.toFixed(2)} GB`;
}

// Obtener información del sistema actual (KVM host remoto)
async function getSystemInfo() {
    try {
        const libvirtHost = parseLibvirtHostFromUri(process.env.LIBVIRT_DEFAULT_URI);
        const [virshHostname, nodeInfoOutput, hypervisor] = await Promise.all([
            execCommand('virsh hostname 2>/dev/null || hostname'),
            execCommand('virsh nodeinfo 2>/dev/null || true'),
            execCommand('virsh version 2>/dev/null | head -1 | awk \'{print $3}\' || true')
        ]);

        const parsedNode = parseNodeinfo(nodeInfoOutput || '');
        const hostname = (virshHostname || '').trim() || libvirtHost || 'KVM-Host';
        const cpuCores = parsedNode.cpus ? `${parsedNode.cpus} cores` : 'N/A';
        const totalRam = formatMemoryFromKiB(parsedNode.memoryKiB);

        return {
            id: 'kvm-local',
            name: `KVM-${hostname}`,
            status: 'online',
            description: `Servidor físico KVM (${hostname})`,
            ip: libvirtHost || 'N/A',
            cpu: cpuCores,
            ram: totalRam,
            disk: 'N/A',
            hostname: hostname,
            location: 'Local',
            hypervisor: hypervisor || 'QEMU/KVM'
        };
    } catch (error) {
        console.error('Error obteniendo información del sistema:', error);
        return {
            id: 'kvm-local',
            name: 'KVM-Host',
            status: 'online',
            description: 'Servidor físico KVM',
            ip: 'N/A',
            cpu: 'N/A',
            ram: 'N/A',
            disk: 'N/A',
            hostname: 'unknown',
            location: 'Local',
            hypervisor: 'QEMU/KVM'
        };
    }
}

// Obtener lista de VMs usando virsh
async function getVMList() {
    try {
        const output = await execCommand('virsh list --all');
        const lines = output.split('\n').slice(2); // Saltar encabezados
        
        const vms = [];
        for (const line of lines) {
            if (!line.trim()) continue;
            
            const parts = line.trim().split(/\s+/);
            if (parts.length < 2) continue;
            
            const id = parts[0];
            const name = parts[1];
            const state = parts.slice(2).join(' ').toLowerCase();
            
            vms.push({
                id: id === '-' ? null : id,
                name: name,
                state: state.includes('running') ? 'running' : 
                       state.includes('shut') ? 'shut off' : state
            });
        }
        
        return vms;
    } catch (error) {
        console.error('Error obteniendo lista de VMs:', error);
        return [];
    }
}

// Obtener métricas en tiempo real usando virsh domstats
async function getVMMetrics(vmName) {
    try {
        const output = await execCommand(`virsh domstats ${vmName} 2>/dev/null`);
        const metrics = {};
        
        for (const line of output.split('\n')) {
            if (!line.trim() || line.includes('Domain:')) continue;
            const parts = line.trim().split('=');
            if (parts.length === 2) {
                const key = parts[0].trim();
                const value = parts[1].trim();
                metrics[key] = value;
            }
        }
        
        // Obtener información adicional de memoria usando dommemstat para obtener 'actual'
        let balloonActual = 0;
        try {
            const memstatOutput = await execCommand(`virsh dommemstat ${vmName} 2>/dev/null`);
            for (const line of memstatOutput.split('\n')) {
                if (line.startsWith('actual')) {
                    balloonActual = parseInt(line.split(/\s+/)[1]) || 0;
                    break;
                }
            }
        } catch (e) {
            // Si dommemstat falla, continuar sin actual
        }
        
        // Procesar métricas importantes
        const processed = {
            state: metrics['state.state'] || 'unknown',
            cpuTime: metrics['cpu.time'] ? parseInt(metrics['cpu.time']) : 0,
            cpuUser: metrics['cpu.user'] ? parseInt(metrics['cpu.user']) : 0,
            cpuSystem: metrics['cpu.system'] ? parseInt(metrics['cpu.system']) : 0,
            vcpuCurrent: metrics['vcpu.current'] ? parseInt(metrics['vcpu.current']) : 0,
            vcpuMaximum: metrics['vcpu.maximum'] ? parseInt(metrics['vcpu.maximum']) : 0,
            balloonCurrent: metrics['balloon.current'] ? parseInt(metrics['balloon.current']) : 0,
            balloonMaximum: metrics['balloon.maximum'] ? parseInt(metrics['balloon.maximum']) : 0,
            balloonRss: metrics['balloon.rss'] ? parseInt(metrics['balloon.rss']) : 0,
            balloonActual: balloonActual,
            lastUpdate: metrics['balloon.last-update'] ? parseInt(metrics['balloon.last-update']) : 0
        };

        // Obtener memoria máxima desde dominfo para evitar saltos de balloon.maximum
        let dominfoMaxKiB = 0;
        try {
            const dominfoOutput = await execCommand(`virsh dominfo ${vmName} 2>/dev/null`);
            for (const line of dominfoOutput.split('\n')) {
                if (line.startsWith('Max memory:')) {
                    const value = parseInt(line.split(':')[1].trim().split(' ')[0], 10);
                    if (!isNaN(value)) {
                        dominfoMaxKiB = value;
                    }
                    break;
                }
            }
        } catch (e) {
            // Si dominfo falla, continuar con balloon.maximum
        }

        if (dominfoMaxKiB > 0) {
            if (!processed.balloonMaximum || processed.balloonMaximum <= 0) {
                processed.balloonMaximum = dominfoMaxKiB;
            } else {
                const diff = Math.abs(processed.balloonMaximum - dominfoMaxKiB);
                if (diff > dominfoMaxKiB * 0.5) {
                    processed.balloonMaximum = dominfoMaxKiB;
                }
            }
        }
        
        // Intentar obtener memoria realmente utilizada desde el guest agent
        let guestMemoryUsed = 0;
        let guestMemoryTotal = 0;
        try {
            const guestMemOutput = await execCommand(`virsh qemu-agent-command ${vmName} '{"execute":"guest-get-memory-stats"}' 2>/dev/null`);
            const guestMemJson = JSON.parse(guestMemOutput);
            if (guestMemJson && guestMemJson.return) {
                // Obtener memoria total y utilizada desde el guest
                guestMemoryTotal = guestMemJson.return['total-memory'] || 0;
                guestMemoryUsed = guestMemoryTotal - (guestMemJson.return['free-memory'] || 0);
            }
        } catch (e) {
            // Si el guest agent no está disponible, continuar sin esta información
        }
        
        // Usar memoria del guest agent si está disponible (más precisa)
        // Si no, usar RSS (Resident Set Size) como mejor aproximación
        // Si RSS no está disponible o es 0, usar actual como fallback
        let memoryUsed = 0;
        if (guestMemoryUsed > 0 && guestMemoryTotal > 0) {
            // Convertir de bytes a KiB (guest agent devuelve en bytes)
            memoryUsed = Math.round(guestMemoryUsed / 1024);
            // Actualizar balloonMaximum con el total del guest si es diferente
            if (guestMemoryTotal > 0) {
                const guestTotalKiB = Math.round(guestMemoryTotal / 1024);
                if (guestTotalKiB > 0 && Math.abs(guestTotalKiB - processed.balloonMaximum) < guestTotalKiB * 0.1) {
                    // Si el total del guest es similar al máximo del balloon, usar el del guest
                    processed.balloonMaximum = guestTotalKiB;
                }
            }
        } else {
            // Usar RSS como mejor aproximación de memoria realmente utilizada
            memoryUsed = processed.balloonRss > 0 ? processed.balloonRss : 
                        (processed.balloonActual > 0 ? processed.balloonActual : processed.balloonCurrent);
            
            // Asegurar que no exceda el máximo (RSS puede incluir overhead y memoria compartida)
            if (processed.balloonMaximum > 0 && memoryUsed > processed.balloonMaximum) {
                memoryUsed = Math.min(memoryUsed, processed.balloonMaximum);
            }
            
            // Si RSS es 0 pero actual está disponible y es menor que el máximo, usar actual
            if (processed.balloonRss === 0 && processed.balloonActual > 0 && processed.balloonActual < processed.balloonMaximum) {
                memoryUsed = processed.balloonActual;
            }
        }
        
        // Calcular porcentajes usando la memoria realmente utilizada
        if (processed.balloonMaximum > 0) {
            processed.memoryUsagePercent = Math.round((memoryUsed / processed.balloonMaximum) * 100);
            processed.memoryRssPercent = processed.balloonRss > 0 ? 
                Math.round((Math.min(processed.balloonRss, processed.balloonMaximum) / processed.balloonMaximum) * 100) : 0;
        }
        
        // Convertir tiempos a formato legible
        processed.cpuTimeHours = (processed.cpuTime / 1000000000 / 3600).toFixed(2);
        processed.cpuUserHours = (processed.cpuUser / 1000000000 / 3600).toFixed(2);
        processed.cpuSystemHours = (processed.cpuSystem / 1000000000 / 3600).toFixed(2);
        
        // Convertir memoria de KiB a GB (1 GB = 1024 * 1024 KiB)
        // Usar memoria realmente utilizada (actual o RSS limitado) en lugar de asignada
        processed.memoryCurrentGB = (memoryUsed / 1024 / 1024).toFixed(2);
        processed.memoryMaximumGB = (processed.balloonMaximum / 1024 / 1024).toFixed(2);
        processed.memoryRssGB = processed.balloonRss > 0 ? 
            (Math.min(processed.balloonRss, processed.balloonMaximum) / 1024 / 1024).toFixed(2) : processed.memoryCurrentGB;
        
        return processed;
    } catch (error) {
        console.error(`Error obteniendo métricas de VM ${vmName}:`, error);
        return null;
    }
}

// Obtener información de vCPUs usando virsh vcpuinfo
async function getVMVcpuInfo(vmName) {
    try {
        const output = await execCommand(`virsh vcpuinfo ${vmName} 2>/dev/null`);
        const vcpus = [];
        let currentVcpu = null;
        
        for (const line of output.split('\n')) {
            if (line.startsWith('VCPU:')) {
                if (currentVcpu) vcpus.push(currentVcpu);
                currentVcpu = { vcpu: line.split(':')[1].trim() };
            } else if (line.startsWith('CPU:')) {
                currentVcpu.cpu = line.split(':')[1].trim();
            } else if (line.startsWith('State:')) {
                currentVcpu.state = line.split(':')[1].trim();
            } else if (line.startsWith('CPU time:')) {
                currentVcpu.cpuTime = line.split(':')[1].trim();
            } else if (line.startsWith('CPU Affinity:')) {
                currentVcpu.affinity = line.split(':')[1].trim();
            }
        }
        if (currentVcpu) vcpus.push(currentVcpu);
        
        return vcpus;
    } catch (error) {
        console.error(`Error obteniendo información de vCPU de VM ${vmName}:`, error);
        return [];
    }
}

// Obtener lista de discos de una VM usando virsh domblklist
async function getVMDisks(vmName) {
    try {
        const output = await execCommand(`virsh domblklist ${vmName} 2>/dev/null`);
        const disks = [];
        const lines = output.split('\n');
        
        // Saltar encabezados (líneas que contienen "Target" o "Source" o guiones)
        let startProcessing = false;
        for (const line of lines) {
            if (line.includes('Target') && line.includes('Source')) {
                startProcessing = true;
                continue;
            }
            if (!startProcessing || !line.trim() || line.match(/^-+$/)) continue;
            
            const parts = line.trim().split(/\s+/);
            if (parts.length >= 2) {
                const source = parts.slice(1).join(' ');
                const diskInfo = {
                    target: parts[0],
                    source: source
                };
                
                // Verificar si el disco existe físicamente
                if (source && !source.includes('cdrom') && !source.includes('floppy')) {
                    try {
                        // Verificar si el archivo/dispositivo existe
                        const exists = await execCommand(`test -e "${source}" && echo "exists" || echo "not_exists"`);
                        diskInfo.exists = exists === 'exists';
                        
                        if (diskInfo.exists) {
                            // Verificar si tiene sistema de archivos (formateado)
                            try {
                                const blkidOutput = await execCommand(`blkid "${source}" 2>/dev/null || echo ""`);
                                diskInfo.formatted = blkidOutput.trim().length > 0;
                                
                                if (diskInfo.formatted) {
                                    // Extraer información del sistema de archivos
                                    const fsMatch = blkidOutput.match(/TYPE="([^"]+)"/);
                                    const uuidMatch = blkidOutput.match(/UUID="([^"]+)"/);
                                    diskInfo.filesystem = fsMatch ? fsMatch[1] : 'unknown';
                                    diskInfo.uuid = uuidMatch ? uuidMatch[1] : null;
                                } else {
                                    diskInfo.filesystem = null;
                                    diskInfo.uuid = null;
                                }
                            } catch (e) {
                                diskInfo.formatted = false;
                                diskInfo.filesystem = null;
                            }
                            
                            // Verificar si está montado (en uso)
                            try {
                                const mountCheck = await execCommand(`mount | grep -c "${source}" || echo "0"`);
                                diskInfo.mounted = mountCheck.trim() !== '0';
                                
                                // También verificar en /proc/mounts
                                if (!diskInfo.mounted) {
                                    const procMountCheck = await execCommand(`grep -c "${source}" /proc/mounts 2>/dev/null || echo "0"`);
                                    diskInfo.mounted = procMountCheck.trim() !== '0';
                                }
                            } catch (e) {
                                diskInfo.mounted = false;
                            }
                            
                            // Verificar tamaño del disco
                            try {
                                const sizeOutput = await execCommand(`lsblk -b -n -o SIZE "${source}" 2>/dev/null || stat -c%s "${source}" 2>/dev/null || echo "0"`);
                                const sizeBytes = parseInt(sizeOutput.trim()) || 0;
                                diskInfo.sizeBytes = sizeBytes;
                                diskInfo.sizeGB = (sizeBytes / (1024 * 1024 * 1024)).toFixed(2);
                            } catch (e) {
                                diskInfo.sizeBytes = 0;
                                diskInfo.sizeGB = '0.00';
                            }
                            
                            // Identificar disco fantasma: existe pero no está formateado ni montado
                            diskInfo.isGhost = diskInfo.exists && !diskInfo.formatted && !diskInfo.mounted;
                        } else {
                            diskInfo.formatted = false;
                            diskInfo.mounted = false;
                            diskInfo.isGhost = false;
                            diskInfo.sizeBytes = 0;
                            diskInfo.sizeGB = '0.00';
                        }
                    } catch (e) {
                        // Si hay error verificando, asumir que no existe
                        diskInfo.exists = false;
                        diskInfo.formatted = false;
                        diskInfo.mounted = false;
                        diskInfo.isGhost = false;
                    }
                } else {
                    // Para cdrom/floppy, no aplicar verificaciones
                    diskInfo.exists = true;
                    diskInfo.formatted = false;
                    diskInfo.mounted = false;
                    diskInfo.isGhost = false;
                }
                
                disks.push(diskInfo);
            }
        }
        
        return disks;
    } catch (error) {
        console.error(`Error obteniendo discos de VM ${vmName}:`, error);
        return [];
    }
}

// Obtener lista de pools de almacenamiento usando virsh pool-list
async function getStoragePools() {
    try {
        const output = await execCommand(`virsh pool-list --all 2>/dev/null`);
        const pools = [];
        const lines = output.split('\n');
        
        // Saltar encabezados
        let startProcessing = false;
        for (const line of lines) {
            if (line.includes('Name') && line.includes('State')) {
                startProcessing = true;
                continue;
            }
            if (!startProcessing || !line.trim() || line.match(/^-+$/)) continue;
            
            const parts = line.trim().split(/\s+/);
            if (parts.length >= 2) {
                pools.push({
                    name: parts[0],
                    state: parts[1],
                    autostart: parts[2] || 'no'
                });
            }
        }
        
        return pools;
    } catch (error) {
        console.error('Error obteniendo pools de almacenamiento:', error);
        return [];
    }
}

// Obtener lista de volúmenes en un pool usando virsh vol-list
async function getPoolVolumes(poolName) {
    try {
        const output = await execCommand(`virsh vol-list ${poolName} 2>/dev/null`);
        const volumes = [];
        const lines = output.split('\n');
        
        // Saltar encabezados
        let startProcessing = false;
        for (const line of lines) {
            if (line.includes('Name') && line.includes('Path')) {
                startProcessing = true;
                continue;
            }
            if (!startProcessing || !line.trim() || line.match(/^-+$/)) continue;
            
            const parts = line.trim().split(/\s+/);
            if (parts.length >= 2) {
                volumes.push({
                    name: parts[0],
                    path: parts.slice(1).join(' ')
                });
            }
        }
        
        return volumes;
    } catch (error) {
        console.error(`Error obteniendo volúmenes del pool ${poolName}:`, error);
        return [];
    }
}

// Obtener interfaces de red de una VM usando virsh domiflist
async function getVMInterfaces(vmName) {
    try {
        const output = await execCommand(`virsh domiflist ${vmName} 2>/dev/null`);
        const interfaces = [];
        const lines = output.split('\n');
        
        // Saltar encabezados
        let startProcessing = false;
        for (const line of lines) {
            if (line.includes('Interface') && line.includes('Type') && line.includes('Source')) {
                startProcessing = true;
                continue;
            }
            if (!startProcessing || !line.trim() || line.match(/^-+$/)) continue;
            
            const parts = line.trim().split(/\s+/);
            if (parts.length >= 3) {
                interfaces.push({
                    interface: parts[0],
                    type: parts[1],
                    source: parts[2],
                    model: parts[3] || 'N/A',
                    mac: parts[4] || 'N/A'
                });
            }
        }
        
        return interfaces;
    } catch (error) {
        console.error(`Error obteniendo interfaces de red de VM ${vmName}:`, error);
        return [];
    }
}

// Obtener direcciones IP de una VM usando virsh domifaddr
async function getVMIPs(vmName) {
    try {
        const output = await execCommand(`virsh domifaddr ${vmName} 2>/dev/null`);
        const ips = [];
        const lines = output.split('\n');
        
        // Saltar encabezados
        let startProcessing = false;
        for (const line of lines) {
            if (line.includes('Name') && line.includes('MAC address')) {
                startProcessing = true;
                continue;
            }
            if (!startProcessing || !line.trim() || line.match(/^-+$/)) continue;
            
            const parts = line.trim().split(/\s+/);
            if (parts.length >= 2) {
                const ipInfo = parts[parts.length - 1]; // Última parte contiene IP/máscara
                const [ip, mask] = ipInfo.split('/');
                ips.push({
                    interface: parts[0],
                    mac: parts[1] || 'N/A',
                    ip: ip || 'N/A',
                    mask: mask || 'N/A'
                });
            }
        }
        
        return ips;
    } catch (error) {
        console.error(`Error obteniendo IPs de VM ${vmName}:`, error);
        return [];
    }
}

// Obtener lista de redes virtuales usando virsh net-list
async function getVirtualNetworks() {
    try {
        const output = await execCommand(`virsh net-list --all 2>/dev/null`);
        const networks = [];
        const lines = output.split('\n');
        
        // Saltar encabezados
        let startProcessing = false;
        for (const line of lines) {
            if (line.includes('Name') && line.includes('State')) {
                startProcessing = true;
                continue;
            }
            if (!startProcessing || !line.trim() || line.match(/^-+$/)) continue;
            
            const parts = line.trim().split(/\s+/);
            if (parts.length >= 2) {
                networks.push({
                    name: parts[0],
                    state: parts[1],
                    autostart: parts[2] || 'no',
                    persistent: parts[3] || 'N/A'
                });
            }
        }
        
        return networks;
    } catch (error) {
        console.error('Error obteniendo redes virtuales:', error);
        return [];
    }
}

// Configurar autostart de una VM
async function configureAutostart(vmName, enable) {
    try {
        const command = enable 
            ? `virsh autostart ${vmName}` 
            : `virsh autostart ${vmName} --disable`;
        await execCommand(command);
        return { success: true, message: `Autostart ${enable ? 'habilitado' : 'deshabilitado'} correctamente` };
    } catch (error) {
        console.error(`Error configurando autostart para VM ${vmName}:`, error);
        throw error;
    }
}

// Configurar número de CPUs de una VM
async function configureVCPUs(vmName, vcpuCount) {
    try {
        // Verificar que la VM esté apagada
        const vmInfo = await getVMInfo(vmName);
        if (vmInfo.state && vmInfo.state.toLowerCase() !== 'shut off') {
            throw new Error('La VM debe estar apagada para cambiar el número de CPUs');
        }
        
        const command = `virsh setvcpus ${vmName} ${vcpuCount} --config`;
        await execCommand(command);
        return { success: true, message: `Número de CPUs configurado a ${vcpuCount}` };
    } catch (error) {
        console.error(`Error configurando CPUs para VM ${vmName}:`, error);
        throw error;
    }
}

// Configurar memoria de una VM
async function configureMemory(vmName, memoryMB) {
    try {
        // Verificar que la VM esté apagada para cambios persistentes
        const vmInfo = await getVMInfo(vmName);
        const isRunning = vmInfo.state && vmInfo.state.toLowerCase() !== 'shut off';
        
        // Si está corriendo, usar --live para cambio en caliente, si no, --config para persistente
        const command = isRunning 
            ? `virsh setmem ${vmName} ${memoryMB}M --live`
            : `virsh setmem ${vmName} ${memoryMB}M --config`;
        
        await execCommand(command);
        return { 
            success: true, 
            message: `Memoria configurada a ${memoryMB}MB ${isRunning ? '(en caliente)' : '(persistente)'}` 
        };
    } catch (error) {
        console.error(`Error configurando memoria para VM ${vmName}:`, error);
        throw error;
    }
}

// ==================== FUNCIONES WIREGUARD ====================

// Obtener lista de interfaces WireGuard
async function getOpenVPNServers() {
    try {
        // Obtener servidores activos (usando systemctl)
        const activeOutput = await execCommand('systemctl list-units --type=service --state=running 2>/dev/null | grep "openvpn@" | sed "s/.*openvpn@\\(.*\\)\\.service.*/\\1/" || echo ""');
        const activeServers = activeOutput.split('\n').filter(s => s.trim()).map(s => s.trim());
        
        // Obtener todas las configuraciones (archivos .conf)
        let configFiles = [];
        try {
            // Intentar leer el directorio directamente
            try {
                const files = fs.readdirSync('/etc/openvpn');
                configFiles = files
                    .filter(file => file.endsWith('.conf'))
                    .map(file => file.replace('.conf', ''));
                console.log(`[OpenVPN] Encontrados ${configFiles.length} servidores en /etc/openvpn:`, configFiles);
            } catch (fsError) {
                // Si falla, usar sudo para listar
                try {
                    const dirOutput = await execCommand('sudo find /etc/openvpn -maxdepth 1 -name "*.conf" -type f -exec basename {} .conf \\; 2>/dev/null || echo ""');
                    if (dirOutput && dirOutput.trim()) {
                        const found = dirOutput.split('\n').filter(n => n.trim());
                        found.forEach(name => {
                            if (!configFiles.includes(name.trim())) {
                                configFiles.push(name.trim());
                            }
                        });
                    }
                } catch (dirError) {
                    console.error('[OpenVPN] Error leyendo directorio:', dirError.message);
                }
            }
        } catch (e) {
            console.error('[OpenVPN] Error general leyendo archivos de configuración:', e.message);
        }
        
        // Combinar y eliminar duplicados
        const allServers = [...new Set([...activeServers, ...configFiles])];
        return allServers;
    } catch (error) {
        console.error('Error obteniendo servidores OpenVPN:', error);
        return [];
    }
}

// Función auxiliar para convertir unidades a bytes
function convertToBytes(value, unit) {
    const units = {
        'B': 1,
        'KB': 1024,
        'MB': 1024 * 1024,
        'GB': 1024 * 1024 * 1024,
        'KiB': 1024,
        'MiB': 1024 * 1024,
        'GiB': 1024 * 1024 * 1024
    };
    return value * (units[unit] || 1);
}

// Obtener información detallada de un servidor OpenVPN
async function getOpenVPNServerInfo(serverName) {
    try {
        // Verificar si el servicio está activo
        const isActive = await execCommand(`systemctl is-active openvpn@${serverName} 2>/dev/null || echo "inactive"`);
        const isUp = isActive.trim() === 'active';
        
        // Leer archivo de configuración
        const configPath = `/etc/openvpn/${serverName}.conf`;
        let configContent = '';
        try {
            configContent = await execCommand(`sudo cat ${configPath} 2>/dev/null || echo ""`);
            if (!configContent || configContent.trim() === '') {
                return null;
            }
        } catch (e) {
            return null;
        }
        
        const info = {
            name: serverName,
            port: 1194,
            protocol: 'udp',
            dev: 'tun0',
            server: '10.8.0.0 255.255.255.0',
            clients: [],
            isUp: isUp
        };
        
        // Parsear configuración
        const lines = configContent.split('\n');
        
        for (const line of lines) {
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith('#')) continue;
            
            if (trimmed.startsWith('port ')) {
                info.port = parseInt(trimmed.replace('port ', '').trim()) || 1194;
            } else if (trimmed.startsWith('proto ')) {
                info.protocol = trimmed.replace('proto ', '').trim().toLowerCase();
            } else if (trimmed.startsWith('dev ')) {
                info.dev = trimmed.replace('dev ', '').trim();
            } else if (trimmed.startsWith('server ')) {
                info.server = trimmed.replace('server ', '').trim();
            } else if (trimmed.startsWith('client-config-dir ')) {
                info.clientConfigDir = trimmed.replace('client-config-dir ', '').trim();
            }
        }
        
        // Obtener clientes conectados desde logs o status file
        if (isUp) {
            try {
                // Intentar leer status file si existe
                const statusFile = `/var/log/openvpn/${serverName}-status.log`;
                const statusContent = await execCommand(`sudo cat ${statusFile} 2>/dev/null || echo ""`);
                if (statusContent) {
                    // Parsear clientes conectados
                    const statusLines = statusContent.split('\n');
                    let inClientsSection = false;
                    for (const line of statusLines) {
                        if (line.includes('CLIENT_LIST')) {
                            inClientsSection = true;
                            continue;
                        }
                        if (inClientsSection && line.trim() && !line.startsWith('ROUTING_TABLE')) {
                            const parts = line.split(',');
                            if (parts.length >= 4) {
                                const clientName = parts[0] || 'unknown';
                                const clientIP = parts[1] || '';
                                const bytesRx = parseInt(parts[2]) || 0;
                                const bytesTx = parseInt(parts[3]) || 0;
                                const connectedSince = parts[4] || '';
                                
                                info.clients.push({
                                    name: clientName,
                                    ip: clientIP,
                                    bytesRx: bytesRx,
                                    bytesTx: bytesTx,
                                    connectedSince: connectedSince,
                                    isConnected: true
                                });
                            }
                        }
                        if (line.includes('ROUTING_TABLE')) break;
                    }
                }
            } catch (e) {
                // Ignorar errores de lectura de status
            }
        }
        
        // Obtener clientes configurados desde client-config-dir o archivo
        if (info.clientConfigDir) {
            try {
                // Usar find para listar archivos de clientes
                const clientFiles = await execCommand(`sudo find ${info.clientConfigDir} -maxdepth 1 -name "*.conf" -type f -exec basename {} .conf \\; 2>/dev/null || echo ''`);
                if (clientFiles && clientFiles.trim() && !clientFiles.includes('basename:') && !clientFiles.includes('Pruebe') && !clientFiles.includes('falt')) {
                    const clientNames = clientFiles.split('\n').filter(n => {
                        const trimmed = n.trim();
                        return trimmed && 
                               !trimmed.includes('basename') && 
                               !trimmed.includes('Pruebe') &&
                               !trimmed.includes('falt') &&
                               !trimmed.includes('--help') &&
                               !trimmed.includes('find:');
                    });
                    clientNames.forEach(name => {
                        const trimmedName = name.trim();
                        if (trimmedName) {
                            const existing = info.clients.find(c => c.name === trimmedName);
                            if (!existing) {
                                info.clients.push({
                                    name: trimmedName,
                                    ip: '',
                                    bytesRx: 0,
                                    bytesTx: 0,
                                    connectedSince: '',
                                    isConnected: false
                                });
                            }
                        }
                    });
                }
            } catch (e) {
                // Ignorar errores
                console.log(`[OpenVPN] Error leyendo clientes de ${info.clientConfigDir}:`, e.message);
            }
        }
        
        return info;
    } catch (error) {
        console.error(`Error obteniendo información de servidor ${serverName}:`, error);
        return null;
    }
}

// Obtener todos los servidores OpenVPN con información completa
async function getAllOpenVPNServers() {
    try {
        const servers = await getOpenVPNServers();
        const serversInfo = await Promise.all(
            servers.map(server => getOpenVPNServerInfo(server))
        );
        return serversInfo.filter(info => info !== null);
    } catch (error) {
        console.error('Error obteniendo todos los servidores OpenVPN:', error);
        return [];
    }
}

// Activar servidor OpenVPN
async function enableOpenVPNServer(serverName) {
    try {
        // Verificar que el archivo de configuración existe
        const configPath = `/etc/openvpn/${serverName}.conf`;
        if (!fs.existsSync(configPath)) {
            return { 
                success: false, 
                message: `El archivo de configuración ${configPath} no existe. Crea el servidor primero.` 
            };
        }
        
        // Verificar que la configuración tiene certificados
        const configContent = fs.readFileSync(configPath, 'utf8');
        const hasCertificates = configContent.includes('ca ') && configContent.includes('cert ') && configContent.includes('key ');
        
        if (!hasCertificates) {
            // Intentar generar certificados automáticamente
            console.log(`[OpenVPN] Certificados faltantes para ${serverName}, generando...`);
            
            let easyrsaPath = null;
            try {
                const whichOutput = await execCommand('which easyrsa 2>/dev/null || which easy-rsa 2>/dev/null || echo ""');
                if (whichOutput && whichOutput.trim()) {
                    easyrsaPath = whichOutput.trim();
                } else {
                    const testPath = await execCommand('test -f /usr/share/easy-rsa/easyrsa && echo /usr/share/easy-rsa/easyrsa || echo ""');
                    if (testPath && testPath.trim()) {
                        easyrsaPath = testPath.trim();
                    }
                }
            } catch (e) {}
            
            if (easyrsaPath) {
                const pkiDir = '/etc/openvpn/pki';
                let pkiReady = false;
                try {
                    const testCa = await execCommand(`test -f ${pkiDir}/ca.crt && echo "ready" || echo ""`);
                    pkiReady = testCa.trim() === 'ready';
                } catch (e) {}
                
                if (!pkiReady) {
                    console.log(`[OpenVPN] PKI no está lista, inicializando para ${serverName}...`);
                    const initResult = await initializePKI(easyrsaPath);
                    if (initResult.success) {
                        pkiReady = true;
                        console.log(`[OpenVPN] PKI inicializada correctamente`);
                    } else {
                        console.error(`[OpenVPN] Error inicializando PKI: ${initResult.error}`);
                        return { 
                            success: false, 
                            message: `No se pudieron generar los certificados. Error: ${initResult.error}\n\nPara solucionarlo, ejecuta:\nsudo /home/fits/vm-monitor/setup-openvpn-sudoers.sh\n\nEsto configurará los permisos sudo necesarios para OpenVPN.` 
                        };
                    }
                }
                
                if (pkiReady) {
                    console.log(`[OpenVPN] Generando certificados para servidor ${serverName}...`);
                    const certResult = await generateServerCert(serverName, easyrsaPath, pkiDir);
                    if (certResult.success) {
                        console.log(`[OpenVPN] Certificados generados correctamente para ${serverName}`);
                        // Actualizar configuración con certificados
                        let newConfig = configContent;
                        
                        // Agregar certificados antes de la línea 'server'
                        const certLines = [];
                        if (!newConfig.includes('ca ')) {
                            certLines.push(`ca ${certResult.caPath}`);
                        }
                        if (!newConfig.includes('cert ')) {
                            certLines.push(`cert ${certResult.certPath}`);
                        }
                        if (!newConfig.includes('key ')) {
                            certLines.push(`key ${certResult.keyPath}`);
                        }
                        if (!newConfig.includes('dh ') && fs.existsSync(certResult.dhPath)) {
                            certLines.push(`dh ${certResult.dhPath}`);
                        }
                        
                        if (certLines.length > 0) {
                            // Insertar certificados antes de la línea 'server'
                            newConfig = newConfig.replace(/^(server )/m, certLines.join('\n') + '\n$1');
                        }
                        
                        const tempFile = `/tmp/ovpn-${serverName}-${Date.now()}.conf`;
                        fs.writeFileSync(tempFile, newConfig);
                        await execCommand(`sudo mv ${tempFile} ${configPath}`);
                        await execCommand(`sudo chmod 644 ${configPath}`);
                        console.log(`[OpenVPN] Configuración actualizada con certificados para ${serverName}`);
                    } else {
                        console.error(`[OpenVPN] Error generando certificados: ${certResult.error}`);
                    return { 
                        success: false, 
                        message: `No se pudieron generar los certificados del servidor. Error: ${certResult.error}\n\nEjecuta: sudo /home/fits/vm-monitor/setup-openvpn-sudoers.sh para configurar permisos.` 
                    };
                    }
                } else {
                    return { 
                        success: false, 
                        message: `La PKI no está lista y no se pudo inicializar.\n\nEjecuta: sudo /home/fits/vm-monitor/setup-openvpn-sudoers.sh para configurar permisos sudo.` 
                    };
                }
            } else {
                return { 
                    success: false, 
                    message: `easy-rsa no está disponible. Instala con: sudo apt install easy-rsa` 
                };
            }
        }
        
        await execCommand(`sudo systemctl start openvpn@${serverName} 2>&1`);
        return { success: true, message: `Servidor ${serverName} activado` };
    } catch (error) {
        const errorMsg = error.stderr || error.message || 'Error desconocido';
        console.error(`[OpenVPN] Error activando ${serverName}:`, errorMsg);
        
        // Mensaje más amigable
        let friendlyMsg = errorMsg;
        if (errorMsg.includes('control process exited')) {
            friendlyMsg = `El servidor no pudo iniciar.\n\nPosibles causas:\n1. Faltan certificados (se intentaron generar automáticamente)\n2. La configuración tiene errores\n3. El puerto está en uso\n4. Permisos sudo insuficientes\n\nSolución: Ejecuta "sudo /home/fits/vm-monitor/setup-openvpn-sudoers.sh" para configurar permisos.\n\nPara más detalles: sudo journalctl -xeu openvpn@${serverName}.service`;
        } else if (errorMsg.includes('password') || errorMsg.includes('contraseña') || errorMsg.includes('terminal is required')) {
            friendlyMsg = `Se requieren permisos sudo sin contraseña.\n\nEjecuta este comando para configurarlos:\nsudo /home/fits/vm-monitor/setup-openvpn-sudoers.sh\n\nLuego intenta activar el servidor nuevamente.`;
        }
        
        return { success: false, message: friendlyMsg };
    }
}

// Desactivar servidor OpenVPN
async function disableOpenVPNServer(serverName) {
    try {
        await execCommand(`sudo systemctl stop openvpn@${serverName} 2>&1`);
        return { success: true, message: `Servidor ${serverName} desactivado` };
    } catch (error) {
        return { success: false, message: error.message || 'Error desconocido al desactivar servidor' };
    }
}

// Obtener configuración de un servidor OpenVPN
async function getOpenVPNConfig(serverName) {
    try {
        const configPath = `/etc/openvpn/${serverName}.conf`;
        const config = await execCommand(`sudo cat ${configPath} 2>/dev/null || echo ""`);
        return config;
    } catch (error) {
        console.error(`Error obteniendo configuración de ${serverName}:`, error);
        return null;
    }
}

// Generar configuración del cliente para un peer específico
async function generatePeerClientConfig(interfaceName, configData) {
    try {
        // Obtener información de la interfaz del servidor
        const serverInfo = await getWireGuardInterfaceInfo(interfaceName);
        if (!serverInfo) {
            return {
                success: false,
                error: 'Interfaz no encontrada'
            };
        }
        
        // Buscar el peer específico
        const peer = serverInfo.peers.find(p => p.publicKey === configData.peerPublicKey);
        if (!peer) {
            return {
                success: false,
                error: 'Peer no encontrado'
            };
        }
        
        // Determinar la IP del cliente desde AllowedIPs del peer en el servidor
        // En el servidor, AllowedIPs del peer contiene la IP que se le asignó al cliente
        let clientAddress = '10.0.0.2/32';
        if (peer.allowedIPs && peer.allowedIPs.length > 0) {
            // Buscar una IP que parezca ser la IP del cliente (típicamente /32)
            const clientIPMatch = peer.allowedIPs.find(ip => ip.includes('/32'));
            if (clientIPMatch) {
                clientAddress = clientIPMatch;
            } else {
                // Si no hay /32, usar la primera IP
                clientAddress = peer.allowedIPs[0];
            }
        }
        
        // Obtener la clave privada del cliente (si se proporciona, o usar la almacenada)
        let clientPrivateKey = configData.clientPrivateKey;
        if (!clientPrivateKey || clientPrivateKey.trim() === '') {
            clientPrivateKey = peer.clientPrivateKey || '';
        }
        if (!clientPrivateKey || clientPrivateKey.trim() === '') {
            try {
                clientPrivateKey = (await execCommand('wg genkey')).trim();
                // Guardar clave privada en estado si no existía
                const state = readWireGuardState();
                const iface = state.interfaces.find(i => i.name === interfaceName);
                if (iface) {
                    const peerRef = iface.peers.find(p => p.publicKey === peer.publicKey);
                    if (peerRef) {
                        peerRef.clientPrivateKey = clientPrivateKey;
                        peerRef.clientPublicKey = peer.publicKey;
                        iface.updatedAt = new Date().toISOString();
                        writeWireGuardState(state);
                    }
                }
            } catch (e) {
                return {
                    success: false,
                    error: 'No se pudo generar la clave privada del cliente. Asegúrate de que WireGuard esté instalado.'
                };
            }
        } else {
            clientPrivateKey = clientPrivateKey.trim();
        }
        
        // Obtener el endpoint del servidor
        let serverEndpoint = configData.serverEndpoint || serverInfo.serverEndpoint || '';
        if (!serverEndpoint && serverInfo.listenPort) {
            serverEndpoint = `127.0.0.1:${serverInfo.listenPort}`;
        }
        
        // Obtener las IPs permitidas para el cliente (qué puede alcanzar a través del túnel)
        const clientAllowedIPs = configData.allowedIPs || serverInfo.networkCidr || '0.0.0.0/0';
        
        // Construir la configuración del cliente
        let clientConfig = `[Interface]\n`;
        clientConfig += `PrivateKey = ${clientPrivateKey}\n`;
        clientConfig += `Address = ${clientAddress}\n`;
        clientConfig += `\n[Peer]\n`;
        clientConfig += `PublicKey = ${serverInfo.publicKey}\n`;
        if (serverEndpoint) {
            clientConfig += `Endpoint = ${serverEndpoint}\n`;
        }
        clientConfig += `AllowedIPs = ${clientAllowedIPs}\n`;
        if (peer.persistentKeepalive) {
            clientConfig += `PersistentKeepalive = ${peer.persistentKeepalive}\n`;
        }
        
        return {
            success: true,
            config: clientConfig
        };
    } catch (error) {
        console.error(`Error generando configuración del cliente para ${interfaceName}:`, error);
        return {
            success: false,
            error: error.message || 'Error desconocido al generar configuración del cliente'
        };
    }
}

// Variable global para rastrear si la PKI se está inicializando
let pkiInitializing = false;

// Generar certificados OpenVPN (simplificado)
// Inicializar PKI automáticamente
async function initializePKI(easyrsaPath) {
    if (pkiInitializing) {
        console.log('[PKI] La PKI ya se está inicializando, omitiendo...');
        return { success: true, pkiPath: '/etc/openvpn/pki', alreadyInitializing: true };
    }
    
    pkiInitializing = true;
    const pkiDir = '/etc/openvpn/pki';
    
    try {
        // Crear directorio PKI
        await execCommand(`sudo mkdir -p ${pkiDir}`);
        
        // Inicializar PKI (modo batch para no requerir interacción)
        await execCommand(`sudo ${easyrsaPath} init-pki <<EOF
EOF
`, 60000, pkiDir);
        
        // Crear archivo vars para configuración automática
        const varsContent = `set_var EASYRSA_REQ_COUNTRY     "ES"
set_var EASYRSA_REQ_PROVINCE    "Madrid"
set_var EASYRSA_REQ_CITY        "Madrid"
set_var EASYRSA_REQ_ORG         "OpenVPN-CA"
set_var EASYRSA_REQ_EMAIL       "admin@openvpn.local"
set_var EASYRSA_REQ_OU          "OpenVPN"
set_var EASYRSA_KEY_SIZE        2048
set_var EASYRSA_CA_EXPIRE       3650
set_var EASYRSA_CERT_EXPIRE     3650
set_var EASYRSA_CRL_DAYS        365
`;
        
        const varsFile = '/tmp/vars-temp.txt';
        fs.writeFileSync(varsFile, varsContent);
        await execCommand(`sudo cp ${varsFile} ${pkiDir}/vars`);
        await execCommand(`sudo chmod 644 ${pkiDir}/vars`);
        fs.unlinkSync(varsFile);
        
        // Construir CA (modo batch)
        await execCommand(`echo "" | sudo ${easyrsaPath} build-ca nopass`, 60000, pkiDir);
        
        // Generar parámetros Diffie-Hellman (puede tardar varios minutos, usar timeout largo)
        // Si ya existe dh.pem, no regenerarlo
        const dhPath = `${pkiDir}/dh.pem`;
        if (!fs.existsSync(dhPath)) {
            console.log('[PKI] Generando parámetros Diffie-Hellman (esto puede tardar varios minutos)...');
            await execCommand(`sudo ${easyrsaPath} gen-dh`, 300000, pkiDir); // 5 minutos timeout
        } else {
            console.log('[PKI] Parámetros Diffie-Hellman ya existen, omitiendo generación');
        }
        
        return { success: true, pkiPath: pkiDir };
    } catch (error) {
        console.error('Error inicializando PKI:', error);
        return { success: false, error: error.message };
    }
}

// Generar certificado de servidor
async function generateServerCert(serverName, easyrsaPath, pkiDir) {
    try {
        // Generar solicitud de certificado del servidor
        console.log(`[PKI] Generando certificado para servidor ${serverName}...`);
        await execCommand(`echo "" | sudo ${easyrsaPath} gen-req ${serverName} nopass`, 60000, pkiDir);
        
        // Firmar certificado del servidor
        await execCommand(`echo "yes" | sudo ${easyrsaPath} sign-req server ${serverName}`, 60000, pkiDir);
        
        // Verificar que los archivos se crearon
        const certPath = `${pkiDir}/issued/${serverName}.crt`;
        const keyPath = `${pkiDir}/private/${serverName}.key`;
        
        const certExists = fs.existsSync(certPath);
        const keyExists = fs.existsSync(keyPath);
        
        if (!certExists || !keyExists) {
            return { success: false, error: 'No se pudieron crear los archivos de certificado' };
        }
        
        return {
            success: true,
            certPath: certPath,
            keyPath: keyPath,
            caPath: `${pkiDir}/ca.crt`,
            dhPath: `${pkiDir}/dh.pem`
        };
    } catch (error) {
        console.error(`Error generando certificado para servidor ${serverName}:`, error);
        return { success: false, error: error.message };
    }
}

// Generar certificado de cliente
async function generateClientCert(clientName, easyrsaPath, pkiDir) {
    try {
        // Generar solicitud de certificado del cliente
        console.log(`[PKI] Generando certificado para cliente ${clientName}...`);
        await execCommand(`echo "" | sudo ${easyrsaPath} gen-req ${clientName} nopass`, 60000, pkiDir);
        
        // Firmar certificado del cliente
        await execCommand(`echo "yes" | sudo ${easyrsaPath} sign-req client ${clientName}`, 60000, pkiDir);
        
        // Verificar que los archivos se crearon
        const certPath = `${pkiDir}/issued/${clientName}.crt`;
        const keyPath = `${pkiDir}/private/${clientName}.key`;
        
        const certExists = fs.existsSync(certPath);
        const keyExists = fs.existsSync(keyPath);
        
        if (!certExists || !keyExists) {
            return { success: false, error: 'No se pudieron crear los archivos de certificado' };
        }
        
        return {
            success: true,
            certPath: certPath,
            keyPath: keyPath,
            caPath: `${pkiDir}/ca.crt`
        };
    } catch (error) {
        console.error(`Error generando certificado para cliente ${clientName}:`, error);
        return { success: false, error: error.message };
    }
}

async function generateOpenVPNKeys() {
    try {
        // Verificar si easy-rsa está disponible en el sistema
        let easyrsaPath = null;
        try {
            const whichOutput = await execCommand('which easyrsa 2>/dev/null || which easy-rsa 2>/dev/null || echo ""');
            if (whichOutput && whichOutput.trim()) {
                easyrsaPath = whichOutput.trim();
            }
        } catch (e) {
            // Continuar sin easy-rsa
        }
        
        // También verificar si está en /usr/share/easy-rsa
        if (!easyrsaPath) {
            try {
                const testPath = await execCommand('test -f /usr/share/easy-rsa/easyrsa && echo /usr/share/easy-rsa/easyrsa || echo ""');
                if (testPath && testPath.trim()) {
                    easyrsaPath = testPath.trim();
                }
            } catch (e) {
                // Continuar
            }
        }
        
        if (!easyrsaPath) {
            return {
                success: false,
                error: 'easy-rsa no está instalado. Instala con: sudo apt install easy-rsa'
            };
        }
        
        // Verificar si ya existe una PKI
        const pkiDir = '/etc/openvpn/pki';
        let pkiExists = false;
        try {
            const testPki = await execCommand(`test -d ${pkiDir} && test -f ${pkiDir}/ca.crt && echo "exists" || echo ""`);
            pkiExists = testPki.trim() === 'exists';
        } catch (e) {
            // Continuar
        }
        
        if (!pkiExists) {
            // Inicializar PKI en segundo plano (no bloquear la respuesta)
            console.log('[OpenVPN] Inicializando PKI en segundo plano...');
            initializePKI(easyrsaPath).then(result => {
                if (result.success) {
                    console.log('[OpenVPN] PKI inicializada correctamente');
                } else {
                    console.error('[OpenVPN] Error inicializando PKI:', result.error);
                }
            }).catch(err => {
                console.error('[OpenVPN] Error en inicialización PKI:', err);
            });
            
            // Devolver respuesta inmediata
            return {
                success: true,
                message: '✅ Listo para crear servidores OpenVPN',
                info: `Puedes crear servidores OpenVPN ahora. Los certificados se generarán automáticamente cuando crees tu primer servidor.`,
                canGenerate: true,
                pkiPath: pkiDir,
                easyrsaPath: easyrsaPath
            };
        }
        
        // PKI está lista
        return {
            success: true,
            message: 'PKI configurada correctamente',
            info: `PKI lista en: ${pkiDir}\n\nPuedes generar certificados para servidores y clientes automáticamente.`,
            canGenerate: true,
            pkiPath: pkiDir,
            easyrsaPath: easyrsaPath
        };
    } catch (error) {
        console.error('Error generando claves OpenVPN:', error);
        return {
            success: false,
            error: error.message
        };
    }
}

// Crear nuevo servidor OpenVPN
async function createOpenVPNServer(serverName, config) {
    try {
        const configPath = `/etc/openvpn/${serverName}.conf`;
        
        // Validar nombre
        if (!/^[a-zA-Z0-9_-]+$/.test(serverName)) {
            return {
                success: false,
                error: 'El nombre del servidor solo puede contener letras, números, guiones y guiones bajos'
            };
        }
        
        // Obtener ruta de easy-rsa
        let easyrsaPath = null;
        try {
            const whichOutput = await execCommand('which easyrsa 2>/dev/null || which easy-rsa 2>/dev/null || echo ""');
            if (whichOutput && whichOutput.trim()) {
                easyrsaPath = whichOutput.trim();
            } else {
                const testPath = await execCommand('test -f /usr/share/easy-rsa/easyrsa && echo /usr/share/easy-rsa/easyrsa || echo ""');
                if (testPath && testPath.trim()) {
                    easyrsaPath = testPath.trim();
                }
            }
        } catch (e) {
            // Continuar sin easy-rsa
        }
        
        const pkiDir = '/etc/openvpn/pki';
        let useAutoCerts = false;
        
        // Si easy-rsa está disponible, generar certificados automáticamente
        if (easyrsaPath) {
            // Verificar si PKI existe
            let pkiExists = false;
            try {
                const testPki = await execCommand(`test -d ${pkiDir} && test -f ${pkiDir}/ca.crt && echo "exists" || echo ""`);
                pkiExists = testPki.trim() === 'exists';
            } catch (e) {
                // Continuar
            }
            
            // Inicializar PKI si no existe
            if (!pkiExists) {
                const initResult = await initializePKI(easyrsaPath);
                if (!initResult.success) {
                    console.warn(`No se pudo inicializar PKI: ${initResult.error}`);
                } else {
                    pkiExists = true;
                }
            }
            
            // Generar certificados del servidor si PKI está lista
            // Verificar que la PKI esté completamente inicializada (tiene ca.crt)
            let pkiReady = false;
            try {
                const testCa = await execCommand(`test -f ${pkiDir}/ca.crt && echo "ready" || echo ""`);
                pkiReady = testCa.trim() === 'ready';
            } catch (e) {}
            
            if (pkiReady) {
                const certResult = await generateServerCert(serverName, easyrsaPath, pkiDir);
                if (certResult.success) {
                    useAutoCerts = true;
                    config.ca = certResult.caPath;
                    config.cert = certResult.certPath;
                    config.key = certResult.keyPath;
                    // Solo usar dh.pem si existe
                    const dhPath = `${pkiDir}/dh.pem`;
                    if (fs.existsSync(dhPath)) {
                        config.dh = dhPath;
                    }
                }
            } else {
                // Si la PKI no está lista, inicializarla ahora (puede tardar)
                console.log(`[OpenVPN] PKI no está lista, inicializando para servidor ${serverName}...`);
                const initResult = await initializePKI(easyrsaPath);
                if (initResult.success) {
                    const certResult = await generateServerCert(serverName, easyrsaPath, pkiDir);
                    if (certResult.success) {
                        useAutoCerts = true;
                        config.ca = certResult.caPath;
                        config.cert = certResult.certPath;
                        config.key = certResult.keyPath;
                        const dhPath = `${pkiDir}/dh.pem`;
                        if (fs.existsSync(dhPath)) {
                            config.dh = dhPath;
                        }
                    }
                }
            }
        }
        
        // Crear directorio si no existe
        try {
            await execCommand(`sudo mkdir -p /etc/openvpn 2>/dev/null || true`);
        } catch (e) {}
        
        // Crear contenido de configuración básico
        let configContent = `# OpenVPN Server Configuration: ${serverName}\n`;
        configContent += `port ${config.port || 1194}\n`;
        configContent += `proto ${config.protocol || 'udp'}\n`;
        configContent += `dev ${config.dev || 'tun'}\n`;
        
        // Convertir formato de red a formato OpenVPN
        let serverNetwork = config.server || '10.8.0.0 255.255.255.0';
        
        // Si solo tiene IP sin máscara ni CIDR, agregar /24 por defecto
        if (!serverNetwork.includes('/') && !serverNetwork.includes(' ')) {
            serverNetwork = `${serverNetwork}/24`;
        }
        
        // Convertir CIDR a formato IP máscara si es necesario
        if (serverNetwork.includes('/')) {
            const [ip, cidr] = serverNetwork.split('/');
            const cidrNum = parseInt(cidr) || 24;
            if (cidrNum >= 0 && cidrNum <= 32) {
                const mask = cidrToSubnetMask(cidrNum);
                serverNetwork = `${ip} ${mask}`;
            }
        }
        
        configContent += `server ${serverNetwork}\n`;
        configContent += `keepalive 10 120\n`;
        configContent += `persist-key\n`;
        configContent += `persist-tun\n`;
        
        // Usar certificados generados automáticamente o los proporcionados
        if (useAutoCerts) {
            configContent += `ca ${config.ca}\n`;
            configContent += `cert ${config.cert}\n`;
            configContent += `key ${config.key}\n`;
            configContent += `dh ${config.dh}\n`;
        } else {
            if (config.ca) configContent += `ca ${config.ca}\n`;
            if (config.cert) configContent += `cert ${config.cert}\n`;
            if (config.key) configContent += `key ${config.key}\n`;
            if (config.dh) configContent += `dh ${config.dh}\n`;
        }
        
        if (config.tlsAuth) configContent += `tls-auth ${config.tlsAuth} 0\n`;
        if (config.cipher) configContent += `cipher ${config.cipher}\n`;
        if (config.auth) configContent += `auth ${config.auth}\n`;
        if (config.compression) configContent += `comp-lzo ${config.compression}\n`;
        configContent += `user nobody\n`;
        configContent += `group nogroup\n`;
        configContent += `verb 3\n`;
        if (config.clientConfigDir) {
            configContent += `client-config-dir ${config.clientConfigDir}\n`;
        } else {
            configContent += `client-config-dir /etc/openvpn/${serverName}/clients\n`;
        }
        
        // Escribir archivo
        try {
            const tempFile = `/tmp/ovpn-${serverName}-${Date.now()}.conf`;
            fs.writeFileSync(tempFile, configContent);
            await execCommand(`sudo mv ${tempFile} ${configPath}`);
            await execCommand(`sudo chmod 644 ${configPath}`);
        } catch (sudoError) {
            if (sudoError.message.includes('password') || sudoError.message.includes('contraseña')) {
                return {
                    success: false,
                    error: 'Se requiere permisos sudo sin contraseña. Configura NOPASSWD en /etc/sudoers para los comandos de OpenVPN'
                };
            }
            throw sudoError;
        }
        
        const message = useAutoCerts 
            ? `Servidor ${serverName} creado correctamente con certificados generados automáticamente`
            : `Servidor ${serverName} creado correctamente`;
        
        return {
            success: true,
            message: message,
            configPath: configPath,
            certificatesGenerated: useAutoCerts
        };
    } catch (error) {
        console.error(`Error creando servidor OpenVPN ${serverName}:`, error);
        return {
            success: false,
            error: error.message
        };
    }
}

// Agregar cliente a un servidor OpenVPN
async function addOpenVPNClient(serverName, clientConfig) {
    try {
        const serverInfo = await getOpenVPNServerInfo(serverName);
        if (!serverInfo) {
            return {
                success: false,
                error: 'Servidor no encontrado'
            };
        }
        
        // Obtener ruta de easy-rsa y generar certificado del cliente automáticamente
        let easyrsaPath = null;
        let clientCertGenerated = false;
        try {
            const whichOutput = await execCommand('which easyrsa 2>/dev/null || which easy-rsa 2>/dev/null || echo ""');
            if (whichOutput && whichOutput.trim()) {
                easyrsaPath = whichOutput.trim();
            } else {
                const testPath = await execCommand('test -f /usr/share/easy-rsa/easyrsa && echo /usr/share/easy-rsa/easyrsa || echo ""');
                if (testPath && testPath.trim()) {
                    easyrsaPath = testPath.trim();
                }
            }
            
            const pkiDir = '/etc/openvpn/pki';
            if (easyrsaPath) {
                let pkiExists = false;
                try {
                    const testPki = await execCommand(`test -d ${pkiDir} && test -f ${pkiDir}/ca.crt && echo "exists" || echo ""`);
                    pkiExists = testPki.trim() === 'exists';
                } catch (e) {}
                
                if (pkiExists) {
                    const certResult = await generateClientCert(clientConfig.name, easyrsaPath, pkiDir);
                    if (certResult.success) {
                        clientCertGenerated = true;
                    }
                }
            }
        } catch (e) {
            console.warn('No se pudo generar certificado automáticamente:', e.message);
        }
        
        // Crear directorio de clientes si no existe
        const clientDir = serverInfo.clientConfigDir || `/etc/openvpn/${serverName}/clients`;
        try {
            // Asegurarse de que el directorio existe
            await execCommand(`sudo mkdir -p ${clientDir}`);
            await execCommand(`sudo chmod 755 ${clientDir}`);
        } catch (e) {
            return {
                success: false,
                error: `Error creando directorio de clientes: ${e.message}`
            };
        }
        
        // Crear archivo de configuración del cliente
        const clientFile = `${clientDir}/${clientConfig.name}.conf`;
        let clientContent = `# Client: ${clientConfig.name}\n`;
        if (clientConfig.ifconfigPush) {
            clientContent += `ifconfig-push ${clientConfig.ifconfigPush}\n`;
        }
        if (clientConfig.iroute) {
            clientContent += `iroute ${clientConfig.iroute}\n`;
        }
        
        try {
            const tempFile = `/tmp/ovpn-client-${clientConfig.name}-${Date.now()}.conf`;
            fs.writeFileSync(tempFile, clientContent);
            await execCommand(`sudo mv ${tempFile} ${clientFile}`);
            await execCommand(`sudo chmod 644 ${clientFile}`);
        } catch (e) {
            return {
                success: false,
                error: `Error escribiendo archivo de cliente: ${e.message}`
            };
        }
        
        const message = clientCertGenerated
            ? `Cliente ${clientConfig.name} agregado a ${serverName} correctamente con certificado generado automáticamente`
            : `Cliente ${clientConfig.name} agregado a ${serverName} correctamente`;
        
        return {
            success: true,
            message: message,
            certificateGenerated: clientCertGenerated
        };
    } catch (error) {
        console.error(`Error agregando cliente a ${serverName}:`, error);
        return {
            success: false,
            error: error.message
        };
    }
}

// Actualizar cliente de un servidor OpenVPN
async function updateOpenVPNClient(serverName, clientConfig) {
    try {
        return await addOpenVPNClient(serverName, clientConfig);
    } catch (error) {
        console.error(`Error actualizando cliente en ${serverName}:`, error);
        return {
            success: false,
            error: error.message
        };
    }
}

// Eliminar cliente de un servidor OpenVPN
async function removeOpenVPNClient(serverName, clientName) {
    try {
        const serverInfo = await getOpenVPNServerInfo(serverName);
        if (!serverInfo) {
            return {
                success: false,
                error: 'Servidor no encontrado'
            };
        }
        
        const clientDir = serverInfo.clientConfigDir || `/etc/openvpn/${serverName}/clients`;
        const clientFile = `${clientDir}/${clientName}.conf`;
        
        await execCommand(`sudo rm -f ${clientFile}`);
        
        // Recargar servidor si está activo
        try {
            if (serverInfo.isUp) {
                await execCommand(`sudo systemctl restart openvpn@${serverName} 2>/dev/null || true`);
            }
        } catch (e) {}
        
        return {
            success: true,
            message: `Cliente ${clientName} eliminado de ${serverName} correctamente`
        };
    } catch (error) {
        console.error(`Error eliminando cliente de ${serverName}:`, error);
        return {
            success: false,
            error: error.message
        };
    }
}

// Generar archivo .ovpn del cliente con certificados embebidos
async function generateClientOVPN(serverName, clientName, configData) {
    try {
        const serverInfo = await getOpenVPNServerInfo(serverName);
        if (!serverInfo) {
            return {
                success: false,
                error: 'Servidor no encontrado'
            };
        }
        
        // Obtener configuración del servidor
        const serverConfig = await getOpenVPNConfig(serverName);
        if (!serverConfig) {
            return {
                success: false,
                error: 'Configuración del servidor no encontrada'
            };
        }
        
        // Obtener ruta de easy-rsa y certificados
        let easyrsaPath = null;
        try {
            const whichOutput = await execCommand('which easyrsa 2>/dev/null || which easy-rsa 2>/dev/null || echo ""');
            if (whichOutput && whichOutput.trim()) {
                easyrsaPath = whichOutput.trim();
            } else {
                const testPath = await execCommand('test -f /usr/share/easy-rsa/easyrsa && echo /usr/share/easy-rsa/easyrsa || echo ""');
                if (testPath && testPath.trim()) {
                    easyrsaPath = testPath.trim();
                }
            }
        } catch (e) {}
        
        const pkiDir = '/etc/openvpn/pki';
        let ovpnContent = `# OpenVPN Client Configuration: ${clientName}\n`;
        ovpnContent += `# Generated for server: ${serverName}\n\n`;
        
        // Configuración básica del cliente
        ovpnContent += `client\n`;
        ovpnContent += `dev tun\n`;
        ovpnContent += `proto ${serverInfo.protocol || 'udp'}\n`;
        
        // Obtener IP del servidor (necesitarías configurarlo)
        const serverIP = configData.serverIP || 'YOUR_SERVER_IP';
        ovpnContent += `remote ${serverIP} ${serverInfo.port || 1194}\n`;
        
        ovpnContent += `resolv-retry infinite\n`;
        ovpnContent += `nobind\n`;
        ovpnContent += `persist-key\n`;
        ovpnContent += `persist-tun\n`;
        ovpnContent += `verb 3\n\n`;
        
        // Si hay certificados generados automáticamente, embebirlos
        if (easyrsaPath) {
            try {
                const testPki = await execCommand(`test -d ${pkiDir} && test -f ${pkiDir}/ca.crt && echo "exists" || echo ""`);
                if (testPki.trim() === 'exists') {
                    // Leer certificados
                    const caCert = await execCommand(`sudo cat ${pkiDir}/ca.crt`);
                    const clientCert = await execCommand(`sudo cat ${pkiDir}/issued/${clientName}.crt`);
                    const clientKey = await execCommand(`sudo cat ${pkiDir}/private/${clientName}.key`);
                    
                    // Embebir certificados en el archivo .ovpn
                    ovpnContent += `<ca>\n${caCert}\n</ca>\n\n`;
                    ovpnContent += `<cert>\n${clientCert}\n</cert>\n\n`;
                    ovpnContent += `<key>\n${clientKey}\n</key>\n`;
                }
            } catch (e) {
                console.warn('No se pudieron embebir certificados automáticamente:', e.message);
                // Continuar sin certificados embebidos
            }
        }
        
        return {
            success: true,
            ovpnContent: ovpnContent,
            clientName: clientName,
            serverName: serverName
        };
    } catch (error) {
        console.error(`Error generando .ovpn para ${clientName}:`, error);
        return {
            success: false,
            error: error.message || 'Error desconocido al generar configuración del cliente'
        };
    }
}

// Eliminar servidor OpenVPN
async function deleteOpenVPNServer(serverName) {
    try {
        // Desactivar si está activo
        try {
            await execCommand(`sudo systemctl stop openvpn@${serverName} 2>/dev/null || true`);
        } catch (e) {}
        
        // Eliminar archivo de configuración
        const configPath = `/etc/openvpn/${serverName}.conf`;
        await execCommand(`sudo rm -f ${configPath}`);
        
        return {
            success: true,
            message: `Servidor ${serverName} eliminado correctamente`
        };
    } catch (error) {
        console.error(`Error eliminando servidor OpenVPN ${serverName}:`, error);
        return {
            success: false,
            error: error.message
        };
    }
}

// Obtener información detallada de una VM usando virsh dominfo
async function getVMInfo(vmName) {
    try {
        const output = await execCommand(`virsh dominfo ${vmName}`);
        const info = {};
        
        for (const line of output.split('\n')) {
            if (!line.trim()) continue;
            const [key, ...valueParts] = line.split(':');
            if (key && valueParts.length > 0) {
                const keyClean = key.trim().toLowerCase().replace(/\s+/g, '_');
                const valueClean = valueParts.join(':').trim();
                info[keyClean] = valueClean;
            }
        }
        
        // Obtener información adicional
        let cpuCount = info.max_vcpus || 'N/A';
        let memory = info.max_memory || 'N/A';
        let ramMB = null;
        if (memory !== 'N/A') {
            const memKiB = parseInt(memory);
            if (!isNaN(memKiB)) {
                ramMB = Math.round(memKiB / 1024);
                memory = `${ramMB} MB`;
            } else {
                memory = 'N/A';
            }
        }
        
        // Intentar obtener IP de la VM
        let ip = 'N/A';
        try {
            const ipOutput = await execCommand(`virsh domifaddr ${vmName} 2>/dev/null | grep -v "^$" | tail -1 | awk '{print $4}' | cut -d'/' -f1`);
            if (ipOutput && ipOutput !== '') {
                ip = ipOutput;
            }
        } catch (e) {
            // Ignorar si no se puede obtener IP
        }
        
        // Obtener métricas en tiempo real
        const metrics = await getVMMetrics(vmName);
        const vcpuInfo = await getVMVcpuInfo(vmName);
        
        return {
            id: info.id || null,
            name: vmName,
            status: info.state === 'running' ? 'online' : 'offline',
            description: `Máquina virtual ${vmName}`,
            ip: ip,
            cpu: `${cpuCount} vCPU`,
            ram: memory,
            ramMB: ramMB,
            disk: 'N/A', // Se puede obtener con virsh domblklist si es necesario
            uuid: info.uuid || 'N/A',
            os_type: info.os_type || 'N/A',
            autostart: info.autostart || 'N/A',
            metrics: metrics,
            vcpuInfo: vcpuInfo
        };
    } catch (error) {
        console.error(`Error obteniendo información de VM ${vmName}:`, error);
        return {
            id: null,
            name: vmName,
            status: 'unknown',
            description: `Máquina virtual ${vmName}`,
            ip: 'N/A',
            cpu: 'N/A',
            ram: 'N/A',
            disk: 'N/A',
            metrics: null,
            vcpuInfo: []
        };
    }
}

// Servidor HTTP
const server = http.createServer(async (req, res) => {
    // CORS headers
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    
    const parsedUrl = url.parse(req.url, true);
    const pathname = parsedUrl.pathname;
    
    console.log(`[${new Date().toISOString()}] ${req.method} ${req.url} -> pathname: ${pathname}`);
    
    if (req.method === 'OPTIONS') {
        res.writeHead(200);
        res.end();
        return;
    }
    
    // API endpoints primero (antes de archivos estáticos)
    if (pathname === '/api/kvms') {
        try {
            const systemInfo = await getSystemInfo();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, kvms: [systemInfo] }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }
    
    // Endpoint para obtener discos del sistema físico
    if (pathname === '/api/system/disks') {
        try {
            const disks = await getSystemDisks();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, disks: disks }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }
    
    if (pathname === '/api/vms') {
        try {
            const vmList = await getVMList();
            const vmsWithInfo = await Promise.all(
                vmList.map(vm => getVMInfo(vm.name))
            );
            
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ 
                success: true, 
                vms: vmsWithInfo,
                kvmId: 'kvm-local'
            }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }
    
    if (pathname && pathname.startsWith('/api/vm/')) {
        const parts = pathname.replace('/api/vm/', '').split('/');
        const vmName = decodeURIComponent(parts[0]);
        const action = parts[1]; // 'metrics', 'vcpuinfo', o acciones de control
        
        try {
            if (action === 'metrics') {
                const metrics = await getVMMetrics(vmName);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, metrics: metrics }));
            } else if (action === 'vcpuinfo') {
                const vcpuInfo = await getVMVcpuInfo(vmName);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, vcpuInfo: vcpuInfo }));
            } else if (action === 'disks') {
                const disks = await getVMDisks(vmName);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, disks: disks }));
            } else if (action === 'interfaces') {
                const interfaces = await getVMInterfaces(vmName);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, interfaces: interfaces }));
            } else if (action === 'ips') {
                const ips = await getVMIPs(vmName);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, ips: ips }));
            } else if (action === 'ssh-credentials') {
                if (req.method === 'GET') {
                    const stored = getStoredVmCredentials(vmName);
                    const defaults = DEFAULT_VM_SSH_CREDENTIALS[vmName] || null;
                    if (stored && stored.user && stored.password) {
                        res.writeHead(200, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({
                            success: true,
                            hasCredentials: true,
                            source: 'stored',
                            user: stored.user,
                            ip: stored.ip || ''
                        }));
                    } else if (defaults && defaults.user && defaults.password) {
                        res.writeHead(200, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({
                            success: true,
                            hasCredentials: true,
                            source: 'default',
                            user: defaults.user,
                            ip: defaults.ip || ''
                        }));
                    } else {
                        res.writeHead(200, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: true, hasCredentials: false }));
                    }
                    return;
                }
                if (req.method === 'POST') {
                    let body = '';
                    req.on('data', chunk => { body += chunk.toString(); });
                    req.on('end', async () => {
                        try {
                            const data = body && body.trim() ? JSON.parse(body) : {};
                            const actionType = data.action || (data.clear ? 'clear' : 'save');
                            if (actionType === 'clear') {
                                clearStoredVmCredentials(vmName);
                                res.writeHead(200, { 'Content-Type': 'application/json' });
                                res.end(JSON.stringify({ success: true, cleared: true }));
                                return;
                            }
                            const normalized = normalizeVmCredentials(data);
                            if (!normalized) {
                                throw new Error('Credenciales inválidas');
                            }
                            setStoredVmCredentials(vmName, normalized);
                            res.writeHead(200, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: true, saved: true, user: normalized.user }));
                        } catch (error) {
                            res.writeHead(400, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: false, error: error.message }));
                        }
                    });
                    return;
                }
                res.writeHead(405, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: 'Método no permitido' }));
                return;
            } else if (action === 'processes' && req.method === 'POST') {
                let body = '';
                req.on('data', chunk => { body += chunk.toString(); });
                req.on('end', async () => {
                    try {
                        const data = body && body.trim() ? JSON.parse(body) : {};
                        const result = await listVmProcesses(vmName, data || {});
                        res.writeHead(200, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: true, host: result.host, processes: result.processes }));
                    } catch (error) {
                        res.writeHead(400, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: false, error: error.message }));
                    }
                });
                return;
            } else if (action === 'process' && parts[2] === 'example' && req.method === 'POST') {
                let body = '';
                req.on('data', chunk => { body += chunk.toString(); });
                req.on('end', async () => {
                    try {
                        const data = body && body.trim() ? JSON.parse(body) : {};
                        const result = await createVmSleepProcess(vmName, data || {}, data.seconds);
                        res.writeHead(200, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: true, host: result.host, pid: result.pid, seconds: result.seconds }));
                    } catch (error) {
                        res.writeHead(400, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: false, error: error.message }));
                    }
                });
                return;
            } else if (action === 'wireguard' && req.method === 'POST') {
                let body = '';
                req.on('data', chunk => { body += chunk.toString(); });
                req.on('end', async () => {
                    try {
                        const data = body && body.trim() ? JSON.parse(body) : {};
                        const result = await getVmWireGuardStatus(vmName, data || {});
                        res.writeHead(200, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: true, host: result.host, interfaces: result.interfaces, source: result.source }));
                    } catch (error) {
                        res.writeHead(400, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: false, error: error.message }));
                    }
                });
                return;
            } else if (action === 'docker' && req.method === 'POST') {
                const subAction = parts[2] || '';
                let body = '';
                req.on('data', chunk => { body += chunk.toString(); });
                req.on('end', async () => {
                    try {
                        const data = body && body.trim() ? JSON.parse(body) : {};
                        if (subAction === 'list') {
                            const result = await listDockerContainers(vmName, data || {});
                            res.writeHead(200, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: true, host: result.host, containers: result.containers }));
                        } else if (subAction === 'control') {
                            const result = await controlDockerContainer(vmName, data || {}, data.container, data.action);
                            res.writeHead(200, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: true, host: result.host, output: result.output }));
                        } else if (subAction === 'logs') {
                            const result = await getDockerLogs(vmName, data || {}, data.container, data.tail);
                            res.writeHead(200, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: true, host: result.host, logs: result.logs }));
                        } else if (subAction === 'exec') {
                            const result = await execDockerCommand(vmName, data || {}, data.container, data.command);
                            res.writeHead(200, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: true, host: result.host, output: result.output }));
                        } else {
                            res.writeHead(400, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: false, error: 'Acción Docker no válida' }));
                        }
                    } catch (error) {
                        res.writeHead(400, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: false, error: error.message }));
                    }
                });
                return;
            } else if (action === 'deploy' && req.method === 'POST') {
                const subAction = parts[2] || '';
                let body = '';
                req.on('data', chunk => { body += chunk.toString(); });
                req.on('end', async () => {
                    try {
                        const data = body && body.trim() ? JSON.parse(body) : {};
                        if (subAction === 'discover') {
                            const result = await discoverDeployRepos(vmName, data || {});
                            res.writeHead(200, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: true, host: result.host, repos: result.repos }));
                        } else if (subAction === 'select') {
                            const selection = { path: data.path || '', composeFile: data.composeFile || '' };
                            if (!selection.path || !isSafePath(selection.path)) {
                                throw new Error('Ruta seleccionada inválida');
                            }
                            if (selection.composeFile && !isSafePath(selection.composeFile)) {
                                throw new Error('Ruta de compose inválida');
                            }
                            setDeploySelection(vmName, selection);
                            res.writeHead(200, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: true, selection: selection }));
                        } else if (subAction === 'history') {
                            const history = getDeployHistory(vmName);
                            res.writeHead(200, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: true, history }));
                        } else if (subAction === 'run') {
                            const selection = data.path ? { path: data.path, composeFile: data.composeFile || '' } : getDeploySelection(vmName);
                            if (!selection || !selection.path) {
                                throw new Error('No hay proyecto seleccionado');
                            }
                            const startedAt = Date.now();
                            const beforeSha = await getGitHead(vmName, data || {}, selection.path);
                            const branch = await getGitBranch(vmName, data || {}, selection.path);
                            let output = '';
                            let success = false;
                            let errorMsg = '';
                            let host = '';
                            try {
                                const result = await runDeploy(vmName, data || {}, selection);
                                host = result.host;
                                output = result.output;
                                success = true;
                            } catch (error) {
                                errorMsg = error.message;
                            }
                            const afterSha = await getGitHead(vmName, data || {}, selection.path);
                            addDeployHistory(vmName, {
                                id: createHistoryId(),
                                action: 'deploy',
                                timestamp: new Date().toISOString(),
                                path: selection.path,
                                composeFile: selection.composeFile || '',
                                branch,
                                beforeSha,
                                afterSha,
                                durationMs: Date.now() - startedAt,
                                success,
                                output: truncateOutput(output),
                                error: errorMsg
                            });
                            setDeploySelection(vmName, selection);
                            if (!success) {
                                throw new Error(errorMsg || 'Error en despliegue');
                            }
                            res.writeHead(200, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: true, host, output: output, history: getDeployHistory(vmName) }));
                        } else if (subAction === 'rollback') {
                            const entryId = data.entryId || data.id || '';
                            const history = getDeployHistory(vmName);
                            const entry = entryId ? history.find(item => item.id === entryId) : null;
                            const selection = entry ? { path: entry.path || '', composeFile: entry.composeFile || '' } : { path: data.path || '', composeFile: data.composeFile || '' };
                            if (!selection.path) {
                                throw new Error('No hay proyecto para rollback');
                            }
                            const targetSha = entry && entry.beforeSha ? entry.beforeSha : (data.targetSha || '');
                            if (!targetSha) {
                                throw new Error('Commit de rollback no disponible');
                            }
                            const branch = entry?.branch || data.branch || '';
                            const startedAt = Date.now();
                            const beforeSha = await getGitHead(vmName, data || {}, selection.path);
                            let output = '';
                            let success = false;
                            let errorMsg = '';
                            let host = '';
                            try {
                                const result = await runRollback(vmName, data || {}, selection, targetSha, branch);
                                host = result.host;
                                output = result.output;
                                success = true;
                            } catch (error) {
                                errorMsg = error.message;
                            }
                            const afterSha = await getGitHead(vmName, data || {}, selection.path);
                            addDeployHistory(vmName, {
                                id: createHistoryId(),
                                action: 'rollback',
                                timestamp: new Date().toISOString(),
                                path: selection.path,
                                composeFile: selection.composeFile || '',
                                branch,
                                beforeSha,
                                afterSha,
                                targetSha,
                                durationMs: Date.now() - startedAt,
                                success,
                                output: truncateOutput(output),
                                error: errorMsg
                            });
                            setDeploySelection(vmName, selection);
                            if (!success) {
                                throw new Error(errorMsg || 'Error en rollback');
                            }
                            res.writeHead(200, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: true, host, output: output, history: getDeployHistory(vmName) }));
                        } else {
                            res.writeHead(400, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: false, error: 'Acción de despliegue no válida' }));
                        }
                    } catch (error) {
                        res.writeHead(400, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: false, error: error.message }));
                    }
                });
                return;
            } else if (action === 'health' && req.method === 'POST') {
                const subAction = parts[2] || 'list';
                let body = '';
                req.on('data', chunk => { body += chunk.toString(); });
                req.on('end', async () => {
                    try {
                        const data = body && body.trim() ? JSON.parse(body) : {};
                        if (subAction === 'list') {
                            const checks = getHealthChecks(vmName);
                            res.writeHead(200, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: true, checks }));
                        } else if (subAction === 'save') {
                            const checks = getHealthChecks(vmName);
                            const existingIndex = data.id ? checks.findIndex(item => item.id === data.id) : -1;
                            const existing = existingIndex >= 0 ? checks[existingIndex] : {};
                            const normalized = normalizeHealthCheckInput(data, existing);
                            if (existingIndex >= 0) {
                                checks[existingIndex] = normalized;
                            } else {
                                checks.push(normalized);
                            }
                            writeHealthChecks(vmName, checks);
                            res.writeHead(200, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: true, checks }));
                        } else if (subAction === 'delete') {
                            const checks = getHealthChecks(vmName);
                            const nextChecks = checks.filter(item => item.id !== data.id);
                            writeHealthChecks(vmName, nextChecks);
                            res.writeHead(200, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: true, checks: nextChecks }));
                        } else if (subAction === 'run') {
                            const checks = getHealthChecks(vmName);
                            const checkIndex = checks.findIndex(item => item.id === data.id);
                            if (checkIndex < 0) {
                                throw new Error('Health check no encontrado');
                            }
                            const result = await performHealthCheckRequest(checks[checkIndex]);
                            checks[checkIndex].lastResult = result;
                            writeHealthChecks(vmName, checks);
                            res.writeHead(200, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: true, result, checks }));
                        } else {
                            res.writeHead(400, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: false, error: 'Acción de health check no válida' }));
                        }
                    } catch (error) {
                        res.writeHead(400, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: false, error: error.message }));
                    }
                });
                return;
            } else if (action === 'process' && parts[2] === 'kill' && req.method === 'POST') {
                let body = '';
                req.on('data', chunk => { body += chunk.toString(); });
                req.on('end', async () => {
                    try {
                        const data = body && body.trim() ? JSON.parse(body) : {};
                        const pid = parseInt(data.pid, 10);
                        const result = await killVmProcess(vmName, data || {}, pid, data.signal);
                        res.writeHead(200, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: true, host: result.host }));
                    } catch (error) {
                        res.writeHead(400, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: false, error: error.message }));
                    }
                });
                return;
            } else if (action === 'service' && parts[2] === 'control' && req.method === 'POST') {
                let body = '';
                req.on('data', chunk => { body += chunk.toString(); });
                req.on('end', async () => {
                    try {
                        const data = body && body.trim() ? JSON.parse(body) : {};
                        const result = await controlVmService(vmName, data || {}, data.service, data.action);
                        res.writeHead(200, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: true, host: result.host, output: result.output }));
                    } catch (error) {
                        res.writeHead(400, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: false, error: error.message }));
                    }
                });
                return;
            } else if (action === 'control' && req.method === 'POST') {
                // Control de VM: start, shutdown, destroy, reboot, suspend, resume
                let body = '';
                req.on('data', chunk => { body += chunk.toString(); });
                req.on('end', async () => {
                    try {
                        const data = JSON.parse(body);
                        const controlAction = data.action; // start, shutdown, destroy, reboot, suspend, resume
                        
                        let command = '';
                        switch(controlAction) {
                            case 'start':
                                command = `virsh start ${vmName}`;
                                break;
                            case 'shutdown':
                                command = `virsh shutdown ${vmName}`;
                                break;
                            case 'destroy':
                                command = `virsh destroy ${vmName}`;
                                break;
                            case 'reboot':
                                command = `virsh reboot ${vmName}`;
                                break;
                            case 'suspend':
                                command = `virsh suspend ${vmName}`;
                                break;
                            case 'resume':
                                command = `virsh resume ${vmName}`;
                                break;
                            default:
                                res.writeHead(400, { 'Content-Type': 'application/json' });
                                res.end(JSON.stringify({ success: false, error: 'Acción no válida' }));
                                return;
                        }
                        
                        await execCommand(command);
                        
                        // Esperar un momento para que el estado se actualice
                        await new Promise(resolve => setTimeout(resolve, 1000));
                        
                        // Obtener el nuevo estado de la VM
                        const vmInfo = await getVMInfo(vmName);
                        
                        res.writeHead(200, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ 
                            success: true, 
                            message: `VM ${vmName} ${controlAction} ejecutado correctamente`,
                            vm: vmInfo
                        }));
                    } catch (error) {
                        res.writeHead(500, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: false, error: error.message }));
                    }
                });
                return;
            } else if (action === 'configure' && req.method === 'POST') {
                // Configuración de VM: autostart, setvcpus, setmem
                let body = '';
                req.on('data', chunk => { body += chunk.toString(); });
                req.on('end', async () => {
                    try {
                        const data = JSON.parse(body);
                        const configAction = data.action; // autostart, setvcpus, setmem
                        let result;
                        
                        switch(configAction) {
                            case 'autostart':
                                const enable = data.enable !== false; // Por defecto true
                                result = await configureAutostart(vmName, enable);
                                break;
                            case 'setvcpus':
                                const vcpuCount = parseInt(data.vcpuCount);
                                if (!vcpuCount || vcpuCount < 1) {
                                    throw new Error('El número de CPUs debe ser mayor a 0');
                                }
                                result = await configureVCPUs(vmName, vcpuCount);
                                break;
                            case 'setmem':
                                const memoryMB = parseInt(data.memoryMB);
                                if (!memoryMB || memoryMB < 64) {
                                    throw new Error('La memoria debe ser al menos 64MB');
                                }
                                result = await configureMemory(vmName, memoryMB);
                                break;
                            default:
                                res.writeHead(400, { 'Content-Type': 'application/json' });
                                res.end(JSON.stringify({ success: false, error: 'Acción de configuración no válida' }));
                                return;
                        }
                        
                        // Esperar un momento para que los cambios se apliquen
                        await new Promise(resolve => setTimeout(resolve, 1000));
                        
                        // Obtener el nuevo estado de la VM
                        const vmInfo = await getVMInfo(vmName);
                        
                        res.writeHead(200, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ 
                            success: true, 
                            message: result.message,
                            vm: vmInfo
                        }));
                    } catch (error) {
                        res.writeHead(500, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: false, error: error.message }));
                    }
                });
                return;
            } else {
                const vmInfo = await getVMInfo(vmName);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, vm: vmInfo }));
            }
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }
    
    if (pathname === '/api/storage/pools') {
        try {
            const pools = await getStoragePools();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, pools: pools }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }
    
    if (pathname === '/api/networks') {
        try {
            const networks = await getVirtualNetworks();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, networks: networks }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }
    
    if (pathname.startsWith('/api/storage/pool/')) {
        const poolName = decodeURIComponent(pathname.replace('/api/storage/pool/', ''));
        try {
            const volumes = await getPoolVolumes(poolName);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, volumes: volumes, poolName: poolName }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }

    // ==================== ENDPOINTS WIREGUARD ====================

    if (pathname === '/api/wireguard/interfaces' && req.method === 'GET') {
        try {
            const interfaces = await getAllWireGuardInterfaces();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, interfaces: interfaces }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }

    if (pathname === '/api/wireguard/interface' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = JSON.parse(body);
                const result = await createWireGuardInterface(data.name || data.interfaceName, data);
                res.writeHead(result.success ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname.startsWith('/api/wireguard/interface/') && pathname.endsWith('/control') && req.method === 'POST') {
        const interfaceName = decodeURIComponent(pathname.replace('/api/wireguard/interface/', '').replace('/control', ''));
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = JSON.parse(body);
                const result = await controlWireGuardInterface(interfaceName, data.action);
                res.writeHead(result.success ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname.startsWith('/api/wireguard/interface/') && pathname.endsWith('/config') && req.method === 'GET') {
        const interfaceName = decodeURIComponent(pathname.replace('/api/wireguard/interface/', '').replace('/config', ''));
        try {
            const config = await readWireGuardConfig(interfaceName);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, config: config, interfaceName: interfaceName }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }

    if (pathname.startsWith('/api/wireguard/interface/') && pathname.endsWith('/add-peer') && req.method === 'POST') {
        const interfaceName = decodeURIComponent(pathname.replace('/api/wireguard/interface/', '').replace('/add-peer', ''));
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = JSON.parse(body);
                const result = await addWireGuardPeer(interfaceName, data);
                res.writeHead(result.success ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname.startsWith('/api/wireguard/interface/') && pathname.endsWith('/update-peer') && req.method === 'POST') {
        const interfaceName = decodeURIComponent(pathname.replace('/api/wireguard/interface/', '').replace('/update-peer', ''));
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = JSON.parse(body);
                const result = await updateWireGuardPeer(interfaceName, data.oldPublicKey, data);
                res.writeHead(result.success ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname.startsWith('/api/wireguard/interface/') && pathname.endsWith('/remove-peer') && req.method === 'POST') {
        const interfaceName = decodeURIComponent(pathname.replace('/api/wireguard/interface/', '').replace('/remove-peer', ''));
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = JSON.parse(body);
                const result = await removeWireGuardPeer(interfaceName, data.publicKey || data.peerPublicKey);
                res.writeHead(result.success ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname.startsWith('/api/wireguard/interface/') && req.method === 'GET' && !pathname.endsWith('/config')) {
        const interfaceName = decodeURIComponent(pathname.replace('/api/wireguard/interface/', ''));
        try {
            const info = await getWireGuardInterfaceInfo(interfaceName);
            if (info) {
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, interface: info }));
            } else {
                res.writeHead(404, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: 'Interfaz no encontrada' }));
            }
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }
    
    // ==================== ENDPOINTS APPS ====================

    if (pathname === '/api/apps/state') {
        if (req.method === 'GET') {
            const state = readAppsState();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, state }));
            return;
        }
        if (req.method === 'POST') {
            let body = '';
            req.on('data', chunk => { body += chunk.toString(); });
            req.on('end', () => {
                try {
                    const data = body && body.trim() ? JSON.parse(body) : {};
                    const state = readAppsState();
                    if (Array.isArray(data.favorites)) {
                        state.favorites = data.favorites;
                    }
                    if (Array.isArray(data.categories)) {
                        state.categories = data.categories;
                    }
                    if (Array.isArray(data.testPool)) {
                        state.testPool = data.testPool;
                    }
                    writeAppsState(state);
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: true, state }));
                } catch (error) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, error: error.message }));
                }
            });
            return;
        }
        res.writeHead(405, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false, error: 'Método no permitido' }));
        return;
    }

    if (pathname === '/api/domains' && req.method === 'GET') {
        const state = readDomainsState();
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: true, state }));
        return;
    }

    if (pathname === '/api/domains' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const state = readDomainsState();
                const existingIndex = state.domains.findIndex(item => item.id === data.id);
                const existing = existingIndex >= 0 ? state.domains[existingIndex] : null;
                const entry = normalizeDomainEntry(data, existing);
                if (existingIndex >= 0) {
                    state.domains[existingIndex] = entry;
                } else {
                    state.domains.push(entry);
                }
                writeDomainsState(state);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, entry, state }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname === '/api/domains/delete' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const id = String(data.id || '').trim();
                if (!id) {
                    throw new Error('ID inválido');
                }
                const state = readDomainsState();
                const nextDomains = state.domains.filter(item => item.id !== id);
                if (nextDomains.length === state.domains.length) {
                    throw new Error('Dominio no encontrado');
                }
                state.domains = nextDomains;
                writeDomainsState(state);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, state }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname === '/api/domains/apply' && req.method === 'POST') {
        try {
            const state = readDomainsState();
            const config = buildCaddyDomainConfig(state.domains);
            applyCaddyDomainsConfig(config)
                .then(() => {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: true }));
                })
                .catch(error => {
                    res.writeHead(500, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, error: error.message }));
                });
        } catch (error) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }

    if (pathname === '/api/apps-backup/state' && req.method === 'GET') {
        const state = readAppsBackupState();
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: true, state }));
        return;
    }

    if (pathname === '/api/apps-backup/app' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const name = String(data.name || '').trim();
                const repoUrl = String(data.repoUrl || '').trim();
                if (!name) {
                    throw new Error('Nombre requerido');
                }
                if (!repoUrl) {
                    throw new Error('Repo requerido');
                }
                const description = String(data.description || '').trim();
                const tags = normalizeAppsBackupTags(data.tags || []);
                const state = readAppsBackupState();
                const requestedId = String(data.id || '').trim();
                const existing = requestedId ? state.apps[requestedId] : null;
                const appId = existing ? existing.id : (requestedId || `app-${createHistoryId()}`);
                const createdAt = existing?.createdAt || new Date().toISOString();
                const updatedAt = new Date().toISOString();
                state.apps[appId] = {
                    id: appId,
                    name,
                    repoUrl,
                    description,
                    tags,
                    createdAt,
                    updatedAt
                };
                writeAppsBackupState(state);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, app: state.apps[appId], state }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname === '/api/apps-backup/app/delete' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const appId = String(data.id || data.appId || '').trim();
                if (!appId) {
                    throw new Error('App inválida');
                }
                const state = readAppsBackupState();
                if (!state.apps[appId]) {
                    throw new Error('App no encontrada');
                }
                delete state.apps[appId];
                if (state.deployments[appId]) {
                    delete state.deployments[appId];
                }
                writeAppsBackupState(state);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, state }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname === '/api/apps-backup/deployment' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const appId = String(data.appId || '').trim();
                const vmName = String(data.vmName || '').trim();
                const envRaw = String(data.env || '').trim().toLowerCase();
                if (!appId || !vmName) {
                    throw new Error('Datos incompletos');
                }
                const state = readAppsBackupState();
                if (!state.apps[appId]) {
                    throw new Error('App no encontrada');
                }
                if (!state.deployments[appId]) {
                    state.deployments[appId] = {};
                }
                if (!envRaw || envRaw === 'none') {
                    delete state.deployments[appId][vmName];
                } else if (envRaw === 'prod' || envRaw === 'test') {
                    state.deployments[appId][vmName] = {
                        env: envRaw,
                        updatedAt: new Date().toISOString()
                    };
                } else {
                    throw new Error('Entorno inválido');
                }
                if (state.deployments[appId] && Object.keys(state.deployments[appId]).length === 0) {
                    delete state.deployments[appId];
                }
                writeAppsBackupState(state);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, deployments: state.deployments[appId] || {} }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname === '/api/apps-backup/deploy-test' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const repoUrl = String(data.repoUrl || '').trim();
                if (!repoUrl) {
                    throw new Error('Repo inválido');
                }
                const result = await deployTestRepo(repoUrl, data.vmName || '');
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, result }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname === '/api/apps/containers' && req.method === 'POST') {
        try {
            const apps = await listAppsContainers();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, apps }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }

    if (pathname === '/api/apps/dev-access' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const result = await createDevAccessSession(data, req);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, ...result }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname.startsWith('/api/apps/dev-access/') && req.method === 'GET') {
        try {
            const sessionId = decodeURIComponent(pathname.replace('/api/apps/dev-access/', ''));
            const state = readDevAccessState();
            const session = state.sessions[sessionId];
            if (!session) {
                res.writeHead(404, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: 'Sesión no encontrada' }));
                return;
            }
            const now = Date.now();
            const expired = session.expiresAt && now >= session.expiresAt;
            if (expired) {
                await cleanupExpiredDevAccessSessions();
            }
            const proxyOrigin = getDevAccessProxyOrigin(req);
            const proxyUrl = `${proxyOrigin}/dev-access/${sessionId}/`;
            if (!expired && session.url !== proxyUrl) {
                session.url = proxyUrl;
                state.sessions[sessionId] = session;
                writeDevAccessState(state);
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                success: true,
                active: !expired,
                session: {
                    id: session.id,
                    url: proxyUrl,
                    urlLocal: session.urlLocal || '',
                    expiresAt: session.expiresAt,
                    appId: session.appId,
                    container: session.container
                }
            }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }

    if (pathname.startsWith('/api/apps/dev-access/') && req.method === 'DELETE') {
        try {
            const sessionId = decodeURIComponent(pathname.replace('/api/apps/dev-access/', ''));
            const result = await revokeDevAccessSession(sessionId);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, ...result }));
        } catch (error) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }

    if (pathname === '/api/apps/dev-branches' && req.method === 'GET') {
        try {
            const branches = await listDevBranches();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, branches }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }

    if (pathname === '/api/apps/dev-branch/merge' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const appId = data.appId || '';
                if (!appId) {
                    throw new Error('App inválida');
                }
                const result = await mergeDevBranch(appId);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, result }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname === '/api/apps/deploy-test' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const appId = data.appId || '';
                if (!appId) {
                    throw new Error('App inválida');
                }
                const result = await deployTestApp(appId, data.vmName || '');
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, result }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname === '/api/apps/docker/control' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const appId = data.appId || '';
                const action = data.action || '';
                const state = readAppsState();
                const app = state.apps[appId];
                if (!app) throw new Error('App no encontrada');
                const hostConfig = getAppsHostById(app.hostId);
                if (!hostConfig) throw new Error('Host no configurado');
                const safeAction = ['start', 'stop', 'restart'].includes(action) ? action : null;
                if (!safeAction) throw new Error('Acción inválida');
                if (!isSafeContainerName(app.container)) throw new Error('Contenedor inválido');
                const cmd = `docker ${safeAction} ${app.container}`;
                const output = await runSshCommand({
                    host: hostConfig.host,
                    user: hostConfig.user,
                    password: hostConfig.password,
                    command: cmd,
                    sudoPassword: hostConfig.sudoPassword,
                    requireSudo: true
                });
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, output }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname === '/api/apps/docker/logs' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const appId = data.appId || '';
                const state = readAppsState();
                const app = state.apps[appId];
                if (!app) throw new Error('App no encontrada');
                const hostConfig = getAppsHostById(app.hostId);
                if (!hostConfig) throw new Error('Host no configurado');
                if (!isSafeContainerName(app.container)) throw new Error('Contenedor inválido');
                const limit = Math.min(Math.max(parseInt(data.tail || 200, 10) || 200, 1), 2000);
                const cmd = `docker logs --tail ${limit} ${app.container}`;
                const output = await runSshCommand({
                    host: hostConfig.host,
                    user: hostConfig.user,
                    password: hostConfig.password,
                    command: cmd,
                    sudoPassword: hostConfig.sudoPassword,
                    requireSudo: true
                });
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, logs: output }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname === '/api/apps/docker/exec' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const appId = data.appId || '';
                const command = String(data.command || '').trim();
                if (!command) throw new Error('Comando inválido');
                const state = readAppsState();
                const app = state.apps[appId];
                if (!app) throw new Error('App no encontrada');
                const hostConfig = getAppsHostById(app.hostId);
                if (!hostConfig) throw new Error('Host no configurado');
                if (!isSafeContainerName(app.container)) throw new Error('Contenedor inválido');
                const safeCommand = escapeSingleQuotes(command);
                const cmd = `docker exec ${app.container} sh -lc '${safeCommand}'`;
                const output = await runSshCommand({
                    host: hostConfig.host,
                    user: hostConfig.user,
                    password: hostConfig.password,
                    command: cmd,
                    sudoPassword: hostConfig.sudoPassword,
                    requireSudo: true
                });
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, output }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    // ==================== ENDPOINTS OPENVPN (compatibilidad) ====================
    
    // Obtener todas las interfaces (WireGuard)
    if (pathname === '/api/openvpn/servers') {
        try {
            const interfaces = await getAllWireGuardInterfaces();
            const servers = interfaces.map(mapWireGuardInterfaceToOpenVPN);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, servers: servers }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }
    
    // Control de interfaz (activar/desactivar)
    if (pathname.startsWith('/api/openvpn/server/') && pathname.endsWith('/control') && req.method === 'POST') {
        const serverName = decodeURIComponent(pathname.replace('/api/openvpn/server/', '').replace('/control', ''));
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = JSON.parse(body);
                const action = data.action;
                const result = await controlWireGuardInterface(serverName, action);
                
                if (result.success) {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: true, message: `Interfaz ${serverName} ${action}` }));
                } else {
                    res.writeHead(500, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, error: result.error || 'Error controlando interfaz' }));
                }
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }
    
    // Generar configuración del cliente para un peer
    if (pathname.startsWith('/api/wireguard/interface/') && pathname.endsWith('/peer-config') && req.method === 'POST') {
        const interfaceName = decodeURIComponent(pathname.replace('/api/wireguard/interface/', '').replace('/peer-config', ''));
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = JSON.parse(body);
                const result = await generatePeerClientConfig(interfaceName, data);
                res.writeHead(result.success ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }
    
    // Generar configuración del cliente (WireGuard)
    if (pathname.startsWith('/api/openvpn/server/') && pathname.endsWith('/client-config') && req.method === 'POST') {
        const serverName = decodeURIComponent(pathname.replace('/api/openvpn/server/', '').replace('/client-config', ''));
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = JSON.parse(body);
                const result = await generatePeerClientConfig(serverName, data);
                res.writeHead(result.success ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }
    
    // Obtener información de una interfaz específica
    if (pathname.startsWith('/api/openvpn/server/') && !pathname.endsWith('/control') && !pathname.endsWith('/config') && !pathname.endsWith('/add-client') && !pathname.endsWith('/update-client') && !pathname.endsWith('/remove-client') && !pathname.endsWith('/delete') && !pathname.endsWith('/client-config')) {
        const serverName = decodeURIComponent(pathname.replace('/api/openvpn/server/', ''));
        try {
            const info = await getWireGuardInterfaceInfo(serverName);
            if (info) {
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, server: mapWireGuardInterfaceToOpenVPN(info) }));
            } else {
                res.writeHead(404, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: 'Servidor no encontrado' }));
            }
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }
    
    // Obtener configuración de una interfaz
    if (pathname.startsWith('/api/openvpn/server/') && pathname.endsWith('/config')) {
        const serverName = decodeURIComponent(pathname.replace('/api/openvpn/server/', '').replace('/config', ''));
        try {
            const config = await readWireGuardConfig(serverName);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, config: config, serverName: serverName }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }
    
    // Generar claves (WireGuard)
    if (pathname === '/api/openvpn/generate-keys' && req.method === 'POST') {
        try {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, message: 'WireGuard listo. Las claves se generan automáticamente.' }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }
    
    // Crear nueva interfaz
    if (pathname === '/api/openvpn/create-server' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = JSON.parse(body);
                const result = await createWireGuardInterface(data.serverName, data.config || {});
                res.writeHead(result.success ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }
    
    // Agregar peer
    if (pathname.startsWith('/api/openvpn/server/') && pathname.endsWith('/add-client') && req.method === 'POST') {
        const serverName = decodeURIComponent(pathname.replace('/api/openvpn/server/', '').replace('/add-client', ''));
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = JSON.parse(body);
                const result = await addWireGuardPeer(serverName, {
                    name: data.name || data.clientName,
                    publicKey: data.publicKey || '',
                    allowedIPs: data.allowedIPs || data.ifconfigPush,
                    endpoint: data.endpoint || data.iroute,
                    persistentKeepalive: data.persistentKeepalive,
                    deviceHost: data.deviceHost,
                    deviceUser: data.deviceUser
                });
                res.writeHead(result.success ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }
    
    // Actualizar peer
    if (pathname.startsWith('/api/openvpn/server/') && pathname.endsWith('/update-client') && req.method === 'POST') {
        const serverName = decodeURIComponent(pathname.replace('/api/openvpn/server/', '').replace('/update-client', ''));
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = JSON.parse(body);
                const result = await updateWireGuardPeer(serverName, data.oldPublicKey || data.clientName, {
                    publicKey: data.publicKey || data.oldPublicKey || data.clientName,
                    allowedIPs: data.allowedIPs || data.ifconfigPush,
                    endpoint: data.endpoint || data.iroute,
                    persistentKeepalive: data.persistentKeepalive,
                    name: data.name || data.publicKey || data.clientName,
                    deviceHost: data.deviceHost,
                    deviceUser: data.deviceUser
                });
                res.writeHead(result.success ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }
    
    // Eliminar peer
    if (pathname.startsWith('/api/openvpn/server/') && pathname.endsWith('/remove-client') && req.method === 'POST') {
        const serverName = decodeURIComponent(pathname.replace('/api/openvpn/server/', '').replace('/remove-client', ''));
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = JSON.parse(body);
                const result = await removeWireGuardPeer(serverName, data.publicKey || data.clientName);
                res.writeHead(result.success ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }
    
    // Eliminar interfaz
    if (pathname.startsWith('/api/openvpn/server/') && pathname.endsWith('/delete') && req.method === 'POST') {
        const serverName = decodeURIComponent(pathname.replace('/api/openvpn/server/', '').replace('/delete', ''));
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const result = await deleteWireGuardInterface(serverName);
                res.writeHead(result.success ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }
    
    // Descargar archivo .ovpn del cliente
    if ((req.method === 'GET' || req.method === 'HEAD') && pathname.startsWith('/download/') && pathname.endsWith('.ovpn')) {
        const fileName = pathname.replace('/download/', '');
        const filePath = path.join(__dirname, fileName);
        
        console.log(`[Download] Requested file: ${fileName}, Full path: ${filePath}`);
        
        // Verificar que el archivo existe y es .ovpn
        if (fs.existsSync(filePath) && filePath.endsWith('.ovpn')) {
            const fileContent = fs.readFileSync(filePath);
            res.writeHead(200, {
                'Content-Type': 'application/x-openvpn-profile',
                'Content-Disposition': `attachment; filename="${fileName}"`,
                'Content-Length': fileContent.length
            });
            if (req.method === 'GET') {
                res.end(fileContent);
            } else {
                res.end();
            }
            return;
        } else {
            console.log(`[Download] File not found: ${filePath}, exists: ${fs.existsSync(filePath)}`);
            res.writeHead(404, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: 'Archivo no encontrado', path: filePath }));
            return;
        }
    }

    if (pathname && pathname.startsWith('/dev-access/')) {
        const rest = pathname.replace('/dev-access/', '');
        const parts = rest.split('/').filter(part => part !== '');
        const sessionId = parts.shift() || '';
        if (!sessionId) {
            res.writeHead(404, { 'Content-Type': 'text/plain' });
            res.end('Sesión no encontrada');
            return;
        }
        if (!pathname.endsWith('/') && parts.length === 0) {
            const redirectTarget = `${pathname}/` + (parsedUrl.search || '');
            res.writeHead(302, { Location: redirectTarget });
            res.end();
            return;
        }
        const session = getActiveDevAccessSession(sessionId);
        if (!session) {
            res.writeHead(410, { 'Content-Type': 'text/plain' });
            res.end('Sesión expirada o no disponible');
            return;
        }
        const targetPath = `/${parts.join('/')}`;
        const targetPathWithQuery = `${targetPath}${parsedUrl.search || ''}`;
        const headers = getDevAccessProxyHeaders(req, session, false);
        let proxyReq = null;
        const closeWithError = (message = '') => {
            if (!res.headersSent) {
                res.writeHead(502, { 'Content-Type': 'text/plain' });
            }
            if (!res.writableEnded) {
                res.end(message ? `Error proxy: ${message}` : 'Error proxy');
            }
        };
        const destroyProxy = () => {
            if (proxyReq && !proxyReq.destroyed) {
                proxyReq.destroy();
            }
        };
        req.on('aborted', destroyProxy);
        req.on('error', destroyProxy);
        res.on('error', destroyProxy);
        proxyReq = http.request({
            host: '127.0.0.1',
            port: session.port,
            method: req.method,
            path: targetPathWithQuery,
            headers
        }, (proxyRes) => {
            res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
            proxyRes.on('error', (error) => {
                closeWithError(error.message);
            });
            proxyRes.pipe(res);
        });
        proxyReq.on('error', (error) => {
            closeWithError(error.message);
        });
        req.pipe(proxyReq);
        return;
    }
    
    // Servir archivos estáticos (solo si no es una ruta de API)
    if (req.method === 'GET' && pathname && !pathname.startsWith('/api/')) {
        const filePath = path.join(PUBLIC_DIR, pathname === '/' ? 'index.html' : pathname);
        
        // Verificar si es un archivo estático
        if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
            const ext = path.extname(filePath);
            const contentType = {
                '.html': 'text/html',
                '.js': 'application/javascript',
                '.css': 'text/css',
                '.json': 'application/json'
            }[ext] || 'text/plain';
            
            res.writeHead(200, { 'Content-Type': contentType });
            fs.createReadStream(filePath).pipe(res);
            return;
        }
    }
    
    // 404
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ success: false, error: 'Not found' }));
});

server.on('upgrade', (req, socket, head) => {
    try {
        const parsed = url.parse(req.url);
        const pathname = parsed.pathname || '';
        socket.on('error', () => {
            socket.destroy();
        });
        if (!pathname.startsWith('/dev-access/')) {
            socket.destroy();
            return;
        }
        const rest = pathname.replace('/dev-access/', '');
        const parts = rest.split('/').filter(part => part !== '');
        const sessionId = parts.shift() || '';
        if (!sessionId) {
            socket.destroy();
            return;
        }
        const session = getActiveDevAccessSession(sessionId);
        if (!session) {
            socket.destroy();
            return;
        }
        const targetPath = `/${parts.join('/')}${parsed.search || ''}`;
        const headers = getDevAccessProxyHeaders(req, session, true);
        const headerLines = buildProxyHeaderLines(headers);
        const targetSocket = net.connect(session.port, '127.0.0.1', () => {
            targetSocket.write(`${req.method} ${targetPath} HTTP/1.1\r\n${headerLines}\r\n\r\n`);
            if (head && head.length) {
                targetSocket.write(head);
            }
            socket.pipe(targetSocket).pipe(socket);
        });
        targetSocket.on('error', () => {
            socket.destroy();
        });
    } catch (error) {
        socket.destroy();
    }
});

server.listen(PORT, '0.0.0.0', () => {
    console.log(`Servidor VM Monitor corriendo en http://0.0.0.0:${PORT}`);
    console.log(`Accesible desde: http://localhost:${PORT} o http://192.168.1.137:${PORT}`);
});

scheduleDevAccessCleanup();