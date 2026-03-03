const http = require('http');
const https = require('https');
const crypto = require('crypto');
const { exec, execSync } = require('child_process');
const { promisify } = require('util');
const execAsync = promisify(exec);
const path = require('path');
const fs = require('fs');
const net = require('net');
const url = require('url');

const PORT = parseInt(process.env.PORT, 10) || 8080;
const PUBLIC_DIR = path.join(__dirname, 'public');
const NAS_UPLOAD_MAX_BYTES = Math.max(
    128 * 1024,
    parseInt(process.env.VM_MONITOR_NAS_UPLOAD_MAX_BYTES || '', 10) || (20 * 1024 * 1024)
);

function redactSensitiveCommand(value) {
    return String(value || '')
        .replace(/(SMTP_PASS=)"[^"]*"/g, '$1"[REDACTED]"')
        .replace(/(VM_MONITOR_SMTP_PASS=)[^\s]+/g, '$1[REDACTED]')
        .replace(/(OTP_CODE=)"[^"]*"/g, '$1"[REDACTED]"')
        .replace(/(MAIL_TO=)"[^"]*"/g, '$1"[REDACTED]"')
        .replace(/(password=)[^\s]+/gi, '$1[REDACTED]');
}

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
    const safeCommand = redactSensitiveCommand(command);
    try {
        const options = { timeout: timeout };
        if (cwd) {
            options.cwd = cwd;
        }
        const { stdout, stderr } = await execAsync(command, options);
        if (stderr && !stderr.includes('Warning') && !stderr.includes('already exists')) {
            console.warn(`[WARN] ${safeCommand}: ${stderr}`);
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
        console.error(`[ERROR] ${safeCommand}: ${errorMsg}`);
        const enhancedError = new Error(errorMsg);
        enhancedError.stderr = stderrMsg;
        enhancedError.stdout = stdoutMsg;
        throw enhancedError;
    }
}

function parseLibvirtSshTarget(uriValue) {
    const uri = String(uriValue || '').trim();
    const match = uri.match(/^qemu\+ssh:\/\/([^@\/]+)@([^\/?]+)(?:\/|$)/i);
    if (!match) return null;
    return {
        user: String(match[1] || '').trim(),
        host: String(match[2] || '').trim()
    };
}

const LIBVIRT_SSH_TARGET = parseLibvirtSshTarget(process.env.LIBVIRT_DEFAULT_URI || '');

async function execVmHostCommand(command, timeout = 10000) {
    if (!LIBVIRT_SSH_TARGET?.user || !LIBVIRT_SSH_TARGET?.host) {
        return execCommand(command, timeout);
    }
    const remoteCommand = `ssh -o BatchMode=yes -o StrictHostKeyChecking=no ${LIBVIRT_SSH_TARGET.user}@${LIBVIRT_SSH_TARGET.host} '${escapeSingleQuotes(command)}'`;
    return execCommand(remoteCommand, timeout);
}

// ==================== SSH HELPERS ====================
function escapeSingleQuotes(value) {
    return String(value || '').replace(/'/g, `'\"'\"'`);
}

function sha256Hex(value) {
    return crypto.createHash('sha256').update(String(value || ''), 'utf8').digest('hex');
}

function parseCookies(req) {
    const raw = String(req?.headers?.cookie || '');
    const cookies = {};
    raw.split(';').forEach(part => {
        const idx = part.indexOf('=');
        if (idx <= 0) return;
        const key = part.slice(0, idx).trim();
        const val = part.slice(idx + 1).trim();
        if (!key) return;
        cookies[key] = decodeURIComponent(val || '');
    });
    return cookies;
}

function purgeExpiredAuthSessions() {
    const now = Date.now();
    for (const [token, session] of authSessions.entries()) {
        if (!session || !session.expiresAt || now >= session.expiresAt) {
            authSessions.delete(token);
        }
    }
}

function createAuthSession(user, role = 'worker', permissions = []) {
    purgeExpiredAuthSessions();
    const token = crypto.randomBytes(24).toString('hex');
    const expiresAt = Date.now() + AUTH_SESSION_TTL_MS;
    const normalizedRole = String(role || 'worker').trim().toLowerCase() === 'admin' ? 'admin' : 'worker';
    const normalizedPermissions = normalizeModulePermissions(Array.isArray(permissions) ? permissions : []);
    const sessionPermissions = normalizedRole === 'admin'
        ? [...VM_MONITOR_ALL_MODULE_PERMISSIONS]
        : normalizedPermissions;
    authSessions.set(token, {
        user: String(user || ''),
        role: normalizedRole,
        permissions: sessionPermissions,
        expiresAt
    });
    return { token, expiresAt };
}

function getAuthSession(req) {
    purgeExpiredAuthSessions();
    const cookies = parseCookies(req);
    const token = String(cookies[AUTH_COOKIE_NAME] || '').trim();
    if (!token) return null;
    const session = authSessions.get(token);
    if (!session || Date.now() >= session.expiresAt) {
        authSessions.delete(token);
        return null;
    }
    return {
        token,
        user: session.user,
        role: session.role || 'worker',
        permissions: normalizeModulePermissions(session.permissions || []),
        expiresAt: session.expiresAt
    };
}

function clearAuthSessionByRequest(req) {
    const cookies = parseCookies(req);
    const token = String(cookies[AUTH_COOKIE_NAME] || '').trim();
    if (token) authSessions.delete(token);
}

function buildAuthCookie(token, maxAgeSeconds) {
    const secureFlag = process.env.VM_MONITOR_AUTH_COOKIE_SECURE === '1' ? '; Secure' : '';
    return `${AUTH_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}${secureFlag}`;
}

function normalizeEmailInput(input) {
    return String(input || '').trim().toLowerCase();
}

function isValidEmailInput(input) {
    const email = normalizeEmailInput(input);
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function resolveAuthAccountByEmail(input) {
    const email = normalizeEmailInput(input);
    if (!email) return null;
    for (const account of AUTH_ACCOUNTS) {
        if (account.email === email) return account;
    }
    return null;
}

function getAdminAuthAccount() {
    return AUTH_ACCOUNTS.find(account => account && account.role === 'admin') || null;
}

function enforceAuthThrottle(action, key) {
    const normalizedKey = `${String(action || '').trim().toLowerCase()}:${String(key || '').trim().toLowerCase()}`;
    const now = Date.now();
    const last = authAttemptThrottle.get(normalizedKey) || 0;
    const waitMs = (last + AUTH_ATTEMPT_MIN_INTERVAL_MS) - now;
    if (waitMs > 0) {
        return waitMs;
    }
    authAttemptThrottle.set(normalizedKey, now);
    return 0;
}

function generateAuthOtpCode(length = AUTH_OTP_LENGTH) {
    const max = Math.pow(10, length);
    const min = Math.pow(10, length - 1);
    return String(Math.floor(Math.random() * (max - min)) + min);
}

function purgeExpiredAuthOtpCodes() {
    const now = Date.now();
    for (const [key, item] of authOtpCodes.entries()) {
        if (!item || item.used || !item.expiresAt || now >= item.expiresAt) {
            authOtpCodes.delete(key);
        }
    }
}

async function sendAuthOtpMail({ to, code, expiresMinutes, login }) {
    const pyScript = [
        'import smtplib, ssl, email.utils',
        'from email.message import EmailMessage',
        'host = __import__("os").environ.get("SMTP_HOST", "")',
        'port = int(__import__("os").environ.get("SMTP_PORT", "587"))',
        'user = __import__("os").environ.get("SMTP_USER", "")',
        'password = __import__("os").environ.get("SMTP_PASS", "")',
        'mail_from = __import__("os").environ.get("SMTP_FROM", "no-reply@fitschile.cl")',
        'mail_to = __import__("os").environ.get("MAIL_TO", "")',
        'otp_code = __import__("os").environ.get("OTP_CODE", "")',
        'otp_ttl = __import__("os").environ.get("OTP_TTL_MIN", "10")',
        'otp_login = __import__("os").environ.get("OTP_LOGIN", "")',
        'sent_at = email.utils.formatdate(localtime=True)',
        'subject = f"Codigo de verificacion CLOUD FITSCHILE ({sent_at})"',
        'plain = f"Hola {otp_login},\\n\\nTu codigo temporal es: {otp_code}\\n\\nEste codigo vence en {otp_ttl} minutos, es de un solo uso y no debe compartirse.\\n"',
        'html = f"""<!doctype html>',
        '<html lang="es">',
        '<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">',
        '<title>Codigo de verificacion</title></head>',
        '<body style="margin:0;padding:24px;background:#eef2f7;font-family:Segoe UI,Tahoma,sans-serif;color:#0f172a;">',
        '<table role="presentation" width="100%" cellspacing="0" cellpadding="0"><tr><td align="center">',
        '<table role="presentation" width="640" cellspacing="0" cellpadding="0" style="max-width:640px;background:#ffffff;border:1px solid #dbe3ef;border-radius:12px;padding:28px;">',
        '<tr><td style="font-size:34px;font-weight:700;color:#0b1f44;padding-bottom:10px;">CLOUD FITSCHILE</td></tr>',
        '<tr><td style="border-top:1px solid #e5eaf3;padding-top:24px;">',
        '<p style="font-size:32px;line-height:1.25;margin:0 0 18px 0;color:#243b53;">Tu codigo de verificacion es:</p>',
        '<div style="display:inline-block;background:#dff3e7;border-radius:12px;padding:18px 26px;font-size:54px;letter-spacing:4px;font-weight:700;color:#0f172a;">{otp_code}</div>',
        '<p style="font-size:30px;line-height:1.4;margin:22px 0 0 0;color:#243b53;">Este codigo vence en {otp_ttl} minutos y solo se puede usar una vez.<br>No compartas este codigo con nadie.</p>',
        '</td></tr>',
        '<tr><td style="border-top:1px solid #e5eaf3;padding-top:20px;margin-top:22px;">',
        '<p style="font-size:16px;line-height:1.5;color:#4a5568;margin:0;">Si no solicitaste este acceso, puedes ignorar este correo.</p>',
        '</td></tr>',
        '</table>',
        '</td></tr></table>',
        '</body></html>"""',
        'msg = EmailMessage()',
        'msg["From"] = mail_from',
        'msg["To"] = mail_to',
        'msg["Subject"] = subject',
        'msg["Date"] = sent_at',
        'msg["Message-ID"] = email.utils.make_msgid(domain=mail_from.split("@")[-1])',
        'msg.set_content(plain)',
        'msg.add_alternative(html, subtype="html")',
        'smtp = smtplib.SMTP(host, port, timeout=20)',
        'smtp.ehlo()',
        'ctx = ssl.create_default_context()',
        'ctx.check_hostname = False',
        'ctx.verify_mode = ssl.CERT_NONE',
        'smtp.starttls(context=ctx)',
        'smtp.ehlo()',
        'smtp.login(user, password)',
        'smtp.send_message(msg)',
        'smtp.quit()',
        'print("OK")'
    ].join('\n');
    const envVars = [
        `SMTP_HOST="${escapeForDoubleQuotes(VM_MONITOR_SMTP_HOST)}"`,
        `SMTP_PORT="${escapeForDoubleQuotes(String(VM_MONITOR_SMTP_PORT))}"`,
        `SMTP_USER="${escapeForDoubleQuotes(VM_MONITOR_SMTP_USER)}"`,
        `SMTP_PASS="${escapeForDoubleQuotes(VM_MONITOR_SMTP_PASS)}"`,
        `SMTP_FROM="${escapeForDoubleQuotes(VM_MONITOR_SMTP_FROM)}"`,
        `MAIL_TO="${escapeForDoubleQuotes(to)}"`,
        `OTP_CODE="${escapeForDoubleQuotes(code)}"`,
        `OTP_TTL_MIN="${escapeForDoubleQuotes(String(expiresMinutes))}"`,
        `OTP_LOGIN="${escapeForDoubleQuotes(login)}"`
    ].join(' ');
    const cmd = `${envVars} python3 - <<'PY'\n${pyScript}\nPY`;
    await execCommand(cmd, 30000);
}

function escapeForDoubleQuotes(value) {
    return String(value || '')
        .replace(/\\/g, '\\\\')
        .replace(/"/g, '\\"')
        .replace(/\$/g, '\\$')
        .replace(/`/g, '\\`');
}

function escapeHtml(value) {
    return String(value || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function sanitizeDownloadFileName(value, fallback = 'wireguard-client') {
    const cleaned = String(value || '')
        .trim()
        .replace(/[^a-zA-Z0-9._-]/g, '-')
        .replace(/-+/g, '-')
        .replace(/^[-.]+|[-.]+$/g, '');
    return cleaned || fallback;
}

function getRequestOrigin(req) {
    const forwardedProto = String(req?.headers?.['x-forwarded-proto'] || '').split(',')[0].trim();
    const forwardedHost = String(req?.headers?.['x-forwarded-host'] || '').split(',')[0].trim();
    const proto = forwardedProto || (req?.socket?.encrypted ? 'https' : 'http');
    const host = forwardedHost || String(req?.headers?.host || `localhost:${PORT}`);
    return `${proto}://${host}`;
}

function sanitizeWireGuardEndpointHost(rawHost) {
    const hostHeader = String(rawHost || '').split(',')[0].trim();
    if (!hostHeader) return '';
    let host = hostHeader;
    if (host.startsWith('[')) {
        const closing = host.indexOf(']');
        host = closing > 0 ? host.slice(1, closing) : host;
    } else {
        const firstColon = host.indexOf(':');
        const lastColon = host.lastIndexOf(':');
        // host:port (IPv4 o dominio). En IPv6 sin brackets se mantiene tal cual.
        if (firstColon > 0 && firstColon === lastColon) {
            host = host.slice(0, firstColon);
        }
    }
    host = host.trim();
    if (!host || host === 'localhost' || host === '127.0.0.1' || host === '::1') {
        return '';
    }
    return host;
}

function resolveWireGuardServerEndpoint(req, configuredEndpoint, listenPort) {
    const cleanConfigured = String(configuredEndpoint || '').trim();
    const localhostEndpointRegex = /^(?:localhost|127\.0\.0\.1|\[::1\]|::1)(?::\d+)?$/i;
    if (cleanConfigured && !localhostEndpointRegex.test(cleanConfigured)) {
        const parsedPort = parseInt(listenPort, 10);
        const hasValidListenPort = Number.isFinite(parsedPort) && parsedPort > 0 && parsedPort <= 65535;
        const bracketIpv6WithPort = cleanConfigured.match(/^\[([^\]]+)\]:(\d+)$/);
        if (bracketIpv6WithPort) {
            return hasValidListenPort ? `[${bracketIpv6WithPort[1]}]:${parsedPort}` : cleanConfigured;
        }
        const singleColon = cleanConfigured.indexOf(':') > 0 && cleanConfigured.indexOf(':') === cleanConfigured.lastIndexOf(':');
        if (singleColon) {
            const [host] = cleanConfigured.split(':');
            return hasValidListenPort ? `${host}:${parsedPort}` : cleanConfigured;
        }
        if (hasValidListenPort && cleanConfigured.indexOf(':') === -1) {
            return `${cleanConfigured}:${parsedPort}`;
        }
        return cleanConfigured;
    }
    const forwardedHost = sanitizeWireGuardEndpointHost(req?.headers?.['x-forwarded-host']);
    const requestHost = sanitizeWireGuardEndpointHost(req?.headers?.host);
    const envHost = sanitizeWireGuardEndpointHost(
        process.env.WIREGUARD_PUBLIC_HOST || process.env.PUBLIC_HOST || process.env.EXTERNAL_HOST || ''
    );
    const host = forwardedHost || envHost || requestHost;
    if (!host) return '';
    const parsedPort = parseInt(listenPort, 10);
    if (Number.isFinite(parsedPort) && parsedPort > 0 && parsedPort <= 65535) {
        return `${host}:${parsedPort}`;
    }
    return host;
}

function buildOtpPreviewUrl(req, code, minutes) {
    const origin = getRequestOrigin(req);
    const otpCode = String(code || '').replace(/\D/g, '').slice(0, 8);
    const otpMinutes = String(minutes || '').replace(/\D/g, '').slice(0, 3);
    const query = new url.URLSearchParams({
        code: otpCode || '000000',
        min: otpMinutes || '15'
    }).toString();
    return `${origin}/preview-otp-email.html?${query}`;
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

function extractIPv4FromCidrValue(value) {
    const raw = String(value || '').trim();
    if (!raw) return '';
    const ip = raw.split('/')[0].trim();
    return isValidIPv4(ip) ? ip : '';
}

function resolveWireGuardHostIpFromAllowedIps(allowedIps) {
    if (!Array.isArray(allowedIps)) return '';
    for (const entry of allowedIps) {
        const candidate = extractIPv4FromCidrValue(entry);
        if (candidate) return candidate;
    }
    return '';
}

function isValidUser(value) {
    return /^[a-zA-Z0-9._-]+$/.test(String(value || '').trim());
}

function isValidVmName(value) {
    return /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,62}$/.test(String(value || '').trim());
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
        password: 'V3l0#Tux_C0d3r!',
        ip: '192.168.122.50',
        sudoPassword: ''
    }
};

const VM_SSH_STATE_FILE = path.join(__dirname, 'data', 'vm-ssh-credentials.json');
const VM_WIREGUARD_ASSIGNMENTS_FILE = path.join(__dirname, 'data', 'vm-wireguard-assignments.json');
const VM_NAS_ASSIGNMENTS_FILE = path.join(__dirname, 'data', 'vm-nas-assignments.json');
const DEPLOY_STATE_FILE = path.join(__dirname, 'data', 'deploy.json');
const APPS_STATE_FILE = path.join(__dirname, 'data', 'apps.json');
const APPS_BACKUP_STATE_FILE = path.join(__dirname, 'data', 'apps-backup.json');
const APPROVALS_STATE_FILE = path.join(__dirname, 'data', 'approvals.json');
const DOMAINS_STATE_FILE = path.join(__dirname, 'data', 'domains.json');
const DEV_ACCESS_STATE_FILE = path.join(__dirname, 'data', 'dev-access.json');
const DEV_BRANCH_STATE_FILE = path.join(__dirname, 'data', 'dev-branches.json');
const APPS_RUNTIME_STATE_FILE = path.join(__dirname, 'data', 'apps-runtime.json');
const RUNNERS_DIR_NAME = '.vm-monitor-runners';
const RUNNERS_CACHE_DIR = '.vm-monitor-cache';
const RUNNER_IMAGES = {
    node: 'vm-monitor/node-runner:latest',
    python: 'vm-monitor/python-runner:latest',
    static: 'vm-monitor/static-nginx:latest'
};
const RUNTIME_DEFAULTS = {
    node: {
        devCommand: 'npm run dev',
        prodCommand: 'npm start',
        port: 3000,
        devPort: 3000,
        devInstall: 'install',
        prodInstall: 'ci'
    },
    python: {
        devCommand: 'python main.py',
        prodCommand: 'python main.py',
        port: 8000,
        devPort: 8000,
        pipInstall: true
    },
    static: {
        buildCommand: 'npm run build',
        buildDir: 'dist',
        port: 8080
    }
};

const DEV_ACCESS_BASE_DIR = '/tmp/dev-access';
const DEV_ACCESS_PORT_RANGE = { start: 12000, end: 12100 };
const DEV_ACCESS_MIN_MINUTES = 1;
const DEV_ACCESS_MAX_MINUTES = 1440;
const DEV_ACCESS_CLEANUP_INTERVAL_MS = 60000;
const AUTH_EXTRA_WORKER_EMAILS = Array.from(new Set(
    String(process.env.VM_MONITOR_AUTH_EXTRA_WORKER_EMAILS || 'diege.diaz@duocuc.cl,diego.d.7@hotmail.com')
        .split(',')
        .map(value => String(value || '').trim().toLowerCase())
        .filter(value => value && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value))
));

const AUTH_ACCOUNTS = [
    {
        key: 'cloudfits',
        role: 'admin',
        email: String(process.env.VM_MONITOR_AUTH_ADMIN_EMAIL || 'cloudfits@fitschile.cl').trim().toLowerCase()
    },
    {
        key: 'worker',
        role: 'worker',
        email: String(process.env.VM_MONITOR_AUTH_WORKER_EMAIL || 'worker@fitschile.cl').trim().toLowerCase()
    },
    ...AUTH_EXTRA_WORKER_EMAILS.map((email, index) => ({
        key: `worker_extra_${index + 1}`,
        role: 'worker',
        email
    }))
];
const AUTH_SESSION_TTL_MS = Math.max(60 * 1000, parseInt(process.env.VM_MONITOR_AUTH_SESSION_TTL_MS || '', 10) || (6 * 60 * 60 * 1000));
const AUTH_OTP_TTL_MS = Math.max(60 * 1000, parseInt(process.env.VM_MONITOR_AUTH_OTP_TTL_MS || '', 10) || (15 * 60 * 1000));
const AUTH_OTP_LENGTH = Math.max(4, parseInt(process.env.VM_MONITOR_AUTH_OTP_LENGTH || '', 10) || 6);
const AUTH_ATTEMPT_MIN_INTERVAL_MS = Math.max(1000, parseInt(process.env.VM_MONITOR_AUTH_ATTEMPT_MIN_INTERVAL_MS || '', 10) || 5000);
const AUTH_ADMIN_FIXED_CODE_ENABLED = process.env.VM_MONITOR_AUTH_ADMIN_FIXED_CODE_ENABLED === '1';
const AUTH_ADMIN_FIXED_CODE_RAW = String(process.env.VM_MONITOR_AUTH_ADMIN_FIXED_CODE || '112233').trim();
const AUTH_ADMIN_FIXED_CODE = AUTH_ADMIN_FIXED_CODE_RAW.replace(/\D/g, '').slice(0, AUTH_OTP_LENGTH).padStart(AUTH_OTP_LENGTH, '0');
const AUTH_OTP_DEBUG_RESPONSE = process.env.VM_MONITOR_AUTH_OTP_DEBUG_RESPONSE === '1';
const VM_MONITOR_SMTP_HOST = process.env.VM_MONITOR_SMTP_HOST || '192.168.122.4';
const VM_MONITOR_SMTP_PORT = parseInt(process.env.VM_MONITOR_SMTP_PORT || '', 10) || 587;
const VM_MONITOR_SMTP_USER = process.env.VM_MONITOR_SMTP_USER || 'relay';
const VM_MONITOR_SMTP_PASS = process.env.VM_MONITOR_SMTP_PASS || 'RelayFITS2026Init';
const VM_MONITOR_SMTP_FROM = process.env.VM_MONITOR_SMTP_FROM || 'no-reply@mail.fitschile.cl';
const AUTH_UI_PROXY_PORT = parseInt(process.env.VM_MONITOR_AUTH_UI_PORT || '', 10) || 3005;
const AUTH_API_PROXY_PORT = parseInt(process.env.VM_MONITOR_AUTH_API_PORT || '', 10) || 3004;
const VM_MONITOR_AUTH_DEBUG_API_BASE = String(process.env.VM_MONITOR_AUTH_DEBUG_API_BASE || `http://127.0.0.1:${AUTH_API_PROXY_PORT}`).trim().replace(/\/$/, '');
const VM_MONITOR_AUTH_DEBUG_LOGIN = String(process.env.VM_MONITOR_AUTH_DEBUG_LOGIN || 'admin').trim();
const VM_MONITOR_AUTH_DEBUG_PASSWORD = String(process.env.VM_MONITOR_AUTH_DEBUG_PASSWORD || 'admin123').trim();
const VM_MONITOR_AUTH_DEBUG_APP_ID = parseInt(process.env.VM_MONITOR_AUTH_DEBUG_APP_ID || '', 10) || 1;
const VM_MONITOR_AUTH_APP_ID = parseInt(process.env.VM_MONITOR_AUTH_APP_ID || '', 10) || 0;
const VM_MONITOR_AUTH_APP_NAME = String(process.env.VM_MONITOR_AUTH_APP_NAME || 'VM-MONITOR').trim();
const VM_MONITOR_AUTH_APP_KEY = String(process.env.VM_MONITOR_AUTH_APP_KEY || '').trim();
const VM_MONITOR_MODULES = Object.freeze({
    KVM: 'module:kvm',
    WIREGUARD: 'module:wireguard',
    APPS: 'module:apps',
    APPS_BACKUP: 'module:apps-backup',
    DOMAINS: 'module:domains',
    OPENVPN: 'module:openvpn'
});
const VM_MONITOR_ALL_MODULE_PERMISSIONS = Object.freeze(Object.values(VM_MONITOR_MODULES));
const VM_MONITOR_DEFAULT_WORKER_MODULES = Object.freeze([
    VM_MONITOR_MODULES.KVM,
    VM_MONITOR_MODULES.APPS_BACKUP,
    VM_MONITOR_MODULES.DOMAINS
]);
const VM_CREATE_DEFAULT_IMAGE_CANDIDATES = Object.freeze([
    String(process.env.VM_MONITOR_DEBIAN_BASE_IMAGE || '').trim(),
    '/var/lib/libvirt/images/debian12-base.qcow2',
    '/var/lib/libvirt/images/debian12-template.qcow2',
    '/var/lib/libvirt/images/debian12-wg.qcow2',
    '/home/vmadmin/debian12-wg.qcow2',
    '/home/fits/debian12-wg.qcow2'
].filter(Boolean));
const VM_CREATE_DISK_DIR_CANDIDATES = Object.freeze([
    '/mnt/data-nvme3/libvirt-images',
    '/mnt/kvm-host/libvirt-images',
    '/var/lib/libvirt/images'
]);
const VM_CREATE_DISK_DIR = String(process.env.VM_MONITOR_VM_DISK_DIR || '').trim();
const NAS_VOLUMES_ROOT_CANDIDATES = Object.freeze([
    String(process.env.VM_MONITOR_NAS_ROOT_DIR || '').trim(),
    '/home/vmadmin/vm-monitor-wg/data/nas-volumes',
    '/mnt/data-nvme3/nas-volumes',
    '/mnt/kvm-host/nas-volumes',
    '/var/lib/vm-monitor/nas-volumes'
].filter(Boolean));
const AUTH_COOKIE_NAME = 'vm_monitor_sid';
const authSessions = new Map();
const authOtpCodes = new Map();
const authAttemptThrottle = new Map();
const vmCreateTasks = new Map();
const VM_CREATE_TASK_TTL_MS = parseInt(process.env.VM_MONITOR_VM_CREATE_TASK_TTL_MS || '', 10) || (12 * 60 * 60 * 1000);
const VM_CREATE_WAIT_LAN_IP_TIMEOUT_MS = parseInt(process.env.VM_MONITOR_WAIT_LAN_IP_TIMEOUT_MS || '', 10) || (2 * 60 * 1000);
const VM_CREATE_WAIT_WG_HANDSHAKE_TIMEOUT_MS = parseInt(process.env.VM_MONITOR_WAIT_WG_HANDSHAKE_TIMEOUT_MS || '', 10) || (90 * 1000);
const VM_MONITOR_WG_BOOTSTRAP_ENDPOINT_HOST = String(process.env.VM_MONITOR_WG_BOOTSTRAP_ENDPOINT_HOST || '').trim();

async function fetchAuthApiJson(pathname, options = {}) {
    const urlValue = `${VM_MONITOR_AUTH_DEBUG_API_BASE}${pathname}`;
    const response = await fetch(urlValue, options);
    const text = await response.text();
    let data = {};
    try {
        data = text ? JSON.parse(text) : {};
    } catch (error) {
        data = { success: false, error: text || 'Invalid JSON response' };
    }
    return { ok: response.ok, status: response.status, data };
}

async function getAuthActiveEmailsDebug() {
    const appsRes = await fetchAuthApiJson('/api/auth/applications', { method: 'GET' });
    if (!appsRes.ok || !appsRes.data?.success) {
        throw new Error(appsRes.data?.error || appsRes.data?.message || 'No se pudieron listar aplicaciones');
    }
    const applications = appsRes.data?.data?.applications || [];
    const appId = applications.length > 0 ? applications[0].app_id : 1;
    const loginRes = await fetchAuthApiJson('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            username: VM_MONITOR_AUTH_DEBUG_LOGIN,
            password: VM_MONITOR_AUTH_DEBUG_PASSWORD,
            app_id: appId
        })
    });
    if (!loginRes.ok || !loginRes.data?.success) {
        throw new Error(loginRes.data?.error || loginRes.data?.message || 'No se pudo autenticar en API de autenticación');
    }
    const token = String(loginRes.data?.data?.token || '').trim();
    if (!token) {
        throw new Error('Token vacío en API de autenticación');
    }
    const usersRes = await fetchAuthApiJson('/api/users?limit=500&page=1', {
        method: 'GET',
        headers: { Authorization: `Bearer ${token}` }
    });
    if (!usersRes.ok || !usersRes.data?.success) {
        throw new Error(usersRes.data?.error || usersRes.data?.message || 'No se pudieron obtener usuarios');
    }
    const users = usersRes.data?.data?.users || [];
    return users
        .filter(user => !!user && user.is_active && user.email)
        .map(user => String(user.email).trim())
        .filter(Boolean);
}

function isAdminRoleValue(role) {
    return String(role || '').trim().toLowerCase() === 'admin';
}

function defaultPermissionsForRole(role) {
    return isAdminRoleValue(role)
        ? [...VM_MONITOR_ALL_MODULE_PERMISSIONS]
        : [...VM_MONITOR_DEFAULT_WORKER_MODULES];
}

function normalizeModulePermission(value) {
    const normalized = String(value || '').trim().toLowerCase();
    if (!normalized) return '';
    const aliases = {
        'module:kvm': VM_MONITOR_MODULES.KVM,
        'kvm': VM_MONITOR_MODULES.KVM,
        'kvm/vm': VM_MONITOR_MODULES.KVM,
        'vm': VM_MONITOR_MODULES.KVM,
        'module:wireguard': VM_MONITOR_MODULES.WIREGUARD,
        'wireguard': VM_MONITOR_MODULES.WIREGUARD,
        'wg': VM_MONITOR_MODULES.WIREGUARD,
        'module:apps': VM_MONITOR_MODULES.APPS,
        'apps': VM_MONITOR_MODULES.APPS,
        'module:apps-backup': VM_MONITOR_MODULES.APPS_BACKUP,
        'apps-backup': VM_MONITOR_MODULES.APPS_BACKUP,
        'apps_backup': VM_MONITOR_MODULES.APPS_BACKUP,
        'apps respaldo': VM_MONITOR_MODULES.APPS_BACKUP,
        'backup': VM_MONITOR_MODULES.APPS_BACKUP,
        'module:domains': VM_MONITOR_MODULES.DOMAINS,
        'domains': VM_MONITOR_MODULES.DOMAINS,
        'dominios': VM_MONITOR_MODULES.DOMAINS,
        'module:openvpn': VM_MONITOR_MODULES.OPENVPN,
        'openvpn': VM_MONITOR_MODULES.OPENVPN
    };
    if (aliases[normalized]) return aliases[normalized];
    return VM_MONITOR_ALL_MODULE_PERMISSIONS.includes(normalized) ? normalized : '';
}

function normalizeModulePermissions(values) {
    const raw = Array.isArray(values)
        ? values
        : (typeof values === 'string' ? values.split(',') : []);
    const tokens = raw
        .map(item => String(item || '').trim().toLowerCase())
        .filter(Boolean);
    if (!tokens.length) return [];
    if (tokens.includes('all') || tokens.includes('*')) {
        return [...VM_MONITOR_ALL_MODULE_PERMISSIONS];
    }
    const mapped = new Set();
    tokens.forEach(token => {
        const normalized = normalizeModulePermission(token);
        if (normalized) mapped.add(normalized);
    });
    if (!mapped.size && tokens.includes('admin')) {
        return [...VM_MONITOR_ALL_MODULE_PERMISSIONS];
    }
    return Array.from(mapped);
}

function resolveVmMonitorAuthApplication(applications) {
    const apps = Array.isArray(applications) ? applications : [];
    if (!apps.length) return null;
    const byId = VM_MONITOR_AUTH_APP_ID > 0
        ? apps.find(item => Number(item?.app_id || 0) === VM_MONITOR_AUTH_APP_ID)
        : null;
    if (byId) return byId;
    const byKey = VM_MONITOR_AUTH_APP_KEY
        ? apps.find(item => String(item?.app_key || '').trim() === VM_MONITOR_AUTH_APP_KEY)
        : null;
    if (byKey) return byKey;
    const targetName = VM_MONITOR_AUTH_APP_NAME.toLowerCase();
    if (targetName) {
        const exactByName = apps.find(item => String(item?.app_name || '').trim().toLowerCase() === targetName);
        if (exactByName) return exactByName;
        const partialByName = apps.find(item => String(item?.app_name || '').trim().toLowerCase().includes(targetName));
        if (partialByName) return partialByName;
    }
    const byDefaultName = apps.find(item => String(item?.app_name || '').toLowerCase().includes('vm-monitor'));
    if (byDefaultName) return byDefaultName;
    return apps.find(item => item?.is_active !== false) || apps[0];
}

async function fetchAuthDebugToken(appId) {
    const candidates = Array.from(new Set(
        [VM_MONITOR_AUTH_DEBUG_APP_ID, appId, 1]
            .map(value => parseInt(value, 10))
            .filter(value => Number.isInteger(value) && value > 0)
    ));
    let lastError = null;
    for (const candidateAppId of candidates) {
        const loginRes = await fetchAuthApiJson('/api/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                username: VM_MONITOR_AUTH_DEBUG_LOGIN,
                password: VM_MONITOR_AUTH_DEBUG_PASSWORD,
                app_id: candidateAppId
            })
        });
        if (!loginRes.ok || !loginRes.data?.success) {
            lastError = loginRes.data?.error || loginRes.data?.message || 'No se pudo autenticar en API de autenticación';
            continue;
        }
        const token = String(loginRes.data?.data?.token || '').trim();
        if (!token) {
            lastError = 'Token vacío en API de autenticación';
            continue;
        }
        return token;
    }
    throw new Error(lastError || 'No se pudo autenticar en API de autenticación');
}

async function fetchAuthUserProfileByEmail(email) {
    const normalizedEmail = normalizeEmailInput(email);
    if (!normalizedEmail) {
        return { found: false };
    }
    const appsRes = await fetchAuthApiJson('/api/auth/applications', { method: 'GET' });
    if (!appsRes.ok || !appsRes.data?.success) {
        throw new Error(appsRes.data?.error || appsRes.data?.message || 'No se pudieron listar aplicaciones');
    }
    const applications = appsRes.data?.data?.applications || [];
    const targetApp = resolveVmMonitorAuthApplication(applications);
    const token = await fetchAuthDebugToken(targetApp?.app_id || 1);
    const usersRes = await fetchAuthApiJson('/api/users?limit=500&page=1', {
        method: 'GET',
        headers: { Authorization: `Bearer ${token}` }
    });
    if (!usersRes.ok || !usersRes.data?.success) {
        throw new Error(usersRes.data?.error || usersRes.data?.message || 'No se pudieron obtener usuarios');
    }
    const users = usersRes.data?.data?.users || [];
    const user = users.find(item => normalizeEmailInput(item?.email || '') === normalizedEmail) || null;
    if (!user) {
        return { found: false };
    }
    const userIsActive = user?.is_active !== false;
    if (!userIsActive) {
        return {
            found: true,
            isActive: false,
            userId: user.user_id,
            email: normalizedEmail
        };
    }
    const userId = parseInt(user.user_id, 10);
    const accessRes = await fetchAuthApiJson(`/api/users/${userId}/app-access`, {
        method: 'GET',
        headers: { Authorization: `Bearer ${token}` }
    });
    if (!accessRes.ok || !accessRes.data?.success) {
        throw new Error(accessRes.data?.error || accessRes.data?.message || 'No se pudo obtener acceso por aplicación');
    }
    const accessList = accessRes.data?.data?.access || [];
    const targetAppId = Number(targetApp?.app_id || 0);
    const targetAppKey = String(targetApp?.app_key || '').trim();
    const targetAppName = String(targetApp?.app_name || VM_MONITOR_AUTH_APP_NAME || '').trim().toLowerCase();
    const matchingAccessEntries = accessList.filter(entry => {
        const entryAppId = Number(entry?.app_id || 0);
        if (targetAppId && entryAppId === targetAppId) return true;
        const entryAppKey = String(entry?.app_key || '').trim();
        if (targetAppKey && entryAppKey && entryAppKey === targetAppKey) return true;
        const entryAppName = String(entry?.app_name || '').trim().toLowerCase();
        return !!(targetAppName && entryAppName && entryAppName === targetAppName);
    });
    const accessEntry = matchingAccessEntries
        .sort((a, b) => {
            const aActive = a?.is_active !== false ? 1 : 0;
            const bActive = b?.is_active !== false ? 1 : 0;
            if (aActive !== bActive) return bActive - aActive;
            const aUpdated = new Date(a?.updated_at || a?.created_at || 0).getTime();
            const bUpdated = new Date(b?.updated_at || b?.created_at || 0).getTime();
            return bUpdated - aUpdated;
        })[0] || null;
    const hasAppAccess = !!(accessEntry && accessEntry.is_active !== false);
    const resolvedRole = String(
        accessEntry?.access_role
        || accessEntry?.role
        || user?.role
        || ((Array.isArray(user?.roles) && user.roles[0]) || 'worker')
    ).trim().toLowerCase();
    return {
        found: true,
        isActive: true,
        userId,
        email: normalizedEmail,
        hasAppAccess,
        role: isAdminRoleValue(resolvedRole) ? 'admin' : 'worker',
        permissions: normalizeModulePermissions(accessEntry?.permissions || []),
        app: targetApp
    };
}

async function resolveAuthSessionProfileForEmail(email, fallbackRole = 'worker') {
    const normalizedEmail = normalizeEmailInput(email);
    const fallbackAccount = resolveAuthAccountByEmail(normalizedEmail);
    let authApiError = null;
    try {
        const authProfile = await fetchAuthUserProfileByEmail(normalizedEmail);
        if (authProfile?.found) {
            if (!authProfile.isActive) {
                return {
                    ok: false,
                    code: 'auth_user_inactive',
                    message: 'Cuenta inactiva'
                };
            }
            if (!authProfile.hasAppAccess) {
                if (fallbackAccount && isAdminRoleValue(fallbackAccount.role)) {
                    return {
                        ok: true,
                        email: normalizedEmail,
                        role: 'admin',
                        permissions: defaultPermissionsForRole('admin'),
                        source: 'local-admin-fallback'
                    };
                }
                return {
                    ok: false,
                    code: 'auth_user_not_authorized',
                    message: 'Correo sin acceso a CLOUD FITSCHILE'
                };
            }
            const resolvedRole = isAdminRoleValue(authProfile.role)
                ? 'admin'
                : (isAdminRoleValue(fallbackRole) ? 'admin' : 'worker');
            const resolvedPermissions = resolvedRole === 'admin'
                ? defaultPermissionsForRole('admin')
                : normalizeModulePermissions(authProfile.permissions || []);
            return {
                ok: true,
                email: normalizedEmail,
                role: resolvedRole,
                permissions: resolvedPermissions,
                source: 'auth-api',
                userId: authProfile.userId,
                app: authProfile.app || null
            };
        }
    } catch (error) {
        authApiError = error;
        console.warn('[AUTH] No se pudo resolver perfil desde API externa:', error.message || error);
    }
    if (fallbackAccount) {
        return {
            ok: true,
            email: normalizedEmail,
            role: isAdminRoleValue(fallbackAccount.role) ? 'admin' : 'worker',
            permissions: defaultPermissionsForRole(fallbackAccount.role),
            source: 'local'
        };
    }
    if (authApiError) {
        return {
            ok: false,
            code: 'auth_provider_unavailable',
            message: 'No se pudo validar acceso en el proveedor de autenticación'
        };
    }
    return {
        ok: false,
        code: 'auth_user_not_found',
        message: 'Correo no habilitado'
    };
}

async function refreshAuthSessionProfile(session) {
    if (!session || !session.token || !session.user) {
        return session;
    }
    try {
        const resolved = await resolveAuthSessionProfileForEmail(session.user, session.role || 'worker');
        if (!resolved?.ok) {
            if (['auth_user_not_authorized', 'auth_user_inactive', 'auth_user_not_found'].includes(resolved.code)) {
                authSessions.delete(session.token);
                return null;
            }
            return session;
        }
        const nextRole = isAdminRoleValue(resolved.role) ? 'admin' : 'worker';
        const nextPermissions = nextRole === 'admin'
            ? defaultPermissionsForRole('admin')
            : normalizeModulePermissions(resolved.permissions || []);
        const currentPermissions = normalizeModulePermissions(session.permissions || []);
        const roleChanged = nextRole !== (session.role || 'worker');
        const permsChanged = JSON.stringify(nextPermissions) !== JSON.stringify(currentPermissions);
        if (!roleChanged && !permsChanged) {
            return session;
        }
        const stored = authSessions.get(session.token);
        if (!stored) return null;
        authSessions.set(session.token, {
            ...stored,
            role: nextRole,
            permissions: nextPermissions
        });
        return {
            ...session,
            role: nextRole,
            permissions: nextPermissions
        };
    } catch (error) {
        return session;
    }
}

function resolveRequiredModulesForApiPath(pathname) {
    const pathValue = String(pathname || '').trim();
    if (!pathValue.startsWith('/api/')) return [];
    if (pathValue.startsWith('/api/openvpn/')) {
        return [VM_MONITOR_MODULES.OPENVPN, VM_MONITOR_MODULES.WIREGUARD];
    }
    if (pathValue.startsWith('/api/wireguard/')) {
        return [VM_MONITOR_MODULES.WIREGUARD, VM_MONITOR_MODULES.OPENVPN];
    }
    if (pathValue.startsWith('/api/apps-backup/')) {
        return [VM_MONITOR_MODULES.APPS_BACKUP];
    }
    if (pathValue.startsWith('/api/sftp-etl/')) {
        return [VM_MONITOR_MODULES.APPS_BACKUP];
    }
    if (pathValue.startsWith('/api/nas/')) {
        return [VM_MONITOR_MODULES.APPS_BACKUP];
    }
    if (pathValue === '/api/apps/containers') {
        return [VM_MONITOR_MODULES.APPS, VM_MONITOR_MODULES.APPS_BACKUP];
    }
    if (pathValue.startsWith('/api/apps/docker/')) {
        return [VM_MONITOR_MODULES.APPS, VM_MONITOR_MODULES.APPS_BACKUP];
    }
    if (pathValue.startsWith('/api/apps/')) {
        return [VM_MONITOR_MODULES.APPS];
    }
    if (pathValue.startsWith('/api/domains')) {
        return [VM_MONITOR_MODULES.DOMAINS];
    }
    if (
        pathValue === '/api/vms'
        || pathValue.startsWith('/api/vms/')
    ) {
        return [VM_MONITOR_MODULES.KVM, VM_MONITOR_MODULES.APPS, VM_MONITOR_MODULES.APPS_BACKUP];
    }
    if (
        pathValue === '/api/kvms'
        || pathValue === '/api/system/disks'
        || pathValue === '/api/storage/pools'
        || pathValue === '/api/networks'
        || pathValue.startsWith('/api/storage/pool/')
        || pathValue.startsWith('/api/vm/')
    ) {
        return [VM_MONITOR_MODULES.KVM];
    }
    return [];
}

function parsePercentValue(input, fallback = 0) {
    const numeric = parseFloat(String(input || '').replace('%', '').trim());
    return Number.isFinite(numeric) ? numeric : fallback;
}

function isValidDockerVolumeName(value) {
    return /^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,126}$/.test(String(value || '').trim());
}

async function resolveNasRootDir() {
    for (const candidateDir of NAS_VOLUMES_ROOT_CANDIDATES) {
        if (!candidateDir || !isSafePath(candidateDir)) continue;
        try {
            await execVmHostCommand(`mkdir -p '${escapeSingleQuotes(candidateDir)}'`);
            const output = await execVmHostCommand(`test -d '${escapeSingleQuotes(candidateDir)}' && echo "ok" || echo "no"`);
            if (output.trim() === 'ok') {
                return candidateDir;
            }
        } catch (error) {
            // continuar con siguiente candidato
        }
    }
    throw new Error('No se pudo resolver directorio raíz para volúmenes NAS');
}

async function listNasVolumes() {
    const namesOutput = await execVmHostCommand(`docker volume ls --filter "label=vm-monitor.nas=true" --format "{{.Name}}" 2>/dev/null || true`);
    const volumeNames = Array.from(new Set(
        String(namesOutput || '')
            .split('\n')
            .map(value => value.trim())
            .filter(Boolean)
    ));
    const volumes = [];
    for (const volumeName of volumeNames) {
        if (!isValidDockerVolumeName(volumeName)) continue;
        const inspectRaw = await execVmHostCommand(`docker volume inspect '${escapeSingleQuotes(volumeName)}' 2>/dev/null || true`);
        const inspectList = (() => {
            try {
                return JSON.parse(inspectRaw || '[]');
            } catch (error) {
                return [];
            }
        })();
        const inspect = Array.isArray(inspectList) ? inspectList[0] : null;
        const mountPoint = String(inspect?.Mountpoint || '').trim();
        const hostPath = String(inspect?.Options?.device || '').trim();
        const labels = inspect?.Labels && typeof inspect.Labels === 'object' ? inspect.Labels : {};
        const requestedSizeGB = parseInt(String(labels['vm-monitor.nas.sizeGb'] || '0'), 10) || 0;
        const realSizeGB = parseInt(String(labels['vm-monitor.nas.realSizeGb'] || '0'), 10) || 0;
        let usage = { usedBytes: 0, totalBytes: 0, availBytes: 0, usePercent: 0 };
        const usagePath = (hostPath && isSafePath(hostPath)) ? hostPath : ((mountPoint && isSafePath(mountPoint)) ? mountPoint : '');
        let fsUsage = { totalBytes: 0, usedBytes: 0, availBytes: 0, usePercent: 0 };
        let volumeUsedBytes = 0;
        if (usagePath) {
            const diskOutput = await execVmHostCommand(`df -B1 --output=size,used,avail,pcent '${escapeSingleQuotes(usagePath)}' | tail -n 1 2>/dev/null || true`);
            const parts = String(diskOutput || '').trim().split(/\s+/);
            fsUsage = {
                totalBytes: parseBytesValue(parts[0], 0),
                usedBytes: parseBytesValue(parts[1], 0),
                availBytes: parseBytesValue(parts[2], 0),
                usePercent: parsePercentValue(parts[3], 0)
            };
            const duOutput = await execVmHostCommand(`du -sb '${escapeSingleQuotes(usagePath)}' 2>/dev/null | awk '{print $1}' || true`);
            volumeUsedBytes = parseBytesValue(String(duOutput || '').trim(), 0);
        }
        const realSizeBytes = realSizeGB > 0 ? realSizeGB * 1024 * 1024 * 1024 : 0;
        if (realSizeBytes > 0) {
            const logicalUsedBytes = Math.max(0, volumeUsedBytes);
            const logicalAvailBytes = Math.max(0, realSizeBytes - logicalUsedBytes);
            const logicalUsePercent = realSizeBytes > 0 ? Math.min(100, (logicalUsedBytes / realSizeBytes) * 100) : 0;
            usage = {
                totalBytes: realSizeBytes,
                usedBytes: logicalUsedBytes,
                availBytes: logicalAvailBytes,
                usePercent: logicalUsePercent,
                physicalTotalBytes: fsUsage.totalBytes,
                physicalUsedBytes: fsUsage.usedBytes,
                physicalAvailBytes: fsUsage.availBytes,
                physicalUsePercent: fsUsage.usePercent
            };
        } else {
            usage = {
                totalBytes: fsUsage.totalBytes,
                usedBytes: fsUsage.usedBytes,
                availBytes: fsUsage.availBytes,
                usePercent: fsUsage.usePercent,
                physicalTotalBytes: fsUsage.totalBytes,
                physicalUsedBytes: fsUsage.usedBytes,
                physicalAvailBytes: fsUsage.availBytes,
                physicalUsePercent: fsUsage.usePercent
            };
        }
        volumes.push({
            name: volumeName,
            mountPoint,
            hostPath,
            createdAt: inspect?.CreatedAt || '',
            driver: inspect?.Driver || 'local',
            labels,
            requestedSizeGB,
            realSizeGB,
            usage
        });
    }
    // Excepción operativa: incluir volúmenes legacy dentro de la VM ETL (no son docker volumes del host).
    try {
        const legacyVolumes = await listLegacyNasVolumesFromVm();
        legacyVolumes.forEach(item => {
            if (!item?.name) return;
            if (!volumes.find(existing => existing.name === item.name)) {
                volumes.push(item);
            }
        });
    } catch (error) {
        // Silencioso: si falla VM legacy, no romper listado NAS
    }
    return volumes.sort((a, b) => a.name.localeCompare(b.name));
}

async function listLegacyNasVolumesFromVm() {
    const vmName = 'debian12-etl-volumes01';
    const resolved = await resolveVmSshCredentials(vmName, {});
    const output = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: `df -B1 --output=target,size,used,avail,pcent /volumes/etl-xlsx /volumes/etl-workspace 2>/dev/null | tail -n +2`,
        sudoPassword: resolved.sudoPassword,
        requireSudo: false
    });
    const rows = String(output || '')
        .split('\n')
        .map(line => line.trim())
        .filter(Boolean)
        .map(line => {
            const parts = line.split(/\s+/);
            return {
                target: parts[0] || '',
                totalBytes: parseBytesValue(parts[1], 0),
                usedBytes: parseBytesValue(parts[2], 0),
                availBytes: parseBytesValue(parts[3], 0),
                usePercent: parsePercentValue(parts[4], 0)
            };
        })
        .filter(item => item.target === '/volumes/etl-xlsx' || item.target === '/volumes/etl-workspace');
    return rows.map(item => ({
        name: path.basename(item.target),
        mountPoint: item.target,
        hostPath: item.target,
        createdAt: '',
        driver: 'legacy-vm',
        labels: { 'vm-monitor.nas.legacy': 'true', 'vm-monitor.nas.vm': vmName },
        requestedSizeGB: 0,
        realSizeGB: 0,
        usage: {
            totalBytes: item.totalBytes,
            usedBytes: item.usedBytes,
            availBytes: item.availBytes,
            usePercent: item.usePercent
        }
    }));
}

async function getNasVolumeDetails(volumeName) {
    const targetName = String(volumeName || '').trim();
    if (!isValidDockerVolumeName(targetName)) {
        throw new Error('Nombre de volumen inválido');
    }
    const volumes = await listNasVolumes();
    const volume = volumes.find(item => item.name === targetName);
    if (!volume) {
        throw new Error(`Volumen "${targetName}" no encontrado`);
    }
    const mountPoint = String(volume.hostPath || volume.mountPoint || '').trim();
    const details = {
        volume,
        branches: { canBytes: 0, casBytes: 0, totalBytes: 0 },
        uploads: {
            last24h: { can: 0, cas: 0, total: 0 },
            last7d: { can: 0, cas: 0, total: 0 }
        },
        recentFiles: [],
        legacy: null
    };
    if (!mountPoint || !isSafePath(mountPoint)) {
        return details;
    }

    const uploads24hOutput = await execVmHostCommand(`find '${escapeSingleQuotes(mountPoint)}' -type f -mtime -1 2>/dev/null | wc -l`);
    const uploads7dOutput = await execVmHostCommand(`find '${escapeSingleQuotes(mountPoint)}' -type f -mtime -7 2>/dev/null | wc -l`);
    details.uploads.last24h.total = parseBytesValue(String(uploads24hOutput || '').trim(), 0);
    details.uploads.last7d.total = parseBytesValue(String(uploads7dOutput || '').trim(), 0);
    details.uploads.last24h.can = 0;
    details.uploads.last24h.cas = 0;
    details.uploads.last7d.can = 0;
    details.uploads.last7d.cas = 0;

    const recentFilesOutput = await execVmHostCommand(`find '${escapeSingleQuotes(mountPoint)}' -type f -printf '%T@|%s|%p\\n' 2>/dev/null | sort -nr | head -n 20`);
    details.recentFiles = String(recentFilesOutput || '')
        .split('\n')
        .map(line => line.trim())
        .filter(Boolean)
        .map(line => {
            const parts = line.split('|');
            const epoch = parseFloat(parts[0] || '0');
            const sizeBytes = parseBytesValue(parts[1], 0);
            const fullPath = parts.slice(2).join('|');
            const user = 'n/a';
            return {
                name: path.basename(fullPath || ''),
                user,
                path: fullPath,
                sizeBytes,
                modifiedAt: Number.isFinite(epoch) && epoch > 0 ? new Date(Math.floor(epoch * 1000)).toISOString() : ''
            };
        });

    if (targetName === 'etl-xlsx' || targetName === 'etl-workspace') {
        try {
            details.legacy = await getSftpEtlStatus();
        } catch (error) {
            details.legacy = null;
        }
    }
    return details;
}

function normalizeNasBrowsePath(input) {
    const raw = String(input || '').trim().replace(/\\/g, '/');
    if (!raw) return '';
    const normalized = path.posix.normalize(`/${raw}`).replace(/^\/+/, '');
    if (!normalized || normalized === '.') return '';
    const clean = normalized
        .split('/')
        .filter(part => part && part !== '.' && part !== '..')
        .join('/');
    return clean;
}

async function browseNasPathOnHost(basePath, relativePath = '') {
    const browsePath = normalizeNasBrowsePath(relativePath);
    const pyScript = [
        'import json, os, stat',
        'base = os.environ.get("NAS_BASE", "").strip()',
        'rel = os.environ.get("NAS_REL", "").strip().replace("\\\\\\\\", "/")',
        'if not base:',
        '    print(json.dumps({"success": False, "error": "Ruta base inválida"}))',
        '    raise SystemExit(0)',
        'base_real = os.path.realpath(base)',
        'target_real = os.path.realpath(os.path.join(base_real, rel.lstrip("/")))',
        'try:',
        '    common = os.path.commonpath([base_real, target_real])',
        'except Exception:',
        '    common = ""',
        'if common != base_real:',
        '    print(json.dumps({"success": False, "error": "Ruta fuera del volumen"}))',
        '    raise SystemExit(0)',
        'if not os.path.isdir(base_real):',
        '    print(json.dumps({"success": False, "error": "Ruta base no disponible"}))',
        '    raise SystemExit(0)',
        'if not os.path.exists(target_real):',
        '    print(json.dumps({"success": False, "error": "Ruta no encontrada"}))',
        '    raise SystemExit(0)',
        'if not os.path.isdir(target_real):',
        '    print(json.dumps({"success": False, "error": "La ruta no es una carpeta"}))',
        '    raise SystemExit(0)',
        'entries = []',
        'for name in os.listdir(target_real):',
        '    full = os.path.join(target_real, name)',
        '    try:',
        '        st = os.lstat(full)',
        '    except OSError:',
        '        continue',
        '    is_link = stat.S_ISLNK(st.st_mode)',
        '    is_dir = os.path.isdir(full) if is_link else stat.S_ISDIR(st.st_mode)',
        '    item_type = "dir" if is_dir else "file"',
        '    rel_item = os.path.relpath(full, base_real).replace(os.sep, "/")',
        '    if rel_item == ".":',
        '        rel_item = ""',
        '    entries.append({',
        '        "name": name,',
        '        "path": rel_item,',
        '        "type": item_type,',
        '        "sizeBytes": int(st.st_size),',
        '        "modifiedAt": int(st.st_mtime * 1000),',
        '        "isSymlink": bool(is_link)',
        '    })',
        'entries.sort(key=lambda item: (0 if item.get("type") == "dir" else 1, item.get("name", "").lower()))',
        'truncated = False',
        'if len(entries) > 600:',
        '    entries = entries[:600]',
        '    truncated = True',
        'current_rel = os.path.relpath(target_real, base_real).replace(os.sep, "/")',
        'if current_rel == ".":',
        '    current_rel = ""',
        'parent_rel = ""',
        'if current_rel:',
        '    parent_rel = os.path.dirname(current_rel).replace(os.sep, "/")',
        '    if parent_rel == ".":',
        '        parent_rel = ""',
        'breadcrumbs = [{"name": "root", "path": ""}]',
        'if current_rel:',
        '    acc = []',
        '    for part in [x for x in current_rel.split("/") if x]:',
        '        acc.append(part)',
        '        breadcrumbs.append({"name": part, "path": "/".join(acc)})',
        'print(json.dumps({',
        '    "success": True,',
        '    "currentPath": current_rel,',
        '    "parentPath": parent_rel,',
        '    "entries": entries,',
        '    "breadcrumbs": breadcrumbs,',
        '    "truncated": truncated',
        '}))'
    ].join('\n');
    const cmd = `NAS_BASE="${escapeForDoubleQuotes(basePath)}" NAS_REL="${escapeForDoubleQuotes(browsePath)}" python3 - <<'PY'\n${pyScript}\nPY`;
    const raw = await execVmHostCommand(cmd, 30000);
    let parsed;
    try {
        parsed = JSON.parse(String(raw || '').trim() || '{}');
    } catch (error) {
        throw new Error('No se pudo leer el contenido del volumen');
    }
    if (!parsed.success) {
        throw new Error(parsed.error || 'No se pudo navegar el volumen');
    }
    return {
        currentPath: parsed.currentPath || '',
        parentPath: parsed.parentPath || '',
        entries: Array.isArray(parsed.entries) ? parsed.entries : [],
        breadcrumbs: Array.isArray(parsed.breadcrumbs) ? parsed.breadcrumbs : [{ name: 'root', path: '' }],
        truncated: !!parsed.truncated
    };
}

async function browseNasPathOnVm(vmName, vmHost, vmUser, vmPass, vmSudo, basePath, relativePath = '') {
    const browsePath = normalizeNasBrowsePath(relativePath);
    const pyScript = [
        'import json, os, stat',
        'base = os.environ.get("NAS_BASE", "").strip()',
        'rel = os.environ.get("NAS_REL", "").strip().replace("\\\\\\\\", "/")',
        'if not base:',
        '    print(json.dumps({"success": False, "error": "Ruta base inválida"}))',
        '    raise SystemExit(0)',
        'base_real = os.path.realpath(base)',
        'target_real = os.path.realpath(os.path.join(base_real, rel.lstrip("/")))',
        'try:',
        '    common = os.path.commonpath([base_real, target_real])',
        'except Exception:',
        '    common = ""',
        'if common != base_real:',
        '    print(json.dumps({"success": False, "error": "Ruta fuera del volumen"}))',
        '    raise SystemExit(0)',
        'if not os.path.isdir(base_real):',
        '    print(json.dumps({"success": False, "error": "Ruta base no disponible"}))',
        '    raise SystemExit(0)',
        'if not os.path.exists(target_real):',
        '    print(json.dumps({"success": False, "error": "Ruta no encontrada"}))',
        '    raise SystemExit(0)',
        'if not os.path.isdir(target_real):',
        '    print(json.dumps({"success": False, "error": "La ruta no es una carpeta"}))',
        '    raise SystemExit(0)',
        'entries = []',
        'for name in os.listdir(target_real):',
        '    full = os.path.join(target_real, name)',
        '    try:',
        '        st = os.lstat(full)',
        '    except OSError:',
        '        continue',
        '    is_link = stat.S_ISLNK(st.st_mode)',
        '    is_dir = os.path.isdir(full) if is_link else stat.S_ISDIR(st.st_mode)',
        '    item_type = "dir" if is_dir else "file"',
        '    rel_item = os.path.relpath(full, base_real).replace(os.sep, "/")',
        '    if rel_item == ".":',
        '        rel_item = ""',
        '    entries.append({',
        '        "name": name,',
        '        "path": rel_item,',
        '        "type": item_type,',
        '        "sizeBytes": int(st.st_size),',
        '        "modifiedAt": int(st.st_mtime * 1000),',
        '        "isSymlink": bool(is_link)',
        '    })',
        'entries.sort(key=lambda item: (0 if item.get("type") == "dir" else 1, item.get("name", "").lower()))',
        'truncated = False',
        'if len(entries) > 600:',
        '    entries = entries[:600]',
        '    truncated = True',
        'current_rel = os.path.relpath(target_real, base_real).replace(os.sep, "/")',
        'if current_rel == ".":',
        '    current_rel = ""',
        'parent_rel = ""',
        'if current_rel:',
        '    parent_rel = os.path.dirname(current_rel).replace(os.sep, "/")',
        '    if parent_rel == ".":',
        '        parent_rel = ""',
        'breadcrumbs = [{"name": "root", "path": ""}]',
        'if current_rel:',
        '    acc = []',
        '    for part in [x for x in current_rel.split("/") if x]:',
        '        acc.append(part)',
        '        breadcrumbs.append({"name": part, "path": "/".join(acc)})',
        'print(json.dumps({',
        '    "success": True,',
        '    "currentPath": current_rel,',
        '    "parentPath": parent_rel,',
        '    "entries": entries,',
        '    "breadcrumbs": breadcrumbs,',
        '    "truncated": truncated',
        '}))'
    ].join('\n');
    const remoteCmd = `NAS_BASE="${escapeForDoubleQuotes(basePath)}" NAS_REL="${escapeForDoubleQuotes(browsePath)}" python3 - <<'PY'\n${pyScript}\nPY`;
    const raw = await runSshCommand({
        host: vmHost,
        user: vmUser,
        password: vmPass,
        sudoPassword: vmSudo,
        requireSudo: false,
        command: remoteCmd,
        timeoutMs: 30000
    });
    let parsed;
    try {
        parsed = JSON.parse(String(raw || '').trim() || '{}');
    } catch (error) {
        throw new Error('No se pudo leer el contenido del volumen');
    }
    if (!parsed.success) {
        throw new Error(parsed.error || 'No se pudo navegar el volumen');
    }
    return {
        currentPath: parsed.currentPath || '',
        parentPath: parsed.parentPath || '',
        entries: Array.isArray(parsed.entries) ? parsed.entries : [],
        breadcrumbs: Array.isArray(parsed.breadcrumbs) ? parsed.breadcrumbs : [{ name: 'root', path: '' }],
        truncated: !!parsed.truncated
    };
}

async function browseNasVolume(volumeName, relativePath = '') {
    const targetName = String(volumeName || '').trim();
    if (!isValidDockerVolumeName(targetName)) {
        throw new Error('Nombre de volumen inválido');
    }
    const volumes = await listNasVolumes();
    const volume = volumes.find(item => item.name === targetName);
    if (!volume) {
        throw new Error(`Volumen "${targetName}" no encontrado`);
    }
    const isLegacy = String(volume?.labels?.['vm-monitor.nas.legacy'] || '').trim() === 'true'
        || String(volume?.driver || '').trim() === 'legacy-vm';
    if (isLegacy) {
        const vmName = String(volume?.labels?.['vm-monitor.nas.vm'] || 'debian12-etl-volumes01').trim();
        const basePath = String(volume.mountPoint || volume.hostPath || '').trim();
        if (!vmName || !basePath || !isSafePath(basePath)) {
            throw new Error('Este volumen NAS legacy no tiene ruta navegable');
        }
        const resolved = await resolveVmSshCredentials(vmName, {});
        const browser = await browseNasPathOnVm(
            vmName,
            resolved.host,
            resolved.user,
            resolved.password,
            resolved.sudoPassword,
            basePath,
            relativePath
        );
        return { volume, browser };
    }
    const basePath = String(volume.hostPath || volume.mountPoint || '').trim();
    if (!basePath || !isSafePath(basePath)) {
        throw new Error('El volumen no tiene una ruta navegable');
    }
    const browser = await browseNasPathOnHost(basePath, relativePath);
    return { volume, browser };
}

function normalizeNasUploadFileName(input) {
    const base = path.basename(String(input || '').trim());
    if (!base || base === '.' || base === '..') return '';
    if (base.includes('/') || base.includes('\\')) return '';
    return base;
}

async function resolveNasUploadTargetOnHost(basePath, relativePath, fileName) {
    const browsePath = normalizeNasBrowsePath(relativePath);
    const cleanFileName = normalizeNasUploadFileName(fileName);
    if (!cleanFileName) {
        throw new Error('Nombre de archivo inválido');
    }
    const pyScript = [
        'import json, os',
        'base = os.environ.get("NAS_BASE", "").strip()',
        'rel = os.environ.get("NAS_REL", "").strip().replace("\\\\\\\\", "/")',
        'name = os.environ.get("NAS_NAME", "").strip()',
        'if not base or not name:',
        '    print(json.dumps({"success": False, "error": "Datos inválidos"}))',
        '    raise SystemExit(0)',
        'if "/" in name or "\\\\\\\\" in name or name in (".", ".."):',
        '    print(json.dumps({"success": False, "error": "Nombre de archivo inválido"}))',
        '    raise SystemExit(0)',
        'base_real = os.path.realpath(base)',
        'target_dir = os.path.realpath(os.path.join(base_real, rel.lstrip("/")))',
        'try:',
        '    common = os.path.commonpath([base_real, target_dir])',
        'except Exception:',
        '    common = ""',
        'if common != base_real:',
        '    print(json.dumps({"success": False, "error": "Ruta fuera del volumen"}))',
        '    raise SystemExit(0)',
        'if not os.path.isdir(target_dir):',
        '    print(json.dumps({"success": False, "error": "Ruta destino no encontrada"}))',
        '    raise SystemExit(0)',
        'target_file = os.path.join(target_dir, name)',
        'print(json.dumps({"success": True, "targetPath": target_file}))'
    ].join('\n');
    const cmd = `NAS_BASE="${escapeForDoubleQuotes(basePath)}" NAS_REL="${escapeForDoubleQuotes(browsePath)}" NAS_NAME="${escapeForDoubleQuotes(cleanFileName)}" python3 - <<'PY'\n${pyScript}\nPY`;
    const raw = await execVmHostCommand(cmd, 30000);
    let parsed;
    try {
        parsed = JSON.parse(String(raw || '').trim() || '{}');
    } catch (error) {
        throw new Error('No se pudo resolver ruta de destino');
    }
    if (!parsed.success || !isSafePath(parsed.targetPath || '')) {
        throw new Error(parsed.error || 'No se pudo resolver ruta destino');
    }
    return { targetPath: String(parsed.targetPath || '').trim(), cleanFileName };
}

async function resolveNasUploadTargetOnVm(vmHost, vmUser, vmPass, vmSudo, basePath, relativePath, fileName) {
    const browsePath = normalizeNasBrowsePath(relativePath);
    const cleanFileName = normalizeNasUploadFileName(fileName);
    if (!cleanFileName) {
        throw new Error('Nombre de archivo inválido');
    }
    const pyScript = [
        'import json, os',
        'base = os.environ.get("NAS_BASE", "").strip()',
        'rel = os.environ.get("NAS_REL", "").strip().replace("\\\\\\\\", "/")',
        'name = os.environ.get("NAS_NAME", "").strip()',
        'if not base or not name:',
        '    print(json.dumps({"success": False, "error": "Datos inválidos"}))',
        '    raise SystemExit(0)',
        'if "/" in name or "\\\\\\\\" in name or name in (".", ".."):',
        '    print(json.dumps({"success": False, "error": "Nombre de archivo inválido"}))',
        '    raise SystemExit(0)',
        'base_real = os.path.realpath(base)',
        'target_dir = os.path.realpath(os.path.join(base_real, rel.lstrip("/")))',
        'try:',
        '    common = os.path.commonpath([base_real, target_dir])',
        'except Exception:',
        '    common = ""',
        'if common != base_real:',
        '    print(json.dumps({"success": False, "error": "Ruta fuera del volumen"}))',
        '    raise SystemExit(0)',
        'if not os.path.isdir(target_dir):',
        '    print(json.dumps({"success": False, "error": "Ruta destino no encontrada"}))',
        '    raise SystemExit(0)',
        'target_file = os.path.join(target_dir, name)',
        'print(json.dumps({"success": True, "targetPath": target_file}))'
    ].join('\n');
    const remoteCmd = `NAS_BASE="${escapeForDoubleQuotes(basePath)}" NAS_REL="${escapeForDoubleQuotes(browsePath)}" NAS_NAME="${escapeForDoubleQuotes(cleanFileName)}" python3 - <<'PY'\n${pyScript}\nPY`;
    const raw = await runSshCommand({
        host: vmHost,
        user: vmUser,
        password: vmPass,
        sudoPassword: vmSudo,
        requireSudo: false,
        command: remoteCmd,
        timeoutMs: 30000
    });
    let parsed;
    try {
        parsed = JSON.parse(String(raw || '').trim() || '{}');
    } catch (error) {
        throw new Error('No se pudo resolver ruta de destino');
    }
    if (!parsed.success || !isSafePath(parsed.targetPath || '')) {
        throw new Error(parsed.error || 'No se pudo resolver ruta destino');
    }
    return { targetPath: String(parsed.targetPath || '').trim(), cleanFileName };
}

async function copyFileToVmHost(localPath, remotePath) {
    if (!isSafePath(localPath) || !isSafePath(remotePath)) {
        throw new Error('Ruta de copia inválida');
    }
    if (!LIBVIRT_SSH_TARGET?.user || !LIBVIRT_SSH_TARGET?.host) {
        await execCommand(`cp -f '${escapeSingleQuotes(localPath)}' '${escapeSingleQuotes(remotePath)}'`, 20000);
        return;
    }
    const cmd = `scp -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null '${escapeSingleQuotes(localPath)}' ${LIBVIRT_SSH_TARGET.user}@${LIBVIRT_SSH_TARGET.host}:'${escapeSingleQuotes(remotePath)}'`;
    await execCommand(cmd, 30000);
}

async function copyFileToVmByPassword(localPath, host, user, password, remotePath) {
    if (!isSafePath(localPath) || !isSafePath(remotePath)) {
        throw new Error('Ruta de copia inválida');
    }
    const passEsc = escapeSingleQuotes(password);
    const cmd = `sshpass -p '${passEsc}' scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8 '${escapeSingleQuotes(localPath)}' ${user}@${host}:'${escapeSingleQuotes(remotePath)}'`;
    await execCommand(cmd, 30000);
}

async function uploadNasVolumeFile(volumeName, relativePath, fileName, contentBase64 = '') {
    const targetName = String(volumeName || '').trim();
    if (!isValidDockerVolumeName(targetName)) {
        throw new Error('Nombre de volumen inválido');
    }
    const cleanFileName = normalizeNasUploadFileName(fileName);
    if (!cleanFileName) {
        throw new Error('Nombre de archivo inválido');
    }
    const b64 = String(contentBase64 || '').trim();
    if (!b64) {
        throw new Error('Contenido de archivo vacío');
    }
    let contentBuffer;
    try {
        contentBuffer = Buffer.from(b64, 'base64');
    } catch (error) {
        throw new Error('Contenido base64 inválido');
    }
    if (!contentBuffer.length) {
        throw new Error('Contenido de archivo vacío');
    }
    if (contentBuffer.length > NAS_UPLOAD_MAX_BYTES) {
        throw new Error(`Archivo supera el máximo permitido (${Math.floor(NAS_UPLOAD_MAX_BYTES / (1024 * 1024))} MB)`);
    }

    const volumes = await listNasVolumes();
    const volume = volumes.find(item => item.name === targetName);
    if (!volume) {
        throw new Error(`Volumen "${targetName}" no encontrado`);
    }
    const isLegacy = String(volume?.labels?.['vm-monitor.nas.legacy'] || '').trim() === 'true'
        || String(volume?.driver || '').trim() === 'legacy-vm';
    const basePath = String(volume.hostPath || volume.mountPoint || '').trim();
    if (!basePath || !isSafePath(basePath)) {
        throw new Error('El volumen no tiene una ruta válida');
    }

    const tmpPath = `/tmp/vm-monitor-nas-upload-${Date.now()}-${Math.random().toString(16).slice(2)}.bin`;
    fs.writeFileSync(tmpPath, contentBuffer, { mode: 0o600 });
    try {
        let target;
        if (isLegacy) {
            const vmName = String(volume?.labels?.['vm-monitor.nas.vm'] || 'debian12-etl-volumes01').trim();
            const resolved = await resolveVmSshCredentials(vmName, {});
            target = await resolveNasUploadTargetOnVm(
                resolved.host,
                resolved.user,
                resolved.password,
                resolved.sudoPassword,
                basePath,
                relativePath,
                cleanFileName
            );
            await copyFileToVmByPassword(tmpPath, resolved.host, resolved.user, resolved.password, target.targetPath);
        } else {
            target = await resolveNasUploadTargetOnHost(basePath, relativePath, cleanFileName);
            await copyFileToVmHost(tmpPath, target.targetPath);
        }
        return {
            volume: targetName,
            path: normalizeNasBrowsePath(relativePath),
            fileName: cleanFileName,
            sizeBytes: contentBuffer.length
        };
    } finally {
        try {
            fs.unlinkSync(tmpPath);
        } catch (error) {
            // noop
        }
    }
}

async function createNasVolumeDirectory(volumeName, relativePath, folderName) {
    const targetName = String(volumeName || '').trim();
    if (!isValidDockerVolumeName(targetName)) {
        throw new Error('Nombre de volumen inválido');
    }
    const cleanFolderName = normalizeNasUploadFileName(folderName);
    if (!cleanFolderName) {
        throw new Error('Nombre de carpeta inválido');
    }
    const volumes = await listNasVolumes();
    const volume = volumes.find(item => item.name === targetName);
    if (!volume) {
        throw new Error(`Volumen "${targetName}" no encontrado`);
    }
    const isLegacy = String(volume?.labels?.['vm-monitor.nas.legacy'] || '').trim() === 'true'
        || String(volume?.driver || '').trim() === 'legacy-vm';
    const basePath = String(volume.hostPath || volume.mountPoint || '').trim();
    if (!basePath || !isSafePath(basePath)) {
        throw new Error('El volumen no tiene una ruta válida');
    }
    const browsePath = normalizeNasBrowsePath(relativePath);
    const pyScript = [
        'import json, os',
        'base = os.environ.get("NAS_BASE", "").strip()',
        'rel = os.environ.get("NAS_REL", "").strip().replace("\\\\\\\\", "/")',
        'name = os.environ.get("NAS_NAME", "").strip()',
        'if not base or not name:',
        '    print(json.dumps({"success": False, "error": "Datos inválidos"}))',
        '    raise SystemExit(0)',
        'if "/" in name or "\\\\\\\\" in name or name in (".", ".."):',
        '    print(json.dumps({"success": False, "error": "Nombre de carpeta inválido"}))',
        '    raise SystemExit(0)',
        'base_real = os.path.realpath(base)',
        'target_dir = os.path.realpath(os.path.join(base_real, rel.lstrip("/")))',
        'try:',
        '    common = os.path.commonpath([base_real, target_dir])',
        'except Exception:',
        '    common = ""',
        'if common != base_real:',
        '    print(json.dumps({"success": False, "error": "Ruta fuera del volumen"}))',
        '    raise SystemExit(0)',
        'if not os.path.isdir(target_dir):',
        '    print(json.dumps({"success": False, "error": "Ruta destino no encontrada"}))',
        '    raise SystemExit(0)',
        'new_dir = os.path.realpath(os.path.join(target_dir, name))',
        'try:',
        '    common_new = os.path.commonpath([base_real, new_dir])',
        'except Exception:',
        '    common_new = ""',
        'if common_new != base_real:',
        '    print(json.dumps({"success": False, "error": "Ruta fuera del volumen"}))',
        '    raise SystemExit(0)',
        'if os.path.exists(new_dir):',
        '    print(json.dumps({"success": False, "error": "La carpeta ya existe"}))',
        '    raise SystemExit(0)',
        'os.makedirs(new_dir, exist_ok=False)',
        'print(json.dumps({"success": True}))'
    ].join('\n');
    if (isLegacy) {
        const vmName = String(volume?.labels?.['vm-monitor.nas.vm'] || 'debian12-etl-volumes01').trim();
        const resolved = await resolveVmSshCredentials(vmName, {});
        const remoteCmd = `NAS_BASE="${escapeForDoubleQuotes(basePath)}" NAS_REL="${escapeForDoubleQuotes(browsePath)}" NAS_NAME="${escapeForDoubleQuotes(cleanFolderName)}" python3 - <<'PY'\n${pyScript}\nPY`;
        const raw = await runSshCommand({
            host: resolved.host,
            user: resolved.user,
            password: resolved.password,
            sudoPassword: resolved.sudoPassword,
            requireSudo: false,
            command: remoteCmd,
            timeoutMs: 30000
        });
        const parsed = JSON.parse(String(raw || '').trim() || '{}');
        if (!parsed.success) throw new Error(parsed.error || 'No se pudo crear la carpeta');
    } else {
        const cmd = `NAS_BASE="${escapeForDoubleQuotes(basePath)}" NAS_REL="${escapeForDoubleQuotes(browsePath)}" NAS_NAME="${escapeForDoubleQuotes(cleanFolderName)}" python3 - <<'PY'\n${pyScript}\nPY`;
        const raw = await execVmHostCommand(cmd, 30000);
        const parsed = JSON.parse(String(raw || '').trim() || '{}');
        if (!parsed.success) throw new Error(parsed.error || 'No se pudo crear la carpeta');
    }
    return { volume: targetName, path: browsePath, folderName: cleanFolderName };
}

async function deleteNasVolumeEntry(volumeName, targetPath) {
    const targetName = String(volumeName || '').trim();
    if (!isValidDockerVolumeName(targetName)) {
        throw new Error('Nombre de volumen inválido');
    }
    const normalizedTargetPath = normalizeNasBrowsePath(targetPath);
    if (!normalizedTargetPath) {
        throw new Error('No se puede eliminar la raíz del volumen');
    }
    const volumes = await listNasVolumes();
    const volume = volumes.find(item => item.name === targetName);
    if (!volume) {
        throw new Error(`Volumen "${targetName}" no encontrado`);
    }
    const isLegacy = String(volume?.labels?.['vm-monitor.nas.legacy'] || '').trim() === 'true'
        || String(volume?.driver || '').trim() === 'legacy-vm';
    const basePath = String(volume.hostPath || volume.mountPoint || '').trim();
    if (!basePath || !isSafePath(basePath)) {
        throw new Error('El volumen no tiene una ruta válida');
    }
    const pyScript = [
        'import json, os, shutil, stat',
        'base = os.environ.get("NAS_BASE", "").strip()',
        'rel = os.environ.get("NAS_REL", "").strip().replace("\\\\\\\\", "/")',
        'if not base or not rel:',
        '    print(json.dumps({"success": False, "error": "Ruta inválida"}))',
        '    raise SystemExit(0)',
        'base_real = os.path.realpath(base)',
        'target = os.path.realpath(os.path.join(base_real, rel.lstrip("/")))',
        'try:',
        '    common = os.path.commonpath([base_real, target])',
        'except Exception:',
        '    common = ""',
        'if common != base_real:',
        '    print(json.dumps({"success": False, "error": "Ruta fuera del volumen"}))',
        '    raise SystemExit(0)',
        'if not os.path.exists(target):',
        '    print(json.dumps({"success": False, "error": "Archivo/carpeta no existe"}))',
        '    raise SystemExit(0)',
        'st = os.lstat(target)',
        'is_link = stat.S_ISLNK(st.st_mode)',
        'deleted_type = "file"',
        'if (not is_link) and stat.S_ISDIR(st.st_mode):',
        '    shutil.rmtree(target)',
        '    deleted_type = "dir"',
        'else:',
        '    os.remove(target)',
        'print(json.dumps({"success": True, "deletedType": deleted_type}))'
    ].join('\n');
    let parsed = {};
    if (isLegacy) {
        const vmName = String(volume?.labels?.['vm-monitor.nas.vm'] || 'debian12-etl-volumes01').trim();
        const resolved = await resolveVmSshCredentials(vmName, {});
        const remoteCmd = `NAS_BASE="${escapeForDoubleQuotes(basePath)}" NAS_REL="${escapeForDoubleQuotes(normalizedTargetPath)}" python3 - <<'PY'\n${pyScript}\nPY`;
        const raw = await runSshCommand({
            host: resolved.host,
            user: resolved.user,
            password: resolved.password,
            sudoPassword: resolved.sudoPassword,
            requireSudo: false,
            command: remoteCmd,
            timeoutMs: 30000
        });
        parsed = JSON.parse(String(raw || '').trim() || '{}');
    } else {
        const cmd = `NAS_BASE="${escapeForDoubleQuotes(basePath)}" NAS_REL="${escapeForDoubleQuotes(normalizedTargetPath)}" python3 - <<'PY'\n${pyScript}\nPY`;
        const raw = await execVmHostCommand(cmd, 30000);
        parsed = JSON.parse(String(raw || '').trim() || '{}');
    }
    if (!parsed.success) {
        throw new Error(parsed.error || 'No se pudo eliminar');
    }
    return {
        volume: targetName,
        targetPath: normalizedTargetPath,
        deletedType: String(parsed.deletedType || '').trim() || 'file'
    };
}

async function createNasVolume(payload = {}) {
    const volumeName = String(payload.name || '').trim();
    if (!isValidDockerVolumeName(volumeName)) {
        throw new Error('Nombre de volumen NAS inválido');
    }
    const requestedSizeGB = normalizeInt(
        payload.objectiveSizeGB ?? payload.objectiveSizeGb ?? payload.sizeGB ?? payload.sizeGb ?? 0,
        0,
        0,
        50000
    );
    const realSizeGB = normalizeInt(
        payload.realSizeGB ?? payload.realSizeGb ?? requestedSizeGB,
        0,
        0,
        50000
    );
    if (requestedSizeGB <= 0) {
        throw new Error('Tamaño objetivo inválido');
    }
    if (realSizeGB <= 0) {
        throw new Error('Tamaño real inválido');
    }
    if (requestedSizeGB > realSizeGB) {
        throw new Error('El tamaño objetivo no puede ser mayor que el tamaño real');
    }
    const existing = await listNasVolumes();
    if (existing.some(item => item.name === volumeName)) {
        throw new Error(`El volumen NAS "${volumeName}" ya existe`);
    }
    const nasRoot = await resolveNasRootDir();
    const hostPath = path.join(nasRoot, volumeName);
    if (!isSafePath(hostPath)) {
        throw new Error('Ruta de volumen NAS inválida');
    }
    await execVmHostCommand(`mkdir -p '${escapeSingleQuotes(hostPath)}'`);
    await execVmHostCommand(
        `docker volume create --driver local --opt type=none --opt o=bind --opt device='${escapeSingleQuotes(hostPath)}' --label vm-monitor.nas=true --label vm-monitor.nas.sizeGb='${requestedSizeGB}' --label vm-monitor.nas.realSizeGb='${realSizeGB}' '${escapeSingleQuotes(volumeName)}'`
    );
    const updated = await listNasVolumes();
    const created = updated.find(item => item.name === volumeName);
    if (!created) {
        throw new Error('El volumen NAS se creó, pero no fue posible confirmarlo');
    }
    return created;
}

function parseBytesValue(input, fallback = 0) {
    const numeric = parseInt(String(input || '').trim(), 10);
    return Number.isFinite(numeric) ? numeric : fallback;
}

function sessionHasAnyRequiredModule(session, requiredModules = []) {
    const requirements = normalizeModulePermissions(requiredModules || []);
    if (!requirements.length) return true;
    if (isAdminRoleValue(session?.role)) return true;
    const granted = new Set(normalizeModulePermissions(session?.permissions || []));
    return requirements.some(modulePermission => granted.has(modulePermission));
}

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
        password: 'V3l0#Tux_C0d3r!',
        sudoPassword: 'V3l0#Tux_C0d3r!'
    },

    {
        id: 'debian12-wg',
        name: 'debian12-wg',
        host: '192.168.122.50',
        user: 'vmadmin',
        password: 'Xbx8lGTUOb9v1VWN',
        sudoPassword: 'Xbx8lGTUOb9v1VWN'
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

function ensureVmWireGuardAssignmentsFile() {
    const dir = path.dirname(VM_WIREGUARD_ASSIGNMENTS_FILE);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
    if (!fs.existsSync(VM_WIREGUARD_ASSIGNMENTS_FILE)) {
        fs.writeFileSync(VM_WIREGUARD_ASSIGNMENTS_FILE, JSON.stringify({ vms: {} }, null, 2));
    }
}

function readVmWireGuardAssignmentsState() {
    ensureVmWireGuardAssignmentsFile();
    try {
        const raw = fs.readFileSync(VM_WIREGUARD_ASSIGNMENTS_FILE, 'utf8');
        const parsed = JSON.parse(raw);
        if (!parsed.vms || typeof parsed.vms !== 'object' || Array.isArray(parsed.vms)) {
            parsed.vms = {};
        }
        return parsed;
    } catch (error) {
        console.error('[VM-WG] Error leyendo asignaciones VM/WireGuard:', error.message);
        return { vms: {} };
    }
}

function writeVmWireGuardAssignmentsState(state) {
    ensureVmWireGuardAssignmentsFile();
    fs.writeFileSync(VM_WIREGUARD_ASSIGNMENTS_FILE, JSON.stringify(state, null, 2));
}

function setVmWireGuardAssignment(vmName, assignment = {}) {
    const state = readVmWireGuardAssignmentsState();
    state.vms[String(vmName || '').trim()] = assignment;
    writeVmWireGuardAssignmentsState(state);
}

function getVmWireGuardAssignment(vmName) {
    const state = readVmWireGuardAssignmentsState();
    return state.vms[String(vmName || '').trim()] || null;
}

function clearVmWireGuardAssignment(vmName) {
    const key = String(vmName || '').trim();
    if (!key) return;
    const state = readVmWireGuardAssignmentsState();
    if (state.vms[key]) {
        delete state.vms[key];
        writeVmWireGuardAssignmentsState(state);
    }
}

function ensureVmNasAssignmentsFile() {
    const dir = path.dirname(VM_NAS_ASSIGNMENTS_FILE);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
    if (!fs.existsSync(VM_NAS_ASSIGNMENTS_FILE)) {
        fs.writeFileSync(VM_NAS_ASSIGNMENTS_FILE, JSON.stringify({ vms: {} }, null, 2));
    }
}

function readVmNasAssignmentsState() {
    ensureVmNasAssignmentsFile();
    try {
        const raw = fs.readFileSync(VM_NAS_ASSIGNMENTS_FILE, 'utf8');
        const parsed = JSON.parse(raw);
        if (!parsed.vms || typeof parsed.vms !== 'object' || Array.isArray(parsed.vms)) {
            parsed.vms = {};
        }
        return parsed;
    } catch (error) {
        console.error('[VM-NAS] Error leyendo asignaciones VM/NAS:', error.message);
        return { vms: {} };
    }
}

function writeVmNasAssignmentsState(state) {
    ensureVmNasAssignmentsFile();
    fs.writeFileSync(VM_NAS_ASSIGNMENTS_FILE, JSON.stringify(state, null, 2));
}

function sanitizeVmNasAssignment(raw = {}) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
    const volumeName = String(raw.volumeName || '').trim();
    if (!volumeName) return null;
    const hostPath = String(raw.hostPath || '').trim();
    const virtiofsTag = String(raw.virtiofsTag || '').trim();
    const mountHint = String(raw.mountHint || '').trim();
    const diskDir = String(raw.diskDir || '').trim();
    const createdAt = String(raw.createdAt || '').trim() || new Date().toISOString();
    const updatedAt = String(raw.updatedAt || '').trim() || new Date().toISOString();
    return {
        volumeName,
        hostPath,
        virtiofsTag,
        mountHint,
        diskDir,
        createdAt,
        updatedAt,
        mountStatus: String(raw.mountStatus || '').trim(),
        mountError: String(raw.mountError || '').trim(),
        mountWarning: String(raw.mountWarning || '').trim(),
        mountCheckedAt: String(raw.mountCheckedAt || '').trim()
    };
}

function normalizeVmNasAssignmentsEntry(entry) {
    if (!entry) return [];
    if (Array.isArray(entry)) {
        return entry
            .map(item => sanitizeVmNasAssignment(item))
            .filter(Boolean);
    }
    if (entry && typeof entry === 'object') {
        if (Array.isArray(entry.assignments)) {
            return entry.assignments
                .map(item => sanitizeVmNasAssignment(item))
                .filter(Boolean);
        }
        const single = sanitizeVmNasAssignment(entry);
        return single ? [single] : [];
    }
    return [];
}

function writeVmNasAssignmentsForVm(vmName, assignments = []) {
    const key = String(vmName || '').trim();
    if (!key) return;
    const state = readVmNasAssignmentsState();
    const next = Array.isArray(assignments)
        ? assignments.map(item => sanitizeVmNasAssignment(item)).filter(Boolean)
        : [];
    if (!next.length) {
        delete state.vms[key];
    } else {
        state.vms[key] = {
            assignments: next,
            updatedAt: new Date().toISOString()
        };
    }
    writeVmNasAssignmentsState(state);
}

function upsertVmNasAssignment(vmName, assignment = {}) {
    const normalized = sanitizeVmNasAssignment(assignment);
    if (!normalized) return null;
    const list = getVmNasAssignments(vmName);
    const index = list.findIndex(item => String(item?.volumeName || '') === normalized.volumeName);
    if (index >= 0) {
        list[index] = {
            ...list[index],
            ...normalized,
            updatedAt: new Date().toISOString()
        };
    } else {
        list.push({
            ...normalized,
            createdAt: normalized.createdAt || new Date().toISOString(),
            updatedAt: new Date().toISOString()
        });
    }
    writeVmNasAssignmentsForVm(vmName, list);
    return list.find(item => item.volumeName === normalized.volumeName) || null;
}

function getVmNasAssignments(vmName) {
    const state = readVmNasAssignmentsState();
    return normalizeVmNasAssignmentsEntry(state.vms[String(vmName || '').trim()]);
}

function setVmNasAssignment(vmName, assignment = {}) {
    const key = String(vmName || '').trim();
    if (!key) return;
    const normalized = sanitizeVmNasAssignment(assignment);
    if (!normalized) {
        writeVmNasAssignmentsForVm(key, []);
        return;
    }
    writeVmNasAssignmentsForVm(key, [normalized]);
}

function getVmNasAssignment(vmName) {
    const list = getVmNasAssignments(vmName);
    return list.length ? list[0] : null;
}

function clearVmNasAssignment(vmName) {
    writeVmNasAssignmentsForVm(vmName, []);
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

function ensureAppsRuntimeStateFile() {
    const dir = path.dirname(APPS_RUNTIME_STATE_FILE);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
    if (!fs.existsSync(APPS_RUNTIME_STATE_FILE)) {
        const initial = { version: 1, defaults: RUNTIME_DEFAULTS, apps: {} };
        fs.writeFileSync(APPS_RUNTIME_STATE_FILE, JSON.stringify(initial, null, 2));
    }
}

function normalizeAppsRuntimeState(state = {}) {
    const next = state && typeof state === 'object' ? { ...state } : {};
    if (!next.defaults || typeof next.defaults !== 'object' || Array.isArray(next.defaults)) {
        next.defaults = {};
    }
    if (!next.apps || typeof next.apps !== 'object' || Array.isArray(next.apps)) {
        next.apps = {};
    }
    if (!next.version) {
        next.version = 1;
    }
    return next;
}

function readAppsRuntimeState() {
    ensureAppsRuntimeStateFile();
    try {
        const raw = fs.readFileSync(APPS_RUNTIME_STATE_FILE, 'utf8');
        const parsed = JSON.parse(raw);
        return normalizeAppsRuntimeState(parsed);
    } catch (error) {
        console.error('[AppsRuntime] Error leyendo estado:', error.message);
        return normalizeAppsRuntimeState({});
    }
}

function ensureAppsBackupStateFile() {
    const dir = path.dirname(APPS_BACKUP_STATE_FILE);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
    if (!fs.existsSync(APPS_BACKUP_STATE_FILE)) {
        fs.writeFileSync(APPS_BACKUP_STATE_FILE, JSON.stringify({ apps: {}, deployments: {}, history: [] }, null, 2));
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
    if (!Array.isArray(next.history)) {
        next.history = [];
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

function ensureApprovalsStateFile() {
    const dir = path.dirname(APPROVALS_STATE_FILE);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
    if (!fs.existsSync(APPROVALS_STATE_FILE)) {
        fs.writeFileSync(APPROVALS_STATE_FILE, JSON.stringify({ requests: [] }, null, 2));
    }
}

function normalizeApprovalRequestRecord(item = {}) {
    const base = item && typeof item === 'object' ? item : {};
    const context = base.context && typeof base.context === 'object' ? base.context : {};
    return {
        id: String(base.id || `approval-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`),
        action: String(base.action || '').trim(),
        context,
        status: String(base.status || 'pending').trim().toLowerCase(),
        batchId: String(base.batchId || '').trim(),
        createdAt: base.createdAt || new Date().toISOString(),
        createdBy: String(base.createdBy || '').trim().toLowerCase(),
        approvedAt: base.approvedAt || null,
        approvedBy: String(base.approvedBy || '').trim().toLowerCase(),
        rejectedAt: base.rejectedAt || null,
        rejectedBy: String(base.rejectedBy || '').trim().toLowerCase(),
        vmName: String(base.vmName || context.vmName || '').trim(),
        resource: String(base.resource || context.resource || '').trim(),
        requested: base.requested || context.requested || null,
        approved: base.approved || context.approved || null,
        requestedMinutes: Number.isFinite(Number(base.requestedMinutes ?? context.requestedMinutes))
            ? Math.max(1, Math.round(Number(base.requestedMinutes ?? context.requestedMinutes)))
            : null,
        approvedMinutes: Number.isFinite(Number(base.approvedMinutes ?? context.approvedMinutes))
            ? Math.max(1, Math.round(Number(base.approvedMinutes ?? context.approvedMinutes)))
            : null
    };
}

function normalizeApprovalsState(state = {}) {
    const next = state && typeof state === 'object' ? { ...state } : {};
    if (!Array.isArray(next.requests)) {
        next.requests = [];
    }
    next.requests = next.requests
        .map(item => normalizeApprovalRequestRecord(item))
        .filter(item => !!item.action);
    return next;
}

function readApprovalsState() {
    ensureApprovalsStateFile();
    try {
        const raw = fs.readFileSync(APPROVALS_STATE_FILE, 'utf8');
        const parsed = JSON.parse(raw);
        return normalizeApprovalsState(parsed);
    } catch (error) {
        console.error('[Approvals] Error leyendo estado:', error.message);
        return normalizeApprovalsState({});
    }
}

function writeApprovalsState(state) {
    ensureApprovalsStateFile();
    const normalized = normalizeApprovalsState(state);
    fs.writeFileSync(APPROVALS_STATE_FILE, JSON.stringify(normalized, null, 2));
}

function createAppError(code, message, extras = {}) {
    const error = new Error(String(message || 'Error'));
    error.code = String(code || 'deploy_failed');
    Object.assign(error, extras || {});
    return error;
}

function normalizeDeployErrorCode(value) {
    const code = String(value || '').trim().toLowerCase();
    if (!code) return 'deploy_failed';
    if (/^[a-z0-9_]+$/.test(code)) return code;
    return 'deploy_failed';
}

function toApiErrorPayload(error, fallbackMessage = 'Error en despliegue') {
    const message = String(error?.message || '').trim() || fallbackMessage;
    const code = normalizeDeployErrorCode(error?.code || '');
    return {
        success: false,
        code,
        error: message,
        message
    };
}

function sendApiError(res, statusCode, error, fallbackMessage) {
    const payload = toApiErrorPayload(error, fallbackMessage);
    res.writeHead(statusCode, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(payload));
}

function appendVmCreateTaskLog(task, message) {
    if (!task || !message) return;
    const entry = {
        at: new Date().toISOString(),
        message: String(message || '').trim()
    };
    task.logs = Array.isArray(task.logs) ? task.logs : [];
    task.logs.push(entry);
    if (task.logs.length > 200) {
        task.logs = task.logs.slice(task.logs.length - 200);
    }
}

function createVmCreateTask(payload, requestedBy = '') {
    const taskId = `vm-create-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
    const vmName = String(payload?.vmName || payload?.name || '').trim();
    const task = {
        id: taskId,
        status: 'queued',
        progress: 0,
        step: 'En cola',
        detail: '',
        vmName,
        requestedBy: String(requestedBy || '').trim().toLowerCase(),
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        completedAt: '',
        error: '',
        result: null,
        logs: []
    };
    appendVmCreateTaskLog(task, `Solicitud recibida para VM ${vmName || 'sin nombre'}`);
    vmCreateTasks.set(taskId, task);
    return task;
}

function getVmCreateTask(taskId) {
    return vmCreateTasks.get(String(taskId || '').trim()) || null;
}

function updateVmCreateTask(taskId, patch = {}) {
    const task = getVmCreateTask(taskId);
    if (!task) return null;
    Object.assign(task, patch || {});
    task.updatedAt = new Date().toISOString();
    return task;
}

function scheduleVmCreateTaskCleanup(taskId) {
    setTimeout(() => {
        vmCreateTasks.delete(String(taskId || '').trim());
    }, VM_CREATE_TASK_TTL_MS);
}

function runVmCreateTask(taskId, payload = {}) {
    const task = getVmCreateTask(taskId);
    if (!task) return;
    const reportProgress = ({ percent, step, detail }) => {
        const normalizedPercent = Math.max(0, Math.min(100, parseInt(percent, 10) || 0));
        const normalizedStep = String(step || '').trim() || task.step || 'Procesando';
        const normalizedDetail = String(detail || '').trim();
        updateVmCreateTask(taskId, {
            status: 'running',
            progress: normalizedPercent,
            step: normalizedStep,
            detail: normalizedDetail
        });
        appendVmCreateTaskLog(task, `${normalizedStep}${normalizedDetail ? `: ${normalizedDetail}` : ''}`);
    };
    setImmediate(async () => {
        try {
            reportProgress({ percent: 2, step: 'Iniciando', detail: 'Preparando validaciones' });
            const result = await createDebianVm(payload, { onProgress: reportProgress });
            updateVmCreateTask(taskId, {
                status: 'success',
                progress: 100,
                step: 'Completado',
                detail: 'VM creada correctamente',
                completedAt: new Date().toISOString(),
                result
            });
            appendVmCreateTaskLog(task, 'VM creada correctamente');
        } catch (error) {
            const message = String(error?.message || 'No se pudo crear la VM').trim();
            updateVmCreateTask(taskId, {
                status: 'error',
                step: 'Error',
                detail: message,
                completedAt: new Date().toISOString(),
                error: message
            });
            appendVmCreateTaskLog(task, `Error: ${message}`);
        } finally {
            scheduleVmCreateTaskCleanup(taskId);
        }
    });
}

function recordAppsBackupDeployHistory(entryInput = {}) {
    const state = readAppsBackupState();
    const entry = {
        id: createHistoryId(),
        appId: String(entryInput.appId || '').trim(),
        repoUrl: String(entryInput.repoUrl || '').trim(),
        ref: String(entryInput.ref || '').trim(),
        commit: String(entryInput.commit || '').trim(),
        branch: String(entryInput.branch || '').trim(),
        profile: normalizeRuntimeProfile(entryInput.profile || ''),
        containerName: String(entryInput.containerName || '').trim(),
        port: normalizePort(entryInput.port, 0),
        vmName: String(entryInput.vmName || '').trim(),
        action: String(entryInput.action || '').trim().toLowerCase() === 'rollback' ? 'rollback' : 'deploy',
        createdAt: new Date().toISOString()
    };
    state.history.unshift(entry);
    state.history = state.history.slice(0, 500);
    writeAppsBackupState(state);
    return entry;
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
    const errors = [];
    const hosts = [];
    for (const hostConfig of APPS_HOSTS) {
        hosts.push({ id: hostConfig.id, name: hostConfig.name || hostConfig.id, host: hostConfig.host, user: hostConfig.user });
        const listCmd = "docker ps --format '{{.Names}}||{{.Image}}||{{.Status}}||{{.Ports}}'";
        let output = '';
        try {
            output = await runSshCommand({
                host: hostConfig.host,
                user: hostConfig.user,
                password: hostConfig.password,
                command: listCmd,
                sudoPassword: hostConfig.sudoPassword,
                requireSudo: true
            });
        } catch (error) {
            errors.push({
                hostId: hostConfig.id,
                host: hostConfig.host,
                user: hostConfig.user,
                command: listCmd,
                stderr: error.stderr || '',
                stdout: error.stdout || '',
                message: error.message || 'Error SSH'
            });
            continue;
        }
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
    return { apps, errors, hosts };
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

async function detectNodeRuntimeWorkdir(targetCreds, repoDir) {
    if (!isSafePath(repoDir)) return '';
    const safeDir = escapeSingleQuotes(repoDir);
    const cmd = `bash -lc "cd '${safeDir}' && if [ -f package.json ]; then echo '__ROOT__'; fi; find . -mindepth 1 -maxdepth 3 -type f -name package.json -printf '%h\\\\n' | sed 's#^\\\\./##' | sort -u"`;
    const output = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: cmd,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 20000
    });
    const paths = String(output || '')
        .split('\n')
        .map(line => line.trim())
        .filter(Boolean);
    if (!paths.length) return '';
    if (paths.includes('__ROOT__')) return '';
    if (paths.length === 1) {
        return normalizeRelativePath(paths[0], '');
    }
    throw createAppError(
        'workdir_ambiguous',
        `Se detectaron múltiples package.json en subdirectorios (${paths.join(', ')}). Define "workdir" en apps-runtime.json para este repo.`
    );
}

async function detectRuntimeFromRepo(targetCreds, repoDir) {
    if (!isSafePath(repoDir)) {
        throw createAppError('runtime_not_resolved', 'Ruta de repo inválida para detectar runtime');
    }
    const safeDir = escapeSingleQuotes(repoDir);
    const nodeRootOutput = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: `bash -lc "cd '${safeDir}' && [ -f package.json ] && echo yes || true"`,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 20000
    });
    const nodeDirsOutput = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: `bash -lc "cd '${safeDir}' && find . -mindepth 1 -maxdepth 3 -type f -name package.json -printf '%h\\\\n' | sed 's#^\\\\./##' | sort -u"`,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 20000
    });
    const pyRootOutput = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: `bash -lc "cd '${safeDir}' && ( [ -f pyproject.toml ] || [ -f requirements.txt ] ) && echo yes || true"`,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 20000
    });
    const pyDirsOutput = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: `bash -lc "cd '${safeDir}' && find . -mindepth 1 -maxdepth 3 -type f \\( -name pyproject.toml -o -name requirements.txt \\) -printf '%h\\\\n' | sed 's#^\\\\./##' | sort -u"`,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 20000
    });
    const staticOutput = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: `bash -lc "cd '${safeDir}' && ( [ -f index.html ] && echo INDEX || true ); ( [ -d dist ] && echo BUILD_DIR=dist || true ); ( [ -d build ] && echo BUILD_DIR=build || true )"`,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 20000
    });

    const nodeRoot = /\byes\b/i.test(String(nodeRootOutput || '').trim());
    const pyRoot = /\byes\b/i.test(String(pyRootOutput || '').trim());
    let staticIndex = false;
    let staticBuild = '';
    const nodeDirs = String(nodeDirsOutput || '')
        .split('\n')
        .map(line => normalizeRelativePath(line.trim(), ''))
        .filter(Boolean);
    const pyDirs = String(pyDirsOutput || '')
        .split('\n')
        .map(line => normalizeRelativePath(line.trim(), ''))
        .filter(Boolean);
    String(staticOutput || '')
        .split('\n')
        .map(line => line.trim())
        .filter(Boolean)
        .forEach(line => {
            if (line === 'INDEX') staticIndex = true;
            if (line.startsWith('BUILD_DIR=') && !staticBuild) {
                staticBuild = normalizeRelativePath(line.slice('BUILD_DIR='.length).trim(), '');
            }
        });

    const nodeDetected = nodeRoot || nodeDirs.length > 0;
    const pythonDetected = pyRoot || pyDirs.length > 0;
    const staticDetected = !!staticBuild || (staticIndex && !nodeDetected && !pythonDetected);
    const detectedTypes = [nodeDetected ? 'node' : '', pythonDetected ? 'python' : '', staticDetected ? 'static' : '']
        .filter(Boolean);

    if (!detectedTypes.length) {
        throw createAppError(
            'runtime_not_resolved',
            'No se pudo detectar runtime automáticamente. Registra type/workdir en apps-runtime.json.'
        );
    }
    if (detectedTypes.length > 1) {
        throw createAppError(
            'runtime_not_resolved',
            `Se detectaron múltiples runtimes posibles (${detectedTypes.join(', ')}). Define "type" en apps-runtime.json para este repo.`
        );
    }

    const type = detectedTypes[0];
    const result = { type, workdir: '', buildDir: '', skipBuild: false };
    if (type === 'node') {
        if (nodeRoot) {
            result.workdir = '';
        } else if (nodeDirs.length === 1) {
            result.workdir = nodeDirs[0];
        } else if (nodeDirs.length > 1) {
            throw createAppError(
                'workdir_ambiguous',
                `Se detectaron múltiples package.json en subdirectorios (${nodeDirs.join(', ')}). Define "workdir" en apps-runtime.json para este repo.`
            );
        }
    }
    if (type === 'static' && staticBuild) {
        result.buildDir = staticBuild;
        if (!nodeDetected) {
            result.skipBuild = true;
        }
    }
    return result;
}

async function withDetectedRuntimeWorkdir(targetCreds, repoDir, runtimeConfig = {}) {
    const next = { ...runtimeConfig };
    const hasWorkdir = String(next.workdir || '').trim();
    if (hasWorkdir) return next;
    const runtimeType = normalizeRuntimeType(next.type || 'node');
    if (runtimeType !== 'node' && runtimeType !== 'static') return next;
    const detected = await detectNodeRuntimeWorkdir(targetCreds, repoDir);
    if (detected) {
        next.workdir = detected;
    }
    return next;
}

async function readNodePackageScripts(targetCreds, repoDir, workdir = '') {
    if (!isSafePath(repoDir)) return { start: '', build: '' };
    const normalizedWorkdir = normalizeRelativePath(workdir, '');
    const packageDir = normalizedWorkdir ? `${repoDir}/${normalizedWorkdir}` : repoDir;
    if (!isSafePath(packageDir)) return { start: '', build: '' };
    const safeDir = escapeSingleQuotes(packageDir);
    const cmd = `bash -lc "cd '${safeDir}' && [ -f package.json ] && node -e \\"const p=require('./package.json'); const s=(p&&p.scripts)||{}; process.stdout.write(JSON.stringify({start:s.start||'',build:s.build||''}))\\" || true"`;
    const output = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: cmd,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 20000
    });
    try {
        const parsed = JSON.parse(String(output || '').trim() || '{}');
        return {
            start: String(parsed.start || '').trim(),
            build: String(parsed.build || '').trim()
        };
    } catch (error) {
        return { start: '', build: '' };
    }
}

async function checkRepoFileExists(targetCreds, absoluteDir, relativeFile) {
    if (!isSafePath(absoluteDir)) return false;
    const safeRelative = normalizeRelativePath(relativeFile, '');
    if (!safeRelative) return false;
    const safeDir = escapeSingleQuotes(absoluteDir);
    const safeFile = escapeSingleQuotes(safeRelative);
    const cmd = `bash -lc "cd '${safeDir}' && [ -f '${safeFile}' ] && echo yes || true"`;
    const output = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: cmd,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 20000
    });
    return /\byes\b/i.test(String(output || '').trim());
}

async function detectNodeFallbackEntry(targetCreds, repoDir, workdir = '') {
    const normalizedWorkdir = normalizeRelativePath(workdir, '');
    const packageDir = normalizedWorkdir ? `${repoDir}/${normalizedWorkdir}` : repoDir;
    if (!isSafePath(packageDir)) return '';
    const safeDir = escapeSingleQuotes(packageDir);
    const cmd = `bash -lc "cd '${safeDir}' && [ -f server.js ] && echo server.js || true; [ -f app.js ] && echo app.js || true; [ -f index.js ] && echo index.js || true; [ -f simple-server-memory.js ] && echo simple-server-memory.js || true; [ -f simple-user-server.js ] && echo simple-user-server.js || true"`;
    const output = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: cmd,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 20000
    });
    const first = String(output || '')
        .split('\n')
        .map(line => line.trim())
        .filter(Boolean)[0] || '';
    return normalizeRelativePath(first, '');
}

async function resolveRuntimeConfigForRepo(runtimeState, targetCreds, repoDir, runtimeConfig = {}) {
    const next = { ...(runtimeConfig || {}) };
    if (normalizeRuntimeType(next.type || 'node') !== 'node' && next.type !== 'auto') {
        return next;
    }
    if (next.type !== 'auto') {
        return next;
    }
    const detected = await detectRuntimeFromRepo(targetCreds, repoDir);
    const defaults = (runtimeState && runtimeState.defaults && runtimeState.defaults[detected.type])
        ? runtimeState.defaults[detected.type]
        : (RUNTIME_DEFAULTS[detected.type] || {});
    const resolved = {
        ...defaults,
        type: detected.type,
        isDefaultRuntime: true,
        runtimeAutoDetected: true
    };
    if (detected.workdir) {
        resolved.workdir = detected.workdir;
    }
    if (detected.buildDir && !resolved.buildDir) {
        resolved.buildDir = detected.buildDir;
    }
    if (detected.skipBuild) {
        resolved.skipBuild = true;
    }
    if (detected.type === 'node') {
        const scripts = await readNodePackageScripts(targetCreds, repoDir, resolved.workdir || '');
        const hasBuildScript = !!scripts.build;
        const normalizedWorkdir = normalizeRelativePath(resolved.workdir || '', '');
        const packageDir = normalizedWorkdir ? `${repoDir}/${normalizedWorkdir}` : repoDir;
        const hasSimpleMemoryServer = await checkRepoFileExists(targetCreds, packageDir, 'simple-server-memory.js');
        if (hasSimpleMemoryServer) {
            resolved.prodCommand = 'node simple-server-memory.js';
            return resolved;
        }
        const hasTsconfig = await checkRepoFileExists(targetCreds, packageDir, 'tsconfig.json');
        if (hasBuildScript && hasTsconfig) {
            resolved.prodCommand = 'npm install --include=dev && npm run build && npm start';
        } else if (scripts.start) {
            let shouldUseNpmStart = true;
            const distMatch = scripts.start.match(/dist\/[A-Za-z0-9._/-]+\.js/);
            if (distMatch && distMatch[0]) {
                const distExists = await checkRepoFileExists(targetCreds, packageDir, distMatch[0]);
                shouldUseNpmStart = distExists;
            }
            if (shouldUseNpmStart) {
                resolved.prodCommand = 'npm start';
            } else {
                const fallbackEntry = await detectNodeFallbackEntry(targetCreds, repoDir, resolved.workdir || '');
                if (fallbackEntry) {
                    resolved.prodCommand = `node ${fallbackEntry}`;
                }
            }
        }
    }
    return resolved;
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

function findCodeServerPidByPortSync(port) {
    const numericPort = Number(port);
    if (!Number.isInteger(numericPort) || numericPort < 1 || numericPort > 65535) {
        return null;
    }
    try {
        const output = execSync(`bash -lc "pgrep -f 'code-server.*:${numericPort}' | awk 'NR==1 {print $1}'"`, { stdio: ['ignore', 'pipe', 'ignore'] })
            .toString()
            .trim();
        const pid = parseInt(output, 10);
        if (!pid || Number.isNaN(pid)) return null;
        return pid;
    } catch (error) {
        return null;
    }
}

async function isDevAccessSessionAlive(session) {
    if (!session || typeof session !== 'object') {
        return { alive: false, pid: null };
    }
    const currentPid = Number(session.pid);
    if (Number.isInteger(currentPid) && isProcessAlive(currentPid)) {
        return { alive: true, pid: currentPid };
    }
    const recoveredPid = findCodeServerPidByPortSync(session.port);
    if (recoveredPid && isProcessAlive(recoveredPid)) {
        return { alive: true, pid: recoveredPid };
    }
    return { alive: false, pid: null };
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
        const health = await isDevAccessSessionAlive(session);
        const alive = health.alive;
        if (alive && health.pid && session.pid !== health.pid) {
            session.pid = health.pid;
            sessions[id] = session;
            updated = true;
        }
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

function getLatestActiveDevAccessSessionByAppId(appId) {
    const normalizedAppId = String(appId || '').trim();
    if (!normalizedAppId) return null;
    const state = readDevAccessState();
    const now = Date.now();
    const sessions = Object.values(state.sessions || {})
        .filter(session => String(session?.appId || '').trim() === normalizedAppId)
        .filter(session => !session?.expiresAt || now < Number(session.expiresAt));
    if (!sessions.length) return null;
    sessions.sort((a, b) => Number(b?.createdAt || 0) - Number(a?.createdAt || 0));
    return sessions[0] || null;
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

function proxyLocalHttpRequest(req, res, targetPort, sourcePrefix = '') {
    const parsed = url.parse(req.url || '', true);
    const pathname = parsed.pathname || '/';
    let targetPath = pathname;
    if (sourcePrefix && pathname.startsWith(sourcePrefix)) {
        targetPath = pathname.slice(sourcePrefix.length) || '/';
        if (!targetPath.startsWith('/')) {
            targetPath = `/${targetPath}`;
        }
    }
    const headers = { ...req.headers };
    headers.host = `127.0.0.1:${targetPort}`;
    const proxyReq = http.request({
        host: '127.0.0.1',
        port: targetPort,
        method: req.method,
        path: `${targetPath}${parsed.search || ''}`,
        headers
    }, (proxyRes) => {
        res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
        proxyRes.pipe(res);
    });
    proxyReq.on('error', (error) => {
        if (!res.headersSent) {
            res.writeHead(502, { 'Content-Type': 'application/json' });
        }
        if (!res.writableEnded) {
            res.end(JSON.stringify({
                success: false,
                code: 'proxy_failed',
                error: `Error proxy (${targetPort}): ${error.message}`
            }));
        }
    });
    req.pipe(proxyReq);
}

async function inspectRepoOnTarget(targetCreds, repoDir) {
    if (!isSafePath(repoDir)) return null;
    const safeDir = escapeSingleQuotes(repoDir);
    const cmd = `bash -lc "if [ ! -d '${safeDir}' ]; then exit 3; fi; if [ -d '${safeDir}/.git' ] || git -c safe.directory='${safeDir}' -C '${safeDir}' rev-parse --git-dir >/dev/null 2>&1; then git -c safe.directory='${safeDir}' -C '${safeDir}' config --get remote.origin.url 2>/dev/null || true; else exit 4; fi"`;
    try {
        const output = await runSshCommand({
            host: targetCreds.host,
            user: targetCreds.user,
            password: targetCreds.password,
            command: cmd,
            sudoPassword: targetCreds.sudoPassword,
            requireSudo: false,
            timeoutMs: 20000
        });
        const lines = String(output || '')
            .split('\n')
            .map(line => line.trim())
            .filter(Boolean);
        return {
            repoDir,
            origin: lines[lines.length - 1] || ''
        };
    } catch (error) {
        return null;
    }
}

function buildDevAccessRepoCandidates(state, app, repoUrl, requestedPath = '') {
    const normalizedRepo = normalizeRepoUrl(repoUrl);
    const candidates = [];
    const pushCandidate = (value) => {
        const pathValue = String(value || '').trim();
        if (!pathValue || !isSafePath(pathValue)) return;
        if (!candidates.includes(pathValue)) {
            candidates.push(pathValue);
        }
    };
    pushCandidate(requestedPath);
    pushCandidate(app?.repoPath);
    Object.values(state?.apps || {}).forEach(item => {
        if (!item || !item.repoPath) return;
        const sameRepo = normalizedRepo
            ? normalizeRepoUrl(item.repoUrl || '') === normalizedRepo
            : true;
        if (sameRepo) {
            pushCandidate(item.repoPath);
        }
    });
    return candidates;
}

async function resolveDevAccessRepoDir({ state, app, repoUrl, requestedPath, targetCreds }) {
    const normalizedRepo = normalizeRepoUrl(repoUrl);
    const candidates = buildDevAccessRepoCandidates(state, app, repoUrl, requestedPath);
    for (const repoDir of candidates) {
        const inspected = await inspectRepoOnTarget(targetCreds, repoDir);
        if (!inspected) continue;
        const originNormalized = normalizeRepoUrl(inspected.origin || '');
        const isPreferred = repoDir === String(requestedPath || '').trim() || repoDir === String(app?.repoPath || '').trim();
        if (normalizedRepo && originNormalized && originNormalized !== normalizedRepo) {
            continue;
        }
        if (normalizedRepo && !originNormalized && !isPreferred) {
            continue;
        }
        return repoDir;
    }
    const repoName = repoNameFromUrl(repoUrl, app?.repoPath);
    return ensureRepoOnVm(targetCreds, repoUrl, repoName);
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
    let repoUrl = app.repoUrl;
    if (!repoUrl && app.repoPath) {
        const hostConfig = getAppsHostById(app.hostId);
        if (!hostConfig) {
            throw new Error('Host de app no configurado');
        }
        repoUrl = await getRepoOrigin(hostConfig, app.repoPath);
    }
    if (!repoUrl) {
        throw new Error('Repo git no disponible para esta app');
    }

    const requestedPath = String(requestData.path || '').trim();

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
        const repoDir = await resolveDevAccessRepoDir({
            state,
            app,
            repoUrl,
            requestedPath,
            targetCreds
        });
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

function normalizeRepoUrl(value) {
    const raw = String(value || '').trim();
    if (!raw) return '';
    if (raw.startsWith('git@')) {
        const match = raw.match(/^git@([^:]+):(.+)$/);
        if (match) {
            return ('https://' + match[1] + '/' + match[2]).replace(/\.git$/, '').toLowerCase();
        }
    }
    return raw.replace(/^git\+/, '').replace(/\.git$/, '').toLowerCase();
}


function normalizeRuntimeType(value) {
    const raw = String(value || '').trim().toLowerCase();
    if (['python', 'py'].includes(raw)) return 'python';
    if (['static', 'frontend', 'front', 'spa', 'angular', 'react', 'vue'].includes(raw)) return 'static';
    return 'node';
}

function normalizeRuntimeProfile(value) {
    const raw = String(value || '').trim().toLowerCase();
    return raw === 'dev' || raw === 'development' ? 'dev' : 'prod';
}

function normalizePort(value, fallback) {
    const parsed = parseInt(value, 10);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
    return fallback;
}

function normalizeRelativePath(value, fallback = '') {
    const raw = String(value || '').trim();
    if (!raw) return fallback;
    if (raw.startsWith('/') || raw.includes('..')) return fallback;
    if (!/^[A-Za-z0-9._\/-]+$/.test(raw)) return fallback;
    return raw;
}

function toSafeContainerName(value) {
    const cleaned = String(value || '')
        .toLowerCase()
        .replace(/[^a-z0-9_.-]+/g, '-')
        .replace(/^-+/, '')
        .replace(/-+$/, '');
    return cleaned || 'app';
}

function getRuntimeEntry(runtimeState, repoUrl) {
    const apps = runtimeState && runtimeState.apps ? runtimeState.apps : {};
    const normalized = normalizeRepoUrl(repoUrl);
    if (apps[normalized]) return apps[normalized];
    if (apps[repoUrl]) return apps[repoUrl];
    for (const [key, value] of Object.entries(apps)) {
        if (normalizeRepoUrl(key) === normalized) {
            return value;
        }
    }
    return null;
}

function resolveRuntimeConfig(runtimeState, repoUrl) {
    const entry = getRuntimeEntry(runtimeState, repoUrl);
    if (!entry) {
        return { type: 'auto', isDefaultRuntime: true };
    }
    const type = normalizeRuntimeType(entry.type || 'node');
    const defaults = (runtimeState.defaults && runtimeState.defaults[type]) || RUNTIME_DEFAULTS[type] || {};
    return { ...defaults, ...entry, type };
}

function normalizeMountMode(value) {
    const raw = String(value || '').trim().toLowerCase();
    return raw === 'rw' ? 'rw' : 'ro';
}

function normalizeRuntimeMounts(raw, enableDockerSock) {
    const mounts = [];
    if (Array.isArray(raw)) {
        for (const entry of raw) {
            if (!entry || typeof entry !== 'object') continue;
            const source = String(entry.source || '').trim();
            const target = String(entry.target || '').trim();
            const mode = normalizeMountMode(entry.mode);
            if (!source || !target) {
                throw new Error('Mount inválido: source y target son requeridos');
            }
            if (!isSafePath(source) || !isSafePath(target)) {
                throw new Error('Mount inválido: rutas inseguras');
            }
            mounts.push({ source, target, mode });
        }
    }
    if (enableDockerSock) {
        mounts.push({ source: '/var/run/docker.sock', target: '/var/run/docker.sock', mode: 'rw' });
    }
    const seen = new Set();
    return mounts.filter(item => {
        const key = `${item.source}|${item.target}|${item.mode}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
    });
}

function buildRuntimeMountArgs(runtimeConfig = {}) {
    const enableDockerSock = runtimeConfig.dockerSock === true;
    const mounts = normalizeRuntimeMounts(runtimeConfig.mounts || [], enableDockerSock);
    if (!mounts.length) return '';
    return mounts
        .map(item => `-v '${escapeSingleQuotes(item.source)}:${escapeSingleQuotes(item.target)}:${item.mode}'`)
        .join(' ');
}

function getRunnerFilePayloads() {
    const baseDir = path.join(__dirname, 'docker');
    const files = [
        'Dockerfile.node-runner',
        'Dockerfile.python-runner',
        'Dockerfile.static-nginx',
        'runner-node.sh',
        'runner-python.sh',
        'nginx.conf'
    ];
    return files.map(name => {
        const filePath = path.join(baseDir, name);
        if (!fs.existsSync(filePath)) {
            throw new Error(`Archivo runner faltante: ${name}`);
        }
        return { name, content: fs.readFileSync(filePath, 'utf8') };
    });
}

function buildRunnerSetupCommands(targetUser, requiredTypes = []) {
    const runnerDir = `/home/${targetUser}/${RUNNERS_DIR_NAME}`;
    const commands = [`mkdir -p '${runnerDir}'`];
    const files = getRunnerFilePayloads();
    for (const file of files) {
        const b64 = Buffer.from(file.content, 'utf8').toString('base64');
        commands.push(`printf '%s' '${b64}' | base64 -d > '${runnerDir}/${file.name}'`);
    }
    commands.push(`chmod +x '${runnerDir}/runner-node.sh' '${runnerDir}/runner-python.sh'`);
    const types = new Set(requiredTypes);
    if (types.has('node')) {
        commands.push(`if ! docker image inspect ${RUNNER_IMAGES.node} >/dev/null 2>&1; then docker build -t ${RUNNER_IMAGES.node} -f '${runnerDir}/Dockerfile.node-runner' '${runnerDir}'; fi`);
    }
    if (types.has('python')) {
        commands.push(`if ! docker image inspect ${RUNNER_IMAGES.python} >/dev/null 2>&1; then docker build -t ${RUNNER_IMAGES.python} -f '${runnerDir}/Dockerfile.python-runner' '${runnerDir}'; fi`);
    }
    if (types.has('static')) {
        commands.push(`if ! docker image inspect ${RUNNER_IMAGES.static} >/dev/null 2>&1; then docker build -t ${RUNNER_IMAGES.static} -f '${runnerDir}/Dockerfile.static-nginx' '${runnerDir}'; fi`);
    }
    return { runnerDir, command: commands.join(' && ') };
}

function buildRuntimeDeployCommand({ repoDir, repoName, repoUrl, runtimeConfig, profile, targetUser, targetContainerName = '' }) {
    const runtimeType = normalizeRuntimeType(runtimeConfig.type || 'node');
    const resolvedProfile = normalizeRuntimeProfile(profile);
    const isDev = resolvedProfile === 'dev';
    const defaultPort = runtimeType === 'python'
        ? 8000
        : (runtimeType === 'static' && !isDev ? 8080 : 3000);
    const port = normalizePort(isDev ? runtimeConfig.devPort : runtimeConfig.port, defaultPort);
    const envPort = normalizePort(runtimeConfig.envPort, port);
    const appCommand = isDev ? runtimeConfig.devCommand : runtimeConfig.prodCommand;
    const installMode = isDev
        ? (runtimeConfig.devInstall || 'dev')
        : (runtimeConfig.prodInstall || 'ci');
    const buildCommand = runtimeConfig.buildCommand || 'npm run build';
    const buildDir = normalizeRelativePath(runtimeConfig.buildDir, 'dist');
    const skipBuild = runtimeConfig.skipBuild === true;
    const workdir = normalizeRelativePath(runtimeConfig.workdir, '');
    const mountArgs = buildRuntimeMountArgs(runtimeConfig);
    const mountFlags = mountArgs ? ` ${mountArgs}` : '';
    const safeRepoDir = escapeSingleQuotes(repoDir);
    const cacheKey = toSafeContainerName(repoName);
    const cacheDir = `/home/${targetUser}/${RUNNERS_CACHE_DIR}/${cacheKey}`;
    const safeCacheDir = escapeSingleQuotes(cacheDir);
    const requestedContainer = String(targetContainerName || '').trim();
    const containerName = (requestedContainer && isSafeContainerName(requestedContainer))
        ? requestedContainer
        : toSafeContainerName(`std-${repoName}-${resolvedProfile}`);

    const requiredTypes = new Set();
    if (runtimeType === 'python') requiredTypes.add('python');
    if (runtimeType === 'node' || (runtimeType === 'static' && isDev)) requiredTypes.add('node');
    if (runtimeType === 'static' && !isDev) {
        requiredTypes.add('node');
        requiredTypes.add('static');
    }

    const setup = buildRunnerSetupCommands(targetUser, Array.from(requiredTypes));
    const steps = [
        `mkdir -p '${safeCacheDir}'`,
        setup.command,
        `docker rm -f '${containerName}' || true`
    ];

    const workdirEnv = workdir ? ` -e APP_WORKDIR='${escapeSingleQuotes(workdir)}'` : '';

    if (runtimeType === 'python') {
        if (!appCommand) throw new Error('Config runtime: falta devCommand/prodCommand');
        steps.push(`docker run -d --name '${containerName}' -p ${port}:${envPort} -e PORT=${envPort} -e APP_COMMAND='${escapeSingleQuotes(appCommand)}'${workdirEnv} -e PIP_CACHE_DIR='/cache/pip' -v '${safeRepoDir}:/app' -v '${safeCacheDir}/pip:/cache/pip' ${mountFlags} ${RUNNER_IMAGES.python}`);
    } else if (runtimeType === 'static' && !isDev) {
        if (!skipBuild) {
            steps.push(`docker run --rm -e APP_COMMAND='${escapeSingleQuotes(buildCommand)}' -e NPM_INSTALL_MODE='install' -e NODE_MODULES_DIR='/cache/node_modules'${workdirEnv} -v '${safeRepoDir}:/app' -v '${safeCacheDir}/node_modules:/cache/node_modules' ${mountFlags} ${RUNNER_IMAGES.node}`);
        }
        const buildPath = escapeSingleQuotes(`${repoDir}/${buildDir}`);
        steps.push(`docker run -d --name '${containerName}' -p ${port}:80 -v '${buildPath}:/usr/share/nginx/html:ro' ${RUNNER_IMAGES.static}`);
    } else {
        if (!appCommand) throw new Error('Config runtime: falta devCommand/prodCommand');
        steps.push(`docker run -d --name '${containerName}' -p ${port}:${envPort} -e PORT=${envPort} -e APP_COMMAND='${escapeSingleQuotes(appCommand)}' -e NPM_INSTALL_MODE='${escapeSingleQuotes(installMode)}' -e NODE_MODULES_DIR='/cache/node_modules' -e APP_PORT=${port}${workdirEnv} -v '${safeRepoDir}:/app' -v '${safeCacheDir}/node_modules:/cache/node_modules' ${mountFlags} ${RUNNER_IMAGES.node}`);
    }

    return {
        command: steps.join(' && '),
        containerName,
        port,
        profile: resolvedProfile,
        type: runtimeType
    };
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
    try {
        await runSshCommand({
            host: targetCreds.host,
            user: targetCreds.user,
            password: targetCreds.password,
            command: cmd,
            sudoPassword: targetCreds.sudoPassword,
            requireSudo: false,
            timeoutMs: 180000
        });
    } catch (error) {
        throw createAppError('deploy_failed', `No se pudo clonar/sincronizar el repo (${repoUrl}). ${error.message || ''}`.trim(), {
            cause: error
        });
    }
    return targetDir;
}

async function resolveComposeDeployDir(targetCreds, repoName, defaultDir) {
    const legacyDir = `/home/${targetCreds.user}/etl/home/fits/${repoName}`;
    const safeLegacyDir = isSafePath(legacyDir) ? escapeSingleQuotes(legacyDir) : '';
    const safeDefaultDir = isSafePath(defaultDir) ? escapeSingleQuotes(defaultDir) : '';
    const cmd = `bash -lc "if [ -n '${safeLegacyDir}' ] && { [ -f '${safeLegacyDir}/docker-compose.yml' ] || [ -f '${safeLegacyDir}/docker-compose.yaml' ] || [ -f '${safeLegacyDir}/compose.yml' ] || [ -f '${safeLegacyDir}/compose.yaml' ]; }; then echo '${safeLegacyDir}'; elif [ -n '${safeDefaultDir}' ] && { [ -f '${safeDefaultDir}/docker-compose.yml' ] || [ -f '${safeDefaultDir}/docker-compose.yaml' ] || [ -f '${safeDefaultDir}/compose.yml' ] || [ -f '${safeDefaultDir}/compose.yaml' ]; }; then echo '${safeDefaultDir}'; fi"`;
    const output = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: cmd,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 30000
    });
    const detected = String(output || '').trim().split('\n').map(line => line.trim()).find(Boolean);
    return detected || defaultDir;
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

function normalizeDeployRequestOptions(profileOrOptions) {
    if (profileOrOptions && typeof profileOrOptions === 'object' && !Array.isArray(profileOrOptions)) {
        return {
            profile: normalizeRuntimeProfile(profileOrOptions.profile || ''),
            ref: String(profileOrOptions.ref || profileOrOptions.branch || '').trim(),
            targetContainer: String(profileOrOptions.targetContainer || '').trim(),
            targetPort: normalizePort(profileOrOptions.targetPort, 0)
        };
    }
    return {
        profile: normalizeRuntimeProfile(profileOrOptions || ''),
        ref: '',
        targetContainer: '',
        targetPort: 0
    };
}

function isRuntimePortConflictError(error) {
    const message = String(error?.message || '').toLowerCase();
    const stderr = String(error?.stderr || '').toLowerCase();
    const combined = `${message}\n${stderr}`;
    return combined.includes('port is already allocated') ||
        combined.includes('bind for 0.0.0.0:') ||
        combined.includes('address already in use');
}

function withRuntimeHostPort(runtimeConfig = {}, profile = 'prod', hostPort = 0) {
    const next = { ...runtimeConfig };
    if (profile === 'dev') {
        next.devPort = hostPort;
    } else {
        next.port = hostPort;
    }
    return next;
}

async function deployWithRuntimePortRetry({
    targetCreds,
    targetVm,
    targetDir,
    deployRepoDir,
    repoName,
    repoUrl,
    runtimeConfig,
    runtimeProfile,
    syncInfo,
    deployOptions,
    runtimeState
}) {
    let resolvedRuntimeConfig = await resolveRuntimeConfigForRepo(runtimeState, targetCreds, targetDir, runtimeConfig);
    resolvedRuntimeConfig = await withDetectedRuntimeWorkdir(targetCreds, targetDir, resolvedRuntimeConfig);
    const runtimeType = normalizeRuntimeType(resolvedRuntimeConfig.type || 'node');
    const defaultPort = runtimeType === 'python'
        ? 8000
        : (runtimeType === 'static' && runtimeProfile !== 'dev' ? 8080 : 3000);
    const requestedTargetPort = normalizePort(deployOptions?.targetPort, 0);
    const basePort = requestedTargetPort > 0
        ? requestedTargetPort
        : normalizePort(runtimeProfile === 'dev' ? resolvedRuntimeConfig.devPort : resolvedRuntimeConfig.port, defaultPort);
    const maxAttempts = 20;
    const safeDir = escapeSingleQuotes(deployRepoDir);
    const targetContainerRaw = String(deployOptions?.targetContainer || '').trim();
    const targetContainer = (targetContainerRaw && isSafeContainerName(targetContainerRaw) && /^std-/i.test(targetContainerRaw))
        ? targetContainerRaw
        : '';
    console.log(`[AppsDeploy] repo=${repoUrl} runtime=${runtimeType} profile=${runtimeProfile} basePort=${basePort} targetContainer=${targetContainer || 'auto'}`);
    let lastError = null;

    for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
        const candidatePort = basePort + attempt;
        const configForAttempt = withRuntimeHostPort(resolvedRuntimeConfig, runtimeProfile, candidatePort);
        const runtime = buildRuntimeDeployCommand({
            repoDir: targetDir,
            repoName,
            repoUrl,
            runtimeConfig: configForAttempt,
            profile: runtimeProfile,
            targetUser: targetCreds.user,
            targetContainerName: targetContainer
        });
        const cmd = `bash -lc \"cd '${safeDir}' && ${runtime.command}\"`;
        try {
            console.log(`[AppsDeploy] attempt=${attempt + 1}/${maxAttempts} port=${candidatePort}`);
            const output = await runSshCommand({
                host: targetCreds.host,
                user: targetCreds.user,
                password: targetCreds.password,
                command: cmd,
                sudoPassword: targetCreds.sudoPassword,
                requireSudo: true,
                timeoutMs: 180000
            });
            return {
                vmName: targetVm,
                repoUrl,
                output,
                branch: syncInfo.branch || '',
                sha: syncInfo.sha || '',
                requestedRef: deployOptions.ref || '',
                runtime: {
                    type: runtime.type,
                    profile: runtime.profile,
                    port: runtime.port,
                    container: runtime.containerName,
                    directUrl: `http://${targetCreds.host}:${runtime.port}`,
                    url: `http://${targetCreds.host}:${runtime.port}`
                }
            };
        } catch (error) {
            lastError = error;
            if (!isRuntimePortConflictError(error)) {
                throw error;
            }
            if (attempt === maxAttempts - 1) {
                throw createAppError(
                    'port_allocation_failed',
                    `No hay puertos disponibles desde ${basePort} hasta ${basePort + maxAttempts - 1}`
                );
            }
        }
    }

    throw lastError || new Error('No se pudo desplegar runtime');
}

function normalizeDeployRef(value) {
    const ref = String(value || '').trim();
    if (!ref) return '';
    if (!isSafeGitRef(ref)) {
        throw new Error('Ref git inválida');
    }
    return ref;
}

async function syncRepoToRef(targetCreds, repoDir, requestedRef = '') {
    if (!isSafePath(repoDir)) {
        throw new Error('Ruta de repo inválida');
    }
    const ref = normalizeDeployRef(requestedRef);
    const safeDir = escapeSingleQuotes(repoDir);
    const safeRef = escapeSingleQuotes(ref);
    const cmd = `bash -lc "cd '${safeDir}' && git -c safe.directory='${safeDir}' fetch origin --prune --tags >/dev/null 2>&1 || true; if [ -n '${safeRef}' ]; then if git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/remotes/origin/${safeRef}; then git -c safe.directory='${safeDir}' checkout -B '${safeRef}' 'origin/${safeRef}' && (git -c safe.directory='${safeDir}' pull --ff-only origin '${safeRef}' >/dev/null 2>&1 || true); elif git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/heads/${safeRef}; then git -c safe.directory='${safeDir}' checkout '${safeRef}' && (git -c safe.directory='${safeDir}' pull --ff-only origin '${safeRef}' >/dev/null 2>&1 || true); elif git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/tags/${safeRef}; then git -c safe.directory='${safeDir}' checkout --detach 'tags/${safeRef}'; elif git -c safe.directory='${safeDir}' rev-parse --verify --quiet '${safeRef}^{commit}' >/dev/null; then git -c safe.directory='${safeDir}' checkout --detach '${safeRef}'; else echo 'REF_INVALIDA' >&2; exit 2; fi; else currentBranch=$(git -c safe.directory='${safeDir}' rev-parse --abbrev-ref HEAD 2>/dev/null || true); if [ -z \"$currentBranch\" ] || [ \"$currentBranch\" = 'HEAD' ]; then if git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/remotes/origin/main; then git -c safe.directory='${safeDir}' checkout -B 'main' 'origin/main'; elif git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/heads/main; then git -c safe.directory='${safeDir}' checkout 'main'; elif git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/remotes/origin/master; then git -c safe.directory='${safeDir}' checkout -B 'master' 'origin/master'; elif git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/heads/master; then git -c safe.directory='${safeDir}' checkout 'master'; fi; currentBranch=$(git -c safe.directory='${safeDir}' rev-parse --abbrev-ref HEAD 2>/dev/null || true); fi; if [ -n \"$currentBranch\" ] && [ \"$currentBranch\" != 'HEAD' ]; then git -c safe.directory='${safeDir}' pull --ff-only origin \"$currentBranch\" >/dev/null 2>&1 || git -c safe.directory='${safeDir}' pull >/dev/null 2>&1 || true; fi; fi"`;
    let output = '';
    try {
        output = await runSshCommand({
            host: targetCreds.host,
            user: targetCreds.user,
            password: targetCreds.password,
            command: cmd,
            sudoPassword: targetCreds.sudoPassword,
            requireSudo: false,
            timeoutMs: 120000
        });
    } catch (error) {
        throw createAppError('deploy_failed', `No se pudo actualizar la referencia del repo. ${error.message || ''}`.trim(), {
            cause: error
        });
    }
    const infoCmd = `bash -lc "cd '${safeDir}' && git -c safe.directory='${safeDir}' rev-parse --abbrev-ref HEAD 2>/dev/null || true; git -c safe.directory='${safeDir}' rev-parse --short HEAD 2>/dev/null || true"`;
    const infoOutput = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: infoCmd,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 20000
    });
    const lines = String(infoOutput || '').split('\n').map(line => line.trim()).filter(Boolean);
    const branchRaw = lines[lines.length - 2] || lines[0] || '';
    const shaRaw = lines[lines.length - 1] || '';
    return {
        branch: (branchRaw || '').trim(),
        sha: (shaRaw || '').trim()
    };
}

async function listRepoRefs(targetCreds, repoDir) {
    if (!isSafePath(repoDir)) {
        throw new Error('Ruta de repo inválida');
    }
    const safeDir = escapeSingleQuotes(repoDir);
    const cmd = `bash -lc "cd '${safeDir}' && git -c safe.directory='${safeDir}' fetch origin --prune --tags >/dev/null 2>&1 || true; echo '---CURRENT---'; git -c safe.directory='${safeDir}' rev-parse --abbrev-ref HEAD 2>/dev/null || true; git -c safe.directory='${safeDir}' rev-parse --short HEAD 2>/dev/null || true; echo '---BRANCHES---'; git -c safe.directory='${safeDir}' for-each-ref refs/remotes/origin --sort=-committerdate --format='%(refname:strip=3)||%(objectname:short)||%(committerdate:iso8601)' | sed '/^HEAD||/d' | head -n 40; echo '---TAGS---'; git -c safe.directory='${safeDir}' for-each-ref refs/tags --sort=-creatordate --format='%(refname:strip=2)||%(objectname:short)||%(creatordate:iso8601)' | head -n 40; echo '---COMMITS---'; git -c safe.directory='${safeDir}' log --date=iso --pretty='format:%h||%ci||%s' -n 40"`;
    const output = await runSshCommand({
        host: targetCreds.host,
        user: targetCreds.user,
        password: targetCreds.password,
        command: cmd,
        sudoPassword: targetCreds.sudoPassword,
        requireSudo: false,
        timeoutMs: 120000
    });
    const refs = { current: { branch: '', sha: '' }, branches: [], tags: [], commits: [] };
    let section = '';
    let currentLines = [];
    const lines = String(output || '').split('\n').map(line => line.trim()).filter(Boolean);
    for (const line of lines) {
        if (line === '---CURRENT---') { section = 'current'; continue; }
        if (line === '---BRANCHES---') { section = 'branches'; continue; }
        if (line === '---TAGS---') { section = 'tags'; continue; }
        if (line === '---COMMITS---') { section = 'commits'; continue; }
        const parts = line.split('||');
        if (section === 'current') {
            currentLines.push(line);
            refs.current = {
                branch: (currentLines[0] || '').trim(),
                sha: (currentLines[1] || '').trim()
            };
        } else if (section === 'branches') {
            refs.branches.push({ name: (parts[0] || '').trim(), sha: (parts[1] || '').trim(), date: (parts[2] || '').trim() });
        } else if (section === 'tags') {
            refs.tags.push({ name: (parts[0] || '').trim(), sha: (parts[1] || '').trim(), date: (parts[2] || '').trim() });
        } else if (section === 'commits') {
            refs.commits.push({ sha: (parts[0] || '').trim(), date: (parts[1] || '').trim(), subject: parts.slice(2).join('||').trim() });
        }
    }
    return refs;
}

async function deployTestApp(appId, vmNameOverride, profileOverride) {
    const deployOptions = normalizeDeployRequestOptions(profileOverride);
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
    let repoUrl = app.repoUrl;
    if (!repoUrl && app.repoPath) {
        const hostConfig = getAppsHostById(app.hostId);
        if (!hostConfig) {
            throw new Error('Host de app no configurado');
        }
        repoUrl = await getRepoOrigin(hostConfig, app.repoPath);
    }
    if (!repoUrl) {
        throw new Error('Repo git no disponible para esta app');
    }
    const repoName = repoNameFromUrl(repoUrl, app.repoPath);
    const targetDir = await ensureRepoOnVm(targetCreds, repoUrl, repoName);
    const deployRepoDir = targetDir;
    const syncInfo = await syncRepoToRef(targetCreds, deployRepoDir, deployOptions.ref);

    const runtimeState = readAppsRuntimeState();
    const runtimeConfig = resolveRuntimeConfig(runtimeState, repoUrl);
    const runtimeProfile = normalizeRuntimeProfile(deployOptions.profile);

    return deployWithRuntimePortRetry({
        targetCreds,
        targetVm,
        targetDir,
        deployRepoDir,
        repoName,
        repoUrl,
        runtimeConfig,
        runtimeProfile,
        syncInfo,
        deployOptions,
        runtimeState
    });
}


async function deployTestRepo(repoUrl, vmNameOverride, profileOverride) {
    const deployOptions = normalizeDeployRequestOptions(profileOverride);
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
    const targetDir = await ensureRepoOnVm(targetCreds, cleanRepo, repoName);
    const deployRepoDir = targetDir;
    const syncInfo = await syncRepoToRef(targetCreds, deployRepoDir, deployOptions.ref);

    const runtimeState = readAppsRuntimeState();
    const runtimeConfig = resolveRuntimeConfig(runtimeState, cleanRepo);
    const runtimeProfile = normalizeRuntimeProfile(deployOptions.profile);

    return deployWithRuntimePortRetry({
        targetCreds,
        targetVm,
        targetDir,
        deployRepoDir,
        repoName,
        repoUrl: cleanRepo,
        runtimeConfig,
        runtimeProfile,
        syncInfo,
        deployOptions,
        runtimeState
    });
}

async function listAppsBackupRepoRefs(repoUrl, vmNameOverride) {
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
    const repoDir = await ensureRepoOnVm(targetCreds, cleanRepo, repoName);
    const refs = await listRepoRefs(targetCreds, repoDir);
    return { vmName: targetVm, repoUrl: cleanRepo, repoDir, refs };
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
    const cmd = `bash -lc "cd '${safeDir}' && git -c safe.directory='${safeDir}' fetch origin --prune >/dev/null 2>&1 || true; if git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/heads/${safeBranch}; then git -c safe.directory='${safeDir}' checkout '${safeBranch}'; elif git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/remotes/origin/${safeBranch}; then git -c safe.directory='${safeDir}' checkout -b '${safeBranch}' 'origin/${safeBranch}'; else git -c safe.directory='${safeDir}' checkout -b '${safeBranch}'; fi; if git -c safe.directory='${safeDir}' status --porcelain | grep -q .; then git -c safe.directory='${safeDir}' add -A && git -c safe.directory='${safeDir}' -c user.email='dev-access@local' -c user.name='dev-access' commit -m 'chore: auto-commit before merge'; fi; if git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/heads/${safeBase}; then git -c safe.directory='${safeDir}' checkout '${safeBase}'; elif git -c safe.directory='${safeDir}' show-ref --verify --quiet refs/remotes/origin/${safeBase}; then git -c safe.directory='${safeDir}' checkout -b '${safeBase}' 'origin/${safeBase}'; else git -c safe.directory='${safeDir}' checkout -b '${safeBase}'; fi; if git -c safe.directory='${safeDir}' -c user.email='dev-access@local' -c user.name='dev-access' merge '${safeBranch}'; then git -c safe.directory='${safeDir}' push origin '${safeBase}'; else git -c safe.directory='${safeDir}' merge --abort || true; echo 'Conflicto de merge' 1>&2; exit 1; fi"`;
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

function normalizeCreateVmSshCredentials(payload = {}) {
    const user = String(payload.sshUser || '').trim();
    const password = String(payload.sshPassword || '');
    const sudoPasswordInput = String(payload.sshSudoPassword || '').trim();
    if (!user && !password && !sudoPasswordInput) {
        return null;
    }
    if (!user || !password) {
        throw new Error('Debe ingresar usuario y contraseña SSH');
    }
    if (!isValidUser(user)) {
        throw new Error('Usuario SSH inválido');
    }
    return {
        user,
        password,
        ip: '',
        sudoPassword: sudoPasswordInput || password
    };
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

function resolveVmWireGuardIp(vmName) {
    const wgAssignment = getVmWireGuardAssignment(vmName);
    return resolveWireGuardHostIpFromAllowedIps(wgAssignment?.wireguardAllowedIPs || []);
}

async function resolveVmPreferredSshHost(vmName, overrideIp = null, fallbackIp = null) {
    if (overrideIp && isValidIPv4(overrideIp)) {
        return overrideIp;
    }
    const wgIp = resolveVmWireGuardIp(vmName);
    if (wgIp) {
        return wgIp;
    }
    if (fallbackIp && isValidIPv4(fallbackIp)) {
        return fallbackIp;
    }
    return await resolveVmIp(vmName, null);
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

    const requestIp = isValidIPv4(requestData.ip) ? String(requestData.ip).trim() : null;
    const selectedIp = [selected.ip, stored?.ip, defaults?.ip].find(ip => isValidIPv4(ip)) || null;
    const host = await resolveVmPreferredSshHost(vmName, requestIp, selectedIp);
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

async function getSftpEtlStatus() {
    const vmName = 'debian12-etl-volumes01';
    const containerName = 'sftp-etl';
    const resolved = await resolveVmSshCredentials(vmName, {});

    const containerOutput = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: `docker ps -a --filter "name=^${containerName}$" --format "{{.ID}}||{{.Status}}||{{.Ports}}"`,
        sudoPassword: resolved.sudoPassword,
        requireSudo: true
    });
    const containerLine = String(containerOutput || '').split('\n').map(line => line.trim()).find(Boolean) || '';
    const containerParts = containerLine ? containerLine.split('||') : [];
    const containerId = containerParts[0] || '';
    const containerStatus = containerParts[1] || 'No detectado';
    const containerPorts = containerParts[2] || '';
    const containerRunning = /^up\b/i.test(containerStatus);

    let cpuPercent = '';
    let memUsage = '';
    if (containerId) {
        const statsOutput = await runSshCommand({
            host: resolved.host,
            user: resolved.user,
            password: resolved.password,
            command: `docker stats --no-stream --format "{{.Name}}||{{.CPUPerc}}||{{.MemUsage}}" ${containerName} 2>/dev/null || true`,
            sudoPassword: resolved.sudoPassword,
            requireSudo: true
        });
        const statsLine = String(statsOutput || '').split('\n').map(line => line.trim()).find(Boolean) || '';
        const statsParts = statsLine ? statsLine.split('||') : [];
        cpuPercent = statsParts[1] || '';
        memUsage = statsParts[2] || '';
    }

    const diskOutput = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: `df -B1 --output=target,size,used,avail,pcent /volumes/etl-xlsx /volumes/etl-workspace | tail -n +2`,
        sudoPassword: resolved.sudoPassword,
        requireSudo: false
    });
    const volumeRows = String(diskOutput || '')
        .split('\n')
        .map(line => line.trim())
        .filter(Boolean)
        .map(line => {
            const parts = line.split(/\s+/);
            const target = parts[0] || '';
            const sizeBytes = parseBytesValue(parts[1], 0);
            const usedBytes = parseBytesValue(parts[2], 0);
            const availBytes = parseBytesValue(parts[3], 0);
            const usePercent = parsePercentValue(parts[4], 0);
            return {
                target,
                sizeBytes,
                usedBytes,
                availBytes,
                usePercent
            };
        });
    const volumes = {
        etlXlsx: volumeRows.find(row => row.target === '/volumes/etl-xlsx') || null,
        etlWorkspace: volumeRows.find(row => row.target === '/volumes/etl-workspace') || null
    };

    const branchUsageOutput = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: `du -sb /volumes/etl-xlsx/can /volumes/etl-workspace/can /volumes/etl-xlsx/cas /volumes/etl-workspace/cas 2>/dev/null || true`,
        sudoPassword: resolved.sudoPassword,
        requireSudo: false
    });
    let canBytes = 0;
    let casBytes = 0;
    String(branchUsageOutput || '')
        .split('\n')
        .map(line => line.trim())
        .filter(Boolean)
        .forEach(line => {
            const parts = line.split(/\s+/);
            if (parts.length < 2) return;
            const value = parseBytesValue(parts[0], 0);
            const pathValue = parts.slice(1).join(' ');
            if (/\/can(?:\/|$)/.test(pathValue)) {
                canBytes += value;
            } else if (/\/cas(?:\/|$)/.test(pathValue)) {
                casBytes += value;
            }
        });

    const uploads24hOutput = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: `can24=$(find /volumes/etl-xlsx/can/excel/uploads -type f -mtime -1 2>/dev/null | wc -l); cas24=$(find /volumes/etl-xlsx/cas/excel/uploads -type f -mtime -1 2>/dev/null | wc -l); echo "$can24 $cas24"`,
        sudoPassword: resolved.sudoPassword,
        requireSudo: false
    });
    const uploads7dOutput = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: `can7=$(find /volumes/etl-xlsx/can/excel/uploads -type f -mtime -7 2>/dev/null | wc -l); cas7=$(find /volumes/etl-xlsx/cas/excel/uploads -type f -mtime -7 2>/dev/null | wc -l); echo "$can7 $cas7"`,
        sudoPassword: resolved.sudoPassword,
        requireSudo: false
    });
    const uploads24hParts = String(uploads24hOutput || '').trim().split(/\s+/);
    const uploads7dParts = String(uploads7dOutput || '').trim().split(/\s+/);
    const uploads = {
        last24h: {
            can: parseBytesValue(uploads24hParts[0], 0),
            cas: parseBytesValue(uploads24hParts[1], 0)
        },
        last7d: {
            can: parseBytesValue(uploads7dParts[0], 0),
            cas: parseBytesValue(uploads7dParts[1], 0)
        }
    };
    uploads.last24h.total = uploads.last24h.can + uploads.last24h.cas;
    uploads.last7d.total = uploads.last7d.can + uploads.last7d.cas;

    const recentFilesOutput = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: `find /volumes/etl-xlsx/can/excel/uploads /volumes/etl-xlsx/cas/excel/uploads -type f -printf '%T@|%s|%p\\n' 2>/dev/null | sort -nr | head -n 20`,
        sudoPassword: resolved.sudoPassword,
        requireSudo: false
    });
    const recentFiles = String(recentFilesOutput || '')
        .split('\n')
        .map(line => line.trim())
        .filter(Boolean)
        .map(line => {
            const parts = line.split('|');
            const epoch = parseFloat(parts[0] || '0');
            const sizeBytes = parseBytesValue(parts[1], 0);
            const fullPath = parts.slice(2).join('|');
            const user = /\/can\/excel\/uploads\//.test(fullPath)
                ? 'can'
                : (/\/cas\/excel\/uploads\//.test(fullPath) ? 'cas' : 'n/a');
            const fileName = path.basename(fullPath || '');
            return {
                name: fileName,
                user,
                path: fullPath,
                sizeBytes,
                modifiedAt: Number.isFinite(epoch) && epoch > 0 ? new Date(Math.floor(epoch * 1000)).toISOString() : ''
            };
        });

    const timerNextOutput = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: `systemctl show sftp-etl-backup.timer -p NextElapseUSecRealtime --value`,
        sudoPassword: resolved.sudoPassword,
        requireSudo: true
    });
    const timerNextRaw = String(timerNextOutput || '').trim();
    const nextBackupAt = timerNextRaw && timerNextRaw !== 'n/a' ? new Date(timerNextRaw).toISOString() : '';

    const backupServiceOutput = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: `systemctl show sftp-etl-backup.service -p Result -p ExecMainStatus -p ExecMainExitTimestamp`,
        sudoPassword: resolved.sudoPassword,
        requireSudo: true
    });
    const backupServiceFields = {};
    String(backupServiceOutput || '')
        .split('\n')
        .map(line => line.trim())
        .filter(Boolean)
        .forEach(line => {
            const idx = line.indexOf('=');
            if (idx < 0) return;
            const key = line.slice(0, idx).trim();
            const value = line.slice(idx + 1).trim();
            backupServiceFields[key] = value;
        });
    const backupResultRaw = backupServiceFields.Result || '';
    const backupExitStatus = backupServiceFields.ExecMainStatus || '';
    const backupExitTimestampRaw = backupServiceFields.ExecMainExitTimestamp || '';
    const lastBackupAt = backupExitTimestampRaw && backupExitTimestampRaw !== 'n/a'
        ? new Date(backupExitTimestampRaw).toISOString()
        : '';

    const backupLogOutput = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: `tail -n 120 /var/log/sftp-etl-backup.log 2>/dev/null || true`,
        sudoPassword: resolved.sudoPassword,
        requireSudo: true
    });
    const backupLogLines = String(backupLogOutput || '').split('\n').map(line => line.trim()).filter(Boolean);
    let backupMessage = '';
    if (backupResultRaw === 'success') {
        backupMessage = 'Último backup completado correctamente';
    } else if (backupResultRaw) {
        backupMessage = `Result=${backupResultRaw} exit=${backupExitStatus || 'n/a'}`;
    } else {
        backupMessage = 'Sin ejecución registrada';
    }
    if (backupLogLines.length) {
        const lastInteresting = [...backupLogLines].reverse().find(line => !line.includes('backup-start') && !line.includes('backup-end'));
        if (lastInteresting && backupResultRaw !== 'success') {
            backupMessage = lastInteresting;
        }
    }

    const alerts = [];
    if (!containerRunning) {
        alerts.push({ level: 'critical', code: 'container_down', message: 'Contenedor sftp-etl caído' });
    }
    [volumes.etlXlsx, volumes.etlWorkspace].forEach(volume => {
        if (volume && volume.usePercent >= 90) {
            alerts.push({
                level: 'warning',
                code: 'low_disk_space',
                message: `Sin espacio en ${volume.target} (${volume.usePercent.toFixed(0)}%)`
            });
        }
    });
    if (!lastBackupAt) {
        alerts.push({ level: 'warning', code: 'backup_missing', message: 'Sin respaldo reciente registrado' });
    } else {
        const backupAgeMs = Date.now() - new Date(lastBackupAt).getTime();
        if (Number.isFinite(backupAgeMs) && backupAgeMs > (26 * 60 * 60 * 1000)) {
            alerts.push({ level: 'warning', code: 'backup_stale', message: 'Backup vencido (>26h sin respaldo)' });
        }
    }

    return {
        vmName,
        host: resolved.host,
        container: {
            name: containerName,
            id: containerId,
            status: containerStatus,
            running: containerRunning,
            ports: containerPorts,
            cpuPercent,
            memUsage
        },
        backup: {
            lastBackupAt,
            nextBackupAt,
            result: backupResultRaw || 'unknown',
            message: backupMessage
        },
        usage: {
            volumes,
            branches: {
                canBytes,
                casBytes,
                totalBytes: canBytes + casBytes
            }
        },
        uploads,
        recentFiles,
        alerts
    };
}

async function runSftpEtlBackupNow() {
    const vmName = 'debian12-etl-volumes01';
    const resolved = await resolveVmSshCredentials(vmName, {});
    const output = await runSshCommand({
        host: resolved.host,
        user: resolved.user,
        password: resolved.password,
        command: `systemctl start sftp-etl-backup.service && systemctl show sftp-etl-backup.service -p ActiveState -p Result -p ExecMainStatus -p ExecMainExitTimestamp`,
        sudoPassword: resolved.sudoPassword,
        requireSudo: true,
        timeoutMs: 180000
    });
    const fields = {};
    String(output || '')
        .split('\n')
        .map(line => line.trim())
        .filter(Boolean)
        .forEach(line => {
            const idx = line.indexOf('=');
            if (idx < 0) return;
            const key = line.slice(0, idx).trim();
            const value = line.slice(idx + 1).trim();
            fields[key] = value;
        });
    return {
        vmName,
        host: resolved.host,
        activeState: fields.ActiveState || '',
        result: fields.Result || '',
        exitStatus: fields.ExecMainStatus || '',
        exitTimestamp: fields.ExecMainExitTimestamp || '',
        output: truncateOutput(output, 600)
    };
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
const WG_INVITES_FILE = path.join(WG_DATA_DIR, 'wireguard-invites.json');
const WG_INVITE_DEFAULT_TTL_HOURS = 24;
const WG_INVITE_MAX_TTL_HOURS = 168;
const WG_INVITE_DEFAULT_MAX_DOWNLOADS = 1;
const WG_INVITE_MAX_DOWNLOADS = 10;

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

function ensureWireGuardInvitesFile() {
    if (!fs.existsSync(WG_DATA_DIR)) {
        fs.mkdirSync(WG_DATA_DIR, { recursive: true });
    }
    if (!fs.existsSync(WG_INVITES_FILE)) {
        fs.writeFileSync(WG_INVITES_FILE, JSON.stringify({ invites: [] }, null, 2));
    }
}

function readWireGuardInvitesState() {
    ensureWireGuardInvitesFile();
    try {
        const raw = fs.readFileSync(WG_INVITES_FILE, 'utf8');
        const parsed = JSON.parse(raw);
        if (!Array.isArray(parsed.invites)) {
            parsed.invites = [];
        }
        return parsed;
    } catch (error) {
        console.error('[WireGuard] Error leyendo invitaciones:', error.message);
        return { invites: [] };
    }
}

function writeWireGuardInvitesState(state) {
    ensureWireGuardInvitesFile();
    fs.writeFileSync(WG_INVITES_FILE, JSON.stringify(state, null, 2));
}

function normalizeInt(value, fallback, minValue, maxValue) {
    const parsed = parseInt(value, 10);
    if (Number.isNaN(parsed)) {
        return fallback;
    }
    return Math.max(minValue, Math.min(maxValue, parsed));
}

function sanitizeInviteToken(value) {
    const token = String(value || '').trim().toLowerCase();
    if (!/^[a-f0-9]{24,96}$/.test(token)) {
        return '';
    }
    return token;
}

function evaluateWireGuardInvite(invite) {
    if (!invite || !invite.token) {
        return { valid: false, reason: 'not_found', message: 'Invitación no encontrada' };
    }
    const now = Date.now();
    if (invite.revoked) {
        return { valid: false, reason: 'revoked', message: 'Esta invitación fue revocada' };
    }
    if (!invite.expiresAt || now >= Number(invite.expiresAt)) {
        return { valid: false, reason: 'expired', message: 'Esta invitación expiró' };
    }
    const maxDownloads = normalizeInt(invite.maxDownloads, WG_INVITE_DEFAULT_MAX_DOWNLOADS, 1, WG_INVITE_MAX_DOWNLOADS);
    const downloadCount = normalizeInt(invite.downloadCount, 0, 0, 1000000);
    if (downloadCount >= maxDownloads) {
        return { valid: false, reason: 'used', message: 'Esta invitación ya fue utilizada' };
    }
    return { valid: true, reason: 'ok', message: '' };
}

function cleanupWireGuardInvites(state) {
    if (!state || !Array.isArray(state.invites)) {
        return { invites: [] };
    }
    const cutoffMs = Date.now() - (30 * 24 * 60 * 60 * 1000);
    const before = state.invites.length;
    state.invites = state.invites.filter(invite => {
        if (!invite || !invite.token) return false;
        const createdAtMs = Date.parse(invite.createdAt || '') || 0;
        const expiresAtMs = Number(invite.expiresAt || 0);
        const referenceTs = Math.max(createdAtMs, expiresAtMs);
        return referenceTs >= cutoffMs;
    });
    return { changed: state.invites.length !== before, state };
}

function getInviteByToken(token) {
    const cleanToken = sanitizeInviteToken(token);
    if (!cleanToken) return { invite: null, state: null };
    const state = readWireGuardInvitesState();
    const cleanup = cleanupWireGuardInvites(state);
    if (cleanup.changed) {
        writeWireGuardInvitesState(cleanup.state);
    }
    const invite = (cleanup.state.invites || []).find(item => item.token === cleanToken) || null;
    return { invite, state: cleanup.state };
}

function mapWireGuardInvite(invite, req) {
    if (!invite) return null;
    const origin = getRequestOrigin(req);
    const maxDownloads = normalizeInt(invite.maxDownloads, WG_INVITE_DEFAULT_MAX_DOWNLOADS, 1, WG_INVITE_MAX_DOWNLOADS);
    const downloadCount = normalizeInt(invite.downloadCount, 0, 0, 1000000);
    const remainingDownloads = Math.max(0, maxDownloads - downloadCount);
    return {
        token: invite.token,
        interfaceName: invite.interfaceName,
        peerName: invite.peerName,
        peerPublicKey: invite.peerPublicKey,
        createdAt: invite.createdAt,
        expiresAt: invite.expiresAt,
        ttlHours: invite.ttlHours,
        maxDownloads,
        downloadCount,
        remainingDownloads,
        serverEndpoint: invite.serverEndpoint || '',
        allowedIPs: invite.allowedIPs || '0.0.0.0/0',
        status: evaluateWireGuardInvite(invite),
        invitePath: `/wireguard/invite/${invite.token}`,
        configPath: `/wireguard/invite/${invite.token}/config`,
        inviteUrl: `${origin}/wireguard/invite/${invite.token}`,
        configUrl: `${origin}/wireguard/invite/${invite.token}/config`
    };
}

async function createWireGuardInvite(interfaceName, payload = {}, req = null) {
    const ifaceName = sanitizeInterfaceName(interfaceName);
    if (!ifaceName) {
        return { success: false, error: 'Nombre de interfaz inválido' };
    }
    const peerPublicKey = String(payload.peerPublicKey || payload.publicKey || '').trim();
    if (!peerPublicKey) {
        return { success: false, error: 'Debe seleccionar un peer válido' };
    }
    const iface = await getWireGuardInterfaceInfo(ifaceName);
    if (!iface) {
        return { success: false, error: 'Interfaz no encontrada' };
    }
    const peer = (iface.peers || []).find(item => item.publicKey === peerPublicKey);
    if (!peer) {
        return { success: false, error: 'Peer no encontrado en la interfaz seleccionada' };
    }
    const ttlHours = normalizeInt(payload.ttlHours, WG_INVITE_DEFAULT_TTL_HOURS, 1, WG_INVITE_MAX_TTL_HOURS);
    const maxDownloads = normalizeInt(payload.maxDownloads, WG_INVITE_DEFAULT_MAX_DOWNLOADS, 1, WG_INVITE_MAX_DOWNLOADS);
    const resolvedInviteEndpoint = resolveWireGuardServerEndpoint(
        req,
        String(payload.serverEndpoint || iface.serverEndpoint || '').trim(),
        iface.listenPort
    );
    const defaultAllowedIps = String(iface.networkCidr || '10.8.0.0/24').trim() || '10.8.0.0/24';
    const invite = {
        token: crypto.randomBytes(24).toString('hex'),
        interfaceName: ifaceName,
        peerPublicKey,
        peerName: peer.name || peerPublicKey.substring(0, 12),
        createdAt: new Date().toISOString(),
        expiresAt: Date.now() + (ttlHours * 60 * 60 * 1000),
        ttlHours,
        maxDownloads,
        downloadCount: 0,
        createdBy: getAuthSession(req)?.user || 'system',
        serverEndpoint: resolvedInviteEndpoint,
        allowedIPs: String(payload.allowedIPs || defaultAllowedIps).trim() || defaultAllowedIps
    };
    const state = readWireGuardInvitesState();
    const cleanup = cleanupWireGuardInvites(state);
    const activeSamePeer = (cleanup.state.invites || []).filter(item => {
        if (!item || item.interfaceName !== ifaceName || item.peerPublicKey !== peerPublicKey) return false;
        return evaluateWireGuardInvite(item).valid;
    });
    activeSamePeer.forEach(item => {
        item.revoked = true;
        item.revokedAt = new Date().toISOString();
        item.revokedReason = 'replaced_by_new_invite';
    });
    cleanup.state.invites.push(invite);
    writeWireGuardInvitesState(cleanup.state);
    return {
        success: true,
        invite: mapWireGuardInvite(invite, req)
    };
}

function markInviteDownload(token) {
    const cleanToken = sanitizeInviteToken(token);
    if (!cleanToken) return null;
    const state = readWireGuardInvitesState();
    const idx = (state.invites || []).findIndex(item => item.token === cleanToken);
    if (idx < 0) return null;
    const invite = state.invites[idx];
    invite.downloadCount = normalizeInt(invite.downloadCount, 0, 0, 1000000) + 1;
    const maxDownloads = normalizeInt(invite.maxDownloads, WG_INVITE_DEFAULT_MAX_DOWNLOADS, 1, WG_INVITE_MAX_DOWNLOADS);
    if (invite.downloadCount >= maxDownloads) {
        invite.usedAt = new Date().toISOString();
    }
    state.invites[idx] = invite;
    writeWireGuardInvitesState(state);
    return invite;
}

function renderWireGuardInvitePage(invite, req) {
    const mapped = mapWireGuardInvite(invite, req);
    const status = evaluateWireGuardInvite(invite);
    const statusColor = status.valid ? '#1d9a55' : '#c92a2a';
    const statusText = status.valid
        ? 'Invitación activa'
        : (status.reason === 'used' ? 'Invitación utilizada' : status.message);
    const expiresLabel = invite?.expiresAt ? new Date(invite.expiresAt).toLocaleString('es-CL') : 'N/A';
    const downloadsLabel = mapped ? `${mapped.downloadCount}/${mapped.maxDownloads}` : 'N/A';
    const downloadButton = status.valid
        ? `<a class="btn btn-primary" href="${escapeHtml(mapped.configPath)}">Paso 1: Descargar archivo .conf</a>`
        : '<button class="btn" disabled>Invitación no disponible</button>';
    return `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>WireGuard Access - Cloud Fitschile</title>
  <style>
    :root { color-scheme: light; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: "Segoe UI", system-ui, sans-serif; background: #f2f5fa; color: #0f172a; }
    .wrap { max-width: 860px; margin: 24px auto; padding: 0 16px; }
    .card { background: #fff; border: 1px solid #dfe5ef; border-radius: 14px; padding: 20px; box-shadow: 0 10px 30px rgba(15, 23, 42, 0.06); }
    h1 { margin: 0 0 8px; font-size: 1.5rem; }
    .sub { margin: 0 0 16px; color: #475569; }
    .status { display: inline-flex; align-items: center; gap: 8px; padding: 6px 10px; border-radius: 999px; font-weight: 600; font-size: 12px; background: rgba(29,154,85,.12); color: ${statusColor}; border: 1px solid rgba(29,154,85,.25); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin: 18px 0; }
    .item { border: 1px solid #e2e8f0; border-radius: 10px; padding: 10px; background: #fafcff; }
    .item .k { font-size: 12px; color: #64748b; display: block; margin-bottom: 4px; }
    .item .v { font-size: 14px; font-weight: 600; word-break: break-word; }
    .actions { display: flex; flex-wrap: wrap; gap: 10px; margin: 16px 0; }
    .btn { display: inline-flex; align-items: center; justify-content: center; border: 1px solid #cbd5e1; border-radius: 10px; padding: 10px 14px; text-decoration: none; color: #0f172a; background: #fff; font-weight: 600; }
    .btn-primary { background: #0f172a; color: #fff; border-color: #0f172a; }
    h2 { margin-top: 18px; font-size: 1.05rem; }
    ul { margin: 10px 0 0 20px; color: #334155; }
    li { margin: 6px 0; }
    code { background: #eef2ff; color: #1e293b; padding: 1px 6px; border-radius: 6px; }
    .steps { margin-top: 12px; display: grid; gap: 10px; }
    .step { border: 1px solid #e2e8f0; border-radius: 10px; background: #fbfdff; padding: 12px; }
    .step h3 { margin: 0 0 6px; font-size: 14px; }
    .step p { margin: 0; font-size: 13px; color: #475569; line-height: 1.45; }
    .warn { margin-top: 12px; border-radius: 10px; border: 1px solid #f3d6a8; background: #fff8ec; color: #92400e; padding: 10px 12px; font-size: 13px; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>Acceso WireGuard</h1>
      <p class="sub">Cloud Fitschile · Provisionamiento temporal de cliente</p>
      <span class="status">${escapeHtml(statusText)}</span>
      <div class="grid">
        <div class="item"><span class="k">Interfaz</span><span class="v">${escapeHtml(invite?.interfaceName || 'N/A')}</span></div>
        <div class="item"><span class="k">Dispositivo</span><span class="v">${escapeHtml(invite?.peerName || 'N/A')}</span></div>
        <div class="item"><span class="k">Expira</span><span class="v">${escapeHtml(expiresLabel)}</span></div>
        <div class="item"><span class="k">Descargas</span><span class="v">${escapeHtml(downloadsLabel)}</span></div>
      </div>
      <div class="actions">${downloadButton}</div>
      <div class="steps">
        <div class="step">
          <h3>Paso 2: Instalar WireGuard</h3>
          <p>Instala la aplicación WireGuard en tu equipo o teléfono.</p>
        </div>
        <div class="step">
          <h3>Paso 3: Importar configuración</h3>
          <p>Abre WireGuard y selecciona <strong>Importar túnel desde archivo</strong>, luego elige el archivo <code>.conf</code> descargado.</p>
        </div>
        <div class="step">
          <h3>Paso 4: Conectar</h3>
          <p>Activa el túnel en WireGuard. Si quedó correctamente, verás tráfico RX/TX en la app.</p>
        </div>
      </div>
      <div class="warn">No compartas este enlace ni el archivo <code>.conf</code>. Es de uso personal y temporal.</div>
      <h2>Instalar cliente WireGuard</h2>
      <ul>
        <li>Windows: <a href="https://download.wireguard.com/windows-client/wireguard-installer.exe" target="_blank" rel="noopener">wireguard-installer.exe</a></li>
        <li>macOS / iOS: <a href="https://apps.apple.com/app/wireguard/id1451685025" target="_blank" rel="noopener">App Store</a></li>
        <li>Linux (Debian/Ubuntu): <code>sudo apt install wireguard</code></li>
      </ul>
    </div>
  </div>
</body>
</html>`;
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

async function resolveDebianBaseImagePaths() {
    const found = [];
    for (const candidate of VM_CREATE_DEFAULT_IMAGE_CANDIDATES) {
        if (!candidate || !isSafePath(candidate)) continue;
        try {
            const output = await execVmHostCommand(`test -f '${escapeSingleQuotes(candidate)}' && echo "ok" || echo "no"`);
            if (output.trim() === 'ok') {
                found.push(candidate);
            }
        } catch (error) {
            // continuar con siguiente candidato
        }
    }
    return found;
}

function shouldRetryWithNextBaseImage(error) {
    const message = String(error?.message || '').toLowerCase();
    return (
        message.includes('failed to get shared "write" lock')
        || message.includes('is another process using the image')
        || message.includes('process exited while connecting to monitor')
    );
}

function toCloudInitSafeLine(value) {
    return String(value || '').replace(/\r?\n/g, ' ').trim();
}

async function createVmCloudInitFiles(vmName, sshCredentials) {
    const cleanVmName = String(vmName || '').trim();
    const cleanUser = toCloudInitSafeLine(sshCredentials?.user || '');
    const cleanPassword = toCloudInitSafeLine(sshCredentials?.password || '');
    if (!cleanVmName || !cleanUser || !cleanPassword) {
        throw new Error('No se pudo generar cloud-init: faltan datos SSH');
    }
    const baseDir = '/tmp/vm-monitor-cloud-init';
    await execCommand(`mkdir -p '${escapeSingleQuotes(baseDir)}'`);
    const suffix = `${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
    const userDataPath = path.join(baseDir, `${cleanVmName}-${suffix}-user-data.yaml`);
    const metaDataPath = path.join(baseDir, `${cleanVmName}-${suffix}-meta-data.yaml`);
    const networkConfigPath = path.join(baseDir, `${cleanVmName}-${suffix}-network-config.yaml`);

    const userData = [
        '#cloud-config',
        `hostname: ${cleanVmName}`,
        'manage_etc_hosts: true',
        'users:',
        '  - default',
        `  - name: ${cleanUser}`,
        '    gecos: VM Monitor',
        '    groups: [sudo, adm]',
        '    sudo: ALL=(ALL) NOPASSWD:ALL',
        '    shell: /bin/bash',
        '    lock_passwd: false',
        'ssh_pwauth: true',
        'disable_root: false',
        'chpasswd:',
        '  expire: false',
        '  list: |',
        `    ${cleanUser}:${cleanPassword}`,
        ''
    ].join('\n');

    const metaData = [
        `instance-id: ${cleanVmName}-${suffix}`,
        `local-hostname: ${cleanVmName}`,
        ''
    ].join('\n');

    const networkConfig = [
        'version: 2',
        'ethernets:',
        '  all-en:',
        '    match:',
        '      name: "en*"',
        '    dhcp4: true',
        '    dhcp6: false',
        '  all-eth:',
        '    match:',
        '      name: "eth*"',
        '    dhcp4: true',
        '    dhcp6: false',
        ''
    ].join('\n');

    fs.writeFileSync(userDataPath, userData, 'utf8');
    fs.writeFileSync(metaDataPath, metaData, 'utf8');
    fs.writeFileSync(networkConfigPath, networkConfig, 'utf8');

    return { userDataPath, metaDataPath, networkConfigPath };
}

function cleanupVmCloudInitFiles(files = {}) {
    const values = [files.userDataPath, files.metaDataPath, files.networkConfigPath]
        .map(item => String(item || '').trim())
        .filter(Boolean);
    values.forEach(filePath => {
        try {
            if (isSafePath(filePath) && fs.existsSync(filePath)) {
                fs.unlinkSync(filePath);
            }
        } catch (error) {
            // noop
        }
    });
}

async function resolveVmDiskDir(payload = {}) {
    if (VM_CREATE_DISK_DIR) return VM_CREATE_DISK_DIR;
    for (const candidateDir of VM_CREATE_DISK_DIR_CANDIDATES) {
        if (!candidateDir || !isSafePath(candidateDir)) continue;
        try {
            const output = await execVmHostCommand(`test -d '${escapeSingleQuotes(candidateDir)}' && echo "ok" || echo "no"`);
            if (output.trim() === 'ok') {
                return candidateDir;
            }
        } catch (error) {
            // continuar con siguiente candidato
        }
    }
    return '/var/lib/libvirt/images';
}

async function resolveCompatibleNasVolume(volumeName) {
    const cleanName = String(volumeName || '').trim();
    if (!isValidDockerVolumeName(cleanName)) {
        throw new Error('Volumen NAS inválido');
    }
    const volumes = await listNasVolumes();
    const selected = volumes.find(item => item.name === cleanName);
    if (!selected) {
        throw new Error(`El volumen NAS "${cleanName}" no existe`);
    }
    const basePath = String(selected.hostPath || selected.mountPoint || '').trim();
    if (!basePath || !isSafePath(basePath)) {
        throw new Error(`El volumen NAS "${cleanName}" no tiene una ruta válida`);
    }
    if (basePath.startsWith('/var/lib/docker/')) {
        throw new Error(`El volumen NAS "${cleanName}" no es apto para VMs (ruta interna Docker).`);
    }
    const diskDir = path.join(basePath, 'libvirt-images');
    if (!isSafePath(diskDir)) {
        throw new Error('Ruta objetivo para discos de VM inválida');
    }
    await execVmHostCommand(`mkdir -p '${escapeSingleQuotes(diskDir)}'`);
    return {
        volume: selected,
        basePath,
        diskDir
    };
}

function buildNasVirtiofsTag(volumeName) {
    const clean = String(volumeName || '')
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9._-]/g, '-')
        .replace(/-+/g, '-')
        .replace(/^-|-$/g, '');
    const suffix = clean || 'shared';
    return `nas-${suffix}`.slice(0, 63);
}

function escapeXml(value) {
    return String(value || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&apos;');
}

async function attachNasVolumeToVm(vmName, resolvedNasVolume) {
    const cleanVmName = String(vmName || '').trim();
    const hostPath = String(resolvedNasVolume?.basePath || '').trim();
    if (!isValidVmName(cleanVmName)) {
        throw new Error('Nombre de VM inválido');
    }
    if (!hostPath || !isSafePath(hostPath)) {
        throw new Error('Ruta NAS inválida para adjuntar');
    }
    const domainXml = await execCommand(`virsh dumpxml '${escapeSingleQuotes(cleanVmName)}'`);
    const hasSharedMemoryBacking = /<memoryBacking>[\s\S]*<access\s+mode=['"]shared['"][\s\S]*<\/memoryBacking>/i.test(String(domainXml || ''));
    if (!hasSharedMemoryBacking) {
        throw new Error('La VM no tiene memoria compartida (memfd/shared) requerida por virtiofs. Recréala con el flujo nuevo o ajusta su XML.');
    }
    const tag = buildNasVirtiofsTag(resolvedNasVolume?.volume?.name || 'shared');
    const mountHint = `/mnt/nas/${String(resolvedNasVolume?.volume?.name || 'shared').toLowerCase()}`;
    const xml = [
        "<filesystem type='mount' accessmode='passthrough'>",
        "  <driver type='virtiofs'/>",
        `  <source dir='${escapeXml(hostPath)}'/>`,
        `  <target dir='${escapeXml(tag)}'/>`,
        '</filesystem>'
    ].join('\n');
    const xmlB64 = Buffer.from(xml, 'utf8').toString('base64');
    const attachCmd = [
        "tmp_xml=$(mktemp /tmp/vmnas.XXXXXX.xml)",
        `printf '%s' '${xmlB64}' | base64 -d > \"$tmp_xml\"`,
        `(virsh detach-device '${escapeSingleQuotes(cleanVmName)}' \"$tmp_xml\" --config >/dev/null 2>&1 || true)`,
        `(virsh detach-device '${escapeSingleQuotes(cleanVmName)}' \"$tmp_xml\" --live >/dev/null 2>&1 || true)`,
        `virsh attach-device '${escapeSingleQuotes(cleanVmName)}' \"$tmp_xml\" --config`,
        `(virsh attach-device '${escapeSingleQuotes(cleanVmName)}' \"$tmp_xml\" --live >/dev/null 2>&1 || true)`,
        'rm -f "$tmp_xml"'
    ].join(' && ');
    // Use the same libvirt context configured for the service (LIBVIRT_DEFAULT_URI).
    // Running `virsh` directly on the remote host may hit a different URI/session.
    await execCommand(attachCmd);
    return { tag, mountHint };
}

async function assignNasVolumeToExistingVm(vmName, volumeName, options = {}) {
    const cleanVmName = String(vmName || '').trim();
    if (!isValidVmName(cleanVmName)) {
        throw new Error('Nombre de VM inválido');
    }
    const vmList = await getVMList();
    if (!vmList.some(item => item && item.name === cleanVmName)) {
        throw new Error(`La VM "${cleanVmName}" no existe`);
    }
    const resolved = await resolveCompatibleNasVolume(volumeName);
    const attached = await attachNasVolumeToVm(cleanVmName, resolved);
    const previousList = getVmNasAssignments(cleanVmName);
    const previous = previousList.find(item => String(item?.volumeName || '') === String(resolved.volume.name || '').trim()) || {};
    const assignment = {
        ...previous,
        volumeName: resolved.volume.name,
        hostPath: resolved.basePath,
        virtiofsTag: attached.tag,
        mountHint: attached.mountHint,
        diskDir: resolved.diskDir,
        createdAt: previous.createdAt || new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        mountStatus: previous.mountStatus || 'pending',
        mountError: '',
        mountWarning: '',
        mountCheckedAt: ''
    };
    upsertVmNasAssignment(cleanVmName, assignment);
    const shouldMountNow = options.mountNow !== false;
    if (!shouldMountNow) {
        return assignment;
    }
    const mounted = await ensureNasVolumeMountedInVm(cleanVmName, assignment, options.sshHint || {});
    return mounted.assignment || assignment;
}

async function ensureNasVolumeMountedInVm(vmName, assignmentInput = {}, sshHint = {}) {
    const cleanVmName = String(vmName || '').trim();
    const assignment = assignmentInput && typeof assignmentInput === 'object'
        ? { ...assignmentInput }
        : {};
    if (!isValidVmName(cleanVmName)) {
        throw new Error('Nombre de VM inválido');
    }
    let virtiofsTag = String(assignment.virtiofsTag || '').trim();
    let mountHint = String(assignment.mountHint || '').trim();
    let attachErrorMessage = '';
    // Reforzar attach live/config antes de montar, por si la VM no tenía
    // el filesystem virtiofs disponible en caliente.
    try {
        const resolvedNas = await resolveCompatibleNasVolume(assignment.volumeName || '');
        const attached = await attachNasVolumeToVm(cleanVmName, resolvedNas);
        assignment.hostPath = resolvedNas.basePath;
        assignment.virtiofsTag = attached.tag || assignment.virtiofsTag;
        assignment.mountHint = attached.mountHint || assignment.mountHint;
        virtiofsTag = String(assignment.virtiofsTag || '').trim();
        mountHint = String(assignment.mountHint || '').trim();
        assignment.updatedAt = new Date().toISOString();
        upsertVmNasAssignment(cleanVmName, assignment);
    } catch (error) {
        attachErrorMessage = String(error?.message || '').trim();
    }

    if (!virtiofsTag || !mountHint || !isSafePath(mountHint)) {
        assignment.mountStatus = 'pending';
        assignment.mountError = 'Faltan datos de montaje NAS (tag/ruta).';
        assignment.mountWarning = '';
        assignment.mountCheckedAt = new Date().toISOString();
        upsertVmNasAssignment(cleanVmName, assignment);
        return { mounted: false, assignment, warning: assignment.mountError };
    }

    let resolved;
    try {
        const preferredLanIp = await resolveVmIp(cleanVmName, null);
        const requestData = { ...(sshHint || {}) };
        if (!requestData.ip && preferredLanIp && isValidIPv4(preferredLanIp)) {
            requestData.ip = preferredLanIp;
        }
        resolved = await resolveVmSshCredentials(cleanVmName, requestData);
    } catch (error) {
        assignment.mountStatus = 'pending';
        assignment.mountError = `No se pudo resolver SSH para montar NAS: ${error.message}`;
        assignment.mountWarning = '';
        assignment.mountCheckedAt = new Date().toISOString();
        upsertVmNasAssignment(cleanVmName, assignment);
        return { mounted: false, assignment, warning: assignment.mountError };
    }

    const fstabLine = `${virtiofsTag} ${mountHint} virtiofs defaults,_netdev,nofail 0 0`;
    const preferredLinkUsers = Array.from(new Set(
        [String(resolved?.user || '').trim(), 'vmadmin'].filter(Boolean)
    ));
    const preferredLinkUsersB64 = Buffer.from(JSON.stringify(preferredLinkUsers), 'utf8').toString('base64');
    const script = [
        'set -e',
        `TAG='${escapeSingleQuotes(virtiofsTag)}'`,
        `MOUNT='${escapeSingleQuotes(mountHint)}'`,
        `FSTAB_LINE='${escapeSingleQuotes(fstabLine)}'`,
        `USERS_B64='${escapeSingleQuotes(preferredLinkUsersB64)}'`,
        'sudo modprobe virtiofs >/dev/null 2>&1 || true',
        'sudo mkdir -p /mnt/nas >/dev/null 2>&1 || (sudo umount -l /mnt/nas >/dev/null 2>&1 || true; sudo rm -rf /mnt/nas >/dev/null 2>&1 || true; sudo mkdir -p /mnt/nas)',
        'sudo umount -l "$MOUNT" >/dev/null 2>&1 || true',
        'sudo rm -rf "$MOUNT" >/dev/null 2>&1 || true',
        'sudo mkdir -p "$MOUNT"',
        'sudo sed -i "\\|[[:space:]]$MOUNT[[:space:]]\\+virtiofs|d" /etc/fstab',
        'printf \'%s\\n\' "$FSTAB_LINE" | sudo tee -a /etc/fstab >/dev/null',
        'ok=0',
        'last_err=""',
        'for i in 1 2 3 4 5 6 7 8 9 10; do',
        '  if mountpoint -q "$MOUNT"; then ok=1; break; fi',
        '  out=$(sudo mount -t virtiofs "$TAG" "$MOUNT" 2>&1) && ok=1 && break || last_err="$out"',
        '  sleep 2',
        'done',
        'if mountpoint -q "$MOUNT"; then ok=1; fi',
        'if [ "$ok" = "1" ]; then',
        '  echo "__VM_MONITOR_NAS_MOUNT_OK__"',
        '  users_json=$(printf "%s" "$USERS_B64" | base64 -d 2>/dev/null || echo "[]")',
        "  users=$(printf '%s' \"$users_json\" | tr -d '[]\"' | tr ',' ' ' || true)",
        '  link_warn=""',
        '  for U in $users; do',
        '    U=$(printf "%s" "$U" | xargs || true)',
        '    [ -z "$U" ] && continue',
        '    H=$(getent passwd "$U" | cut -d: -f6 || true)',
        '    [ -z "$H" ] && continue',
        '    L="$H/nas"',
        '    if [ -L "$L" ]; then',
        '      T=$(readlink "$L" 2>/dev/null || true)',
        '      if [ "$T" != "$MOUNT" ]; then ln -sfn "$MOUNT" "$L"; fi',
        '    elif [ -e "$L" ]; then',
        '      link_warn="${link_warn}${link_warn:+; }$L existe y no es enlace"',
        '    else',
        '      ln -s "$MOUNT" "$L"',
        '    fi',
        '    chown -h "$U:$U" "$L" >/dev/null 2>&1 || true',
        '  done',
        '  if [ -n "$link_warn" ]; then echo "__VM_MONITOR_NAS_LINK_WARN__:${link_warn}"; fi',
        'else',
        '  echo "__VM_MONITOR_NAS_MOUNT_FAIL__:${last_err}"',
        'fi'
    ].join('\n');
    const scriptB64 = Buffer.from(script, 'utf8').toString('base64');
    const remoteCommand = `bash -lc "printf '%s' '${escapeSingleQuotes(scriptB64)}' | base64 -d | bash"`;

    try {
        const output = await runSshCommand({
            host: resolved.host,
            user: resolved.user,
            password: resolved.password,
            sudoPassword: resolved.sudoPassword,
            requireSudo: false,
            command: remoteCommand,
            timeoutMs: 90000
        });
        const mounted = String(output || '').includes('__VM_MONITOR_NAS_MOUNT_OK__');
        const outputText = String(output || '');
        let mountErrorDetail = '';
        let linkWarning = '';
        if (!mounted) {
            const marker = '__VM_MONITOR_NAS_MOUNT_FAIL__:';
            const idx = outputText.indexOf(marker);
            if (idx >= 0) {
                mountErrorDetail = outputText.slice(idx + marker.length).trim();
            }
        } else {
            const warnMarker = '__VM_MONITOR_NAS_LINK_WARN__:';
            const warnIdx = outputText.indexOf(warnMarker);
            if (warnIdx >= 0) {
                const warnLine = outputText
                    .slice(warnIdx + warnMarker.length)
                    .split('\n')[0];
                linkWarning = String(warnLine || '').trim();
            }
        }
        assignment.mountStatus = mounted ? 'mounted' : 'error';
        const fullError = [attachErrorMessage, mountErrorDetail || 'No se pudo montar virtiofs dentro de la VM']
            .filter(Boolean)
            .join(' | ');
        assignment.mountError = mounted
            ? ''
            : fullError;
        assignment.mountWarning = mounted ? linkWarning : '';
        assignment.mountCheckedAt = new Date().toISOString();
        upsertVmNasAssignment(cleanVmName, assignment);
        return {
            mounted,
            assignment,
            warning: mounted ? (assignment.mountWarning || '') : assignment.mountError
        };
    } catch (error) {
        assignment.mountStatus = 'error';
        assignment.mountError = `Error montando NAS en VM: ${error.message}`;
        assignment.mountWarning = '';
        assignment.mountCheckedAt = new Date().toISOString();
        upsertVmNasAssignment(cleanVmName, assignment);
        return { mounted: false, assignment, warning: assignment.mountError };
    }
}

async function cleanupCreatedVmArtifacts(vmName, diskPath) {
    if (!isValidVmName(vmName)) return;
    try {
        await execCommand(`virsh destroy ${vmName} 2>/dev/null || true`);
    } catch (error) {
        // noop
    }
    try {
        await execCommand(`virsh undefine ${vmName} --nvram 2>/dev/null || virsh undefine ${vmName} 2>/dev/null || true`);
    } catch (error) {
        // noop
    }
    if (diskPath && isSafePath(diskPath)) {
        try {
            await execVmHostCommand(`rm -f '${escapeSingleQuotes(diskPath)}' 2>/dev/null || true`);
        } catch (error) {
            // noop
        }
    }
}

async function getVmDefaultNetworkIp(vmName) {
    const interfaces = await getVMInterfaces(vmName);
    const iface = (interfaces || []).find(item => item && item.source === 'default');
    const mac = String(iface?.mac || '').trim().toLowerCase();
    if (!mac) return '';
    try {
        const leasesOutput = await execCommand('virsh net-dhcp-leases default 2>/dev/null');
        const line = String(leasesOutput || '')
            .split('\n')
            .find(row => row.toLowerCase().includes(mac));
        if (!line) return '';
        const cidrMatch = line.match(/(\d{1,3}(?:\.\d{1,3}){3})\/\d{1,2}/);
        const ip = cidrMatch ? cidrMatch[1] : '';
        return isValidIPv4(ip) ? ip : '';
    } catch (error) {
        return '';
    }
}

async function waitForVmLanIp(vmName, timeoutMs = VM_CREATE_WAIT_LAN_IP_TIMEOUT_MS, options = {}) {
    const onTick = typeof options?.onTick === 'function' ? options.onTick : null;
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
        if (onTick) {
            try {
                onTick({
                    elapsedMs: Date.now() - start,
                    timeoutMs
                });
            } catch (error) {
                // Ignorar errores del callback de progreso
            }
        }
        const vmInfo = await getVMInfo(vmName);
        if (vmInfo?.ip && isValidIPv4(vmInfo.ip)) {
            return vmInfo.ip;
        }
        const ips = await getVMIPs(vmName);
        const ipFromDomIfAddr = (ips || [])
            .map(item => String(item?.ip || '').trim())
            .find(ip => isValidIPv4(ip));
        if (ipFromDomIfAddr) {
            return ipFromDomIfAddr;
        }
        const ipFromDhcpLease = await getVmDefaultNetworkIp(vmName);
        if (ipFromDhcpLease) {
            return ipFromDhcpLease;
        }
        await new Promise(resolve => setTimeout(resolve, 3500));
    }
    return '';
}

async function waitForVmSshReady({ vmHostIp, sshCredentials, timeoutMs = 120000, options = {} }) {
    const host = String(vmHostIp || '').trim();
    if (!isValidIPv4(host)) return false;
    if (!sshCredentials?.user || !sshCredentials?.password) return false;
    const onTick = typeof options?.onTick === 'function' ? options.onTick : null;
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
        if (onTick) {
            try {
                onTick({
                    elapsedMs: Date.now() - start,
                    timeoutMs
                });
            } catch (error) {
                // noop
            }
        }
        try {
            const output = await runSshCommand({
                host,
                user: sshCredentials.user,
                password: sshCredentials.password,
                sudoPassword: sshCredentials.sudoPassword || sshCredentials.password,
                command: 'echo vm_monitor_ssh_ready',
                timeoutMs: 12000
            });
            if (String(output || '').includes('vm_monitor_ssh_ready')) {
                return true;
            }
        } catch (error) {
            // seguir esperando
        }
        await new Promise(resolve => setTimeout(resolve, 4000));
    }
    return false;
}

function resolveWireGuardServerEndpointHost(selectedInterface, options = {}) {
    const preferLanHost = options?.preferLanHost !== false;
    const bootstrapHost = String(VM_MONITOR_WG_BOOTSTRAP_ENDPOINT_HOST || '').trim();
    const debianHostIp = String(DEFAULT_VM_SSH_CREDENTIALS?.['debian12-wg']?.ip || '').trim();
    const preferredLanIp = isValidIPv4(bootstrapHost)
        ? bootstrapHost
        : (isValidIPv4(debianHostIp) ? debianHostIp : '');

    const fromInterface = String(selectedInterface?.serverEndpoint || '').trim();
    let interfaceEndpointIp = '';
    if (fromInterface) {
        const hostPart = fromInterface.includes(':')
            ? fromInterface.split(':')[0].trim()
            : fromInterface;
        if (isValidIPv4(hostPart)) {
            interfaceEndpointIp = hostPart;
        }
    }

    if (preferLanHost && preferredLanIp) {
        return preferredLanIp;
    }
    if (interfaceEndpointIp) {
        return interfaceEndpointIp;
    }
    return preferredLanIp;
}

async function bootstrapVmWireGuardClient({ vmHostIp, sshCredentials, selectedInterface, assignment, peer }) {
    if (!vmHostIp || !isValidIPv4(vmHostIp)) {
        throw new Error('No se pudo resolver la IP LAN de la VM para bootstrap WireGuard');
    }
    if (!sshCredentials?.user || !sshCredentials?.password) {
        throw new Error('Se requieren credenciales SSH para configurar WireGuard automáticamente');
    }
    const clientPrivateKey = String(peer?.clientPrivateKey || '').trim();
    const clientAddress = resolveWireGuardHostIpFromAllowedIps(assignment?.wireguardAllowedIPs || []);
    const serverPublicKey = String(selectedInterface?.publicKey || '').trim();
    const endpointHost = resolveWireGuardServerEndpointHost(selectedInterface, { preferLanHost: true });
    const endpointPort = parseInt(selectedInterface?.listenPort, 10) || 51820;
    const allowedIps = String(selectedInterface?.networkCidr || '').trim() || '10.8.0.0/24';
    if (!clientPrivateKey || !clientAddress || !serverPublicKey || !endpointHost) {
        throw new Error('No se pudo construir configuración cliente WireGuard (faltan datos)');
    }

    const wgConfig = [
        '[Interface]',
        `PrivateKey = ${clientPrivateKey}`,
        `Address = ${clientAddress}/32`,
        '',
        '[Peer]',
        `PublicKey = ${serverPublicKey}`,
        `Endpoint = ${endpointHost}:${endpointPort}`,
        `AllowedIPs = ${allowedIps}`,
        'PersistentKeepalive = 25',
        ''
    ].join('\n');
    const wgConfigB64 = Buffer.from(wgConfig, 'utf8').toString('base64');
    const remoteCommand = [
        'set -e',
        'export DEBIAN_FRONTEND=noninteractive',
        'sudo apt-get update -y',
        'sudo apt-get install -y wireguard-tools || sudo apt-get install -y wireguard',
        'sudo install -d -m 700 /etc/wireguard',
        `printf '%s' '${wgConfigB64}' | base64 -d | sudo tee /etc/wireguard/wg-client.conf >/dev/null`,
        'sudo chmod 600 /etc/wireguard/wg-client.conf',
        'sudo systemctl enable --now wg-quick@wg-client',
        'sudo systemctl restart wg-quick@wg-client'
    ].join(' && ');
    await runSshCommand({
        host: vmHostIp,
        user: sshCredentials.user,
        password: sshCredentials.password,
        sudoPassword: sshCredentials.sudoPassword || sshCredentials.password,
        command: remoteCommand,
        timeoutMs: 240000
    });
}

async function waitForWireGuardPeerHandshake(interfaceName, peerPublicKey, timeoutMs = VM_CREATE_WAIT_WG_HANDSHAKE_TIMEOUT_MS, options = {}) {
    const cleanName = sanitizeInterfaceName(interfaceName);
    const cleanPeerKey = String(peerPublicKey || '').trim();
    const onTick = typeof options?.onTick === 'function' ? options.onTick : null;
    if (!cleanName || !cleanPeerKey) return false;
    const peerKeyEscaped = escapeSingleQuotes(cleanPeerKey);
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
        if (onTick) {
            try {
                onTick({
                    elapsedMs: Date.now() - start,
                    timeoutMs
                });
            } catch (error) {
                // Ignorar errores del callback de progreso
            }
        }
        try {
            const handshake = await execCommand(
                `sudo wg show ${cleanName} latest-handshakes 2>/dev/null | awk -v key='${peerKeyEscaped}' '$1==key {print $2; found=1} END {if (!found) print "0"}'`
            );
            const value = parseInt(String(handshake || '').trim(), 10) || 0;
            if (value > 0) {
                return true;
            }
        } catch (error) {
            // seguir esperando
        }
        await new Promise(resolve => setTimeout(resolve, 4000));
    }
    return false;
}

async function createDebianVm(payload = {}, options = {}) {
    const onProgress = typeof options?.onProgress === 'function' ? options.onProgress : null;
    const reportProgress = (percent, step, detail = '') => {
        if (!onProgress) return;
        try {
            onProgress({ percent, step, detail });
        } catch (error) {
            // Ignorar errores de callback de progreso para no romper creación
        }
    };
    reportProgress(3, 'Validando parámetros', 'Revisando nombre, recursos y red');
    const vmName = String(payload.name || payload.vmName || '').trim();
    if (!isValidVmName(vmName)) {
        throw new Error('Nombre de VM inválido. Usa letras, números, guiones, punto o guion bajo (2-63 caracteres)');
    }

    const vcpus = normalizeInt(payload.vcpus ?? payload.cpu ?? payload.vcpu, 2, 1, 32);
    const ramMB = normalizeInt(payload.ramMB ?? payload.memoryMB ?? payload.ram, 4096, 1024, 131072);
    const diskGB = normalizeInt(payload.diskGB ?? payload.disk ?? 40, 40, 20, 2048);
    const requestedWireGuardRaw = String(payload.wireguardNetwork || payload.wgNetwork || '').trim();
    const requestedWireGuard = sanitizeInterfaceName(requestedWireGuardRaw);
    const requestedNasVolume = String(payload.nasVolume || payload.storageVolume || '').trim();
    if (!requestedWireGuard || requestedWireGuard !== requestedWireGuardRaw) {
        throw new Error('Debe seleccionar una red WireGuard válida');
    }
    const requestedSshCredentials = normalizeCreateVmSshCredentials(payload);
    if (!requestedSshCredentials) {
        throw new Error('Debe ingresar credenciales SSH de la VM para habilitar WireGuard automáticamente');
    }

    reportProgress(8, 'Validando red WireGuard', requestedWireGuard || 'sin red');
    const interfaces = await getAllWireGuardInterfaces();
    const selectedInterface = (interfaces || []).find(item => item && item.name === requestedWireGuard);
    if (!selectedInterface) {
        throw new Error(`La red WireGuard "${requestedWireGuard}" no existe`);
    }

    reportProgress(12, 'Validando estado actual', 'Comprobando VMs existentes');
    const existingVms = await getVMList();
    if (existingVms.some(item => item && item.name === vmName)) {
        throw new Error(`Ya existe una VM llamada "${vmName}"`);
    }

    reportProgress(16, 'Validando host KVM', 'Comprobando herramientas');
    const hasVirtInstall = await execCommand('command -v virt-install >/dev/null 2>&1 && echo "ok" || echo "missing"');
    if (hasVirtInstall.trim() !== 'ok') {
        throw new Error('virt-install no está disponible en el host');
    }

    reportProgress(20, 'Resolviendo imagen base', 'Debian 12');
    const baseImageCandidates = await resolveDebianBaseImagePaths();
    if (!baseImageCandidates.length) {
        throw new Error('No se encontró imagen base Debian. Configura VM_MONITOR_DEBIAN_BASE_IMAGE o agrega una plantilla');
    }

    reportProgress(24, 'Preparando almacenamiento', 'Reservando disco del sistema');
    const vmDiskDir = await resolveVmDiskDir({});
    if (!isSafePath(vmDiskDir)) {
        throw new Error('Directorio de discos inválido');
    }
    const diskPath = path.join(vmDiskDir, `${vmName}.qcow2`);
    if (!isSafePath(diskPath)) {
        throw new Error('Ruta de disco inválida');
    }
    const diskExists = await execVmHostCommand(`test -e '${escapeSingleQuotes(diskPath)}' && echo "ok" || echo "no"`);
    if (diskExists.trim() === 'ok') {
        throw new Error(`Ya existe un disco para "${vmName}" en ${diskPath}`);
    }

    reportProgress(28, 'Preparando red libvirt', 'Verificando red default');
    const libvirtNetworks = await getVirtualNetworks();
    const defaultNetwork = (libvirtNetworks || []).find(netItem => netItem && netItem.name === 'default');
    if (!defaultNetwork) {
        throw new Error('No existe la red libvirt "default"');
    }
    if (String(defaultNetwork.state || '').toLowerCase() !== 'active') {
        await execCommand('virsh net-start default');
    }
    if (String(defaultNetwork.autostart || '').toLowerCase() !== 'yes') {
        await execCommand('virsh net-autostart default 2>/dev/null || true');
    }

    await execVmHostCommand(`mkdir -p '${escapeSingleQuotes(vmDiskDir)}'`);
    reportProgress(31, 'Generando cloud-init', 'Preparando red DHCP y credenciales');
    const cloudInitFiles = await createVmCloudInitFiles(vmName, requestedSshCredentials);
    reportProgress(34, 'Creando VM', 'Ejecutando virt-install');

    let vmCreated = false;
    let selectedBaseImage = '';
    let createdPeerPublicKey = '';
    let createdWireGuardInterface = '';
    const creationWarnings = [];
    try {
        let lastInstallError = null;
        for (let i = 0; i < baseImageCandidates.length; i += 1) {
            selectedBaseImage = baseImageCandidates[i];
            const imageName = path.basename(selectedBaseImage);
            reportProgress(34, 'Creando VM', `Ejecutando virt-install (${imageName})`);
            try {
                await execCommand(
                    `virt-install --name ${vmName} --memory ${ramMB} --vcpus ${vcpus} --memorybacking source.type=memfd,access.mode=shared --disk path='${escapeSingleQuotes(diskPath)}',size=${diskGB},format=qcow2,bus=virtio,backing_store='${escapeSingleQuotes(selectedBaseImage)}' --network network=default,model=virtio --os-variant generic --import --graphics none --noautoconsole --cloud-init user-data='${escapeSingleQuotes(cloudInitFiles.userDataPath)}',meta-data='${escapeSingleQuotes(cloudInitFiles.metaDataPath)}',network-config='${escapeSingleQuotes(cloudInitFiles.networkConfigPath)}',disable=on`,
                    180000
                );
                lastInstallError = null;
                break;
            } catch (installError) {
                lastInstallError = installError;
                const canRetry = shouldRetryWithNextBaseImage(installError) && i < (baseImageCandidates.length - 1);
                if (canRetry) {
                    reportProgress(34, 'Reintentando imagen base', `Falló ${imageName}, probando siguiente plantilla`);
                    try {
                        await cleanupCreatedVmArtifacts(vmName, diskPath);
                    } catch (cleanupError) {
                        // Ignorar para no bloquear siguiente intento
                    }
                    continue;
                }
                throw installError;
            }
        }
        if (lastInstallError) {
            throw lastInstallError;
        }
        vmCreated = true;

        reportProgress(48, 'Configurando VM', 'Activando autostart');
        await execCommand(`virsh autostart ${vmName}`);

        reportProgress(54, 'Agregando WireGuard', 'Creando peer para la VM');
        const peerResult = await addWireGuardPeer(requestedWireGuard, { name: vmName });
        if (!peerResult?.success || !peerResult?.peer) {
            throw new Error(peerResult?.error || 'No se pudo agregar la VM a la red WireGuard');
        }
        createdWireGuardInterface = requestedWireGuard;
        createdPeerPublicKey = String(peerResult.peer.publicKey || '').trim();

        const assignment = {
            wireguardNetwork: requestedWireGuard,
            wireguardPeerName: peerResult.peer.name || vmName,
            wireguardPeerPublicKey: peerResult.peer.publicKey || '',
            wireguardAllowedIPs: Array.isArray(peerResult.peer.allowedIPs) ? peerResult.peer.allowedIPs : [],
            createdAt: new Date().toISOString()
        };
        setVmWireGuardAssignment(vmName, assignment);
        if (requestedNasVolume) {
            reportProgress(60, 'Adjuntando NAS', requestedNasVolume);
            await assignNasVolumeToExistingVm(vmName, requestedNasVolume, { mountNow: false });
        }

        reportProgress(66, 'Esperando IP de la VM', 'Detectando IP LAN para bootstrap');
        const vmLanIp = await waitForVmLanIp(vmName, VM_CREATE_WAIT_LAN_IP_TIMEOUT_MS, {
            onTick: ({ elapsedMs, timeoutMs }) => {
                const elapsedSec = Math.floor((elapsedMs || 0) / 1000);
                const timeoutSec = Math.floor((timeoutMs || 0) / 1000);
                reportProgress(66, 'Esperando IP de la VM', `Detectando IP LAN para bootstrap (${elapsedSec}s/${timeoutSec}s)`);
            }
        });
        if (!vmLanIp) {
            throw new Error('La VM no obtuvo IP LAN para bootstrap automático de WireGuard. Revisa plantilla Debian/cloud-init/DHCP y vuelve a intentar.');
        }
        const storedSshCredentials = {
            user: requestedSshCredentials.user,
            password: requestedSshCredentials.password,
            sudoPassword: requestedSshCredentials.sudoPassword || requestedSshCredentials.password,
            ip: vmLanIp
        };
        setStoredVmCredentials(vmName, storedSshCredentials);
        reportProgress(70, 'Esperando SSH', `Validando acceso SSH en ${vmLanIp}`);
        const sshReady = await waitForVmSshReady({
            vmHostIp: vmLanIp,
            sshCredentials: requestedSshCredentials,
            timeoutMs: 120000,
            options: {
                onTick: ({ elapsedMs, timeoutMs }) => {
                    const elapsedSec = Math.floor((elapsedMs || 0) / 1000);
                    const timeoutSec = Math.floor((timeoutMs || 0) / 1000);
                    reportProgress(70, 'Esperando SSH', `Validando acceso SSH en ${vmLanIp} (${elapsedSec}s/${timeoutSec}s)`);
                }
            }
        });
        if (!sshReady) {
            throw new Error(`La VM obtuvo IP (${vmLanIp}) pero SSH no quedó listo para bootstrap dentro del tiempo esperado`);
        }
        if (requestedNasVolume) {
            reportProgress(72, 'Montando NAS en VM', requestedNasVolume);
            const nasAssignment = getVmNasAssignments(vmName)
                .find(item => String(item?.volumeName || '') === String(requestedNasVolume || '').trim());
            if (nasAssignment) {
                const mountResult = await ensureNasVolumeMountedInVm(vmName, nasAssignment, {
                    ip: vmLanIp,
                    user: requestedSshCredentials.user,
                    password: requestedSshCredentials.password,
                    sudoPassword: requestedSshCredentials.sudoPassword || requestedSshCredentials.password
                });
                if (!mountResult?.mounted) {
                    creationWarnings.push(
                        String(mountResult?.warning || 'No se pudo montar el volumen NAS automáticamente').trim()
                    );
                }
            }
        }
        reportProgress(74, 'Bootstrap WireGuard', `Configurando cliente en ${vmLanIp}`);
        await bootstrapVmWireGuardClient({
            vmHostIp: vmLanIp,
            sshCredentials: requestedSshCredentials,
            selectedInterface,
            assignment,
            peer: peerResult.peer
        });
        reportProgress(84, 'Validando WireGuard', 'Esperando handshake');
        const handshakeOk = await waitForWireGuardPeerHandshake(
            requestedWireGuard,
            peerResult.peer.publicKey,
            VM_CREATE_WAIT_WG_HANDSHAKE_TIMEOUT_MS,
            {
                onTick: ({ elapsedMs, timeoutMs }) => {
                    const elapsedSec = Math.floor((elapsedMs || 0) / 1000);
                    const timeoutSec = Math.floor((timeoutMs || 0) / 1000);
                    reportProgress(84, 'Validando WireGuard', `Esperando handshake (${elapsedSec}s/${timeoutSec}s)`);
                }
            }
        );
        if (!handshakeOk) {
            throw new Error('WireGuard no confirmó handshake en el tiempo esperado. Se revirtió la VM para evitar estado inconsistente.');
        }
        reportProgress(92, 'Obteniendo datos finales', 'Consultando estado de la VM');
        await new Promise(resolve => setTimeout(resolve, 1000));
        const vmInfo = await getVMInfo(vmName);
        if (vmInfo && (!vmInfo.ip || vmInfo.ip === 'N/A')) {
            vmInfo.ip = resolveWireGuardHostIpFromAllowedIps(assignment.wireguardAllowedIPs) || vmLanIp;
        }
        const result = {
            vm: vmInfo,
            assignment,
            wireguard: assignment,
            nas: requestedNasVolume ? getVmNasAssignment(vmName) : null,
            credentials: storedSshCredentials,
            baseImage: selectedBaseImage,
            bootstrapPending: false,
            warning: creationWarnings.filter(Boolean).join(' | ')
        };
        reportProgress(98, 'Finalizando', 'Empaquetando resultado');
        return result;
    } catch (error) {
        reportProgress(95, 'Revirtiendo creación', String(error?.message || 'Error'));
        if (createdWireGuardInterface && createdPeerPublicKey) {
            try {
                await removeWireGuardPeer(createdWireGuardInterface, createdPeerPublicKey);
            } catch (removeError) {
                // noop
            }
        }
        clearVmWireGuardAssignment(vmName);
        clearStoredVmCredentials(vmName);
        clearVmNasAssignment(vmName);
        await cleanupCreatedVmArtifacts(vmName, diskPath);
        if (vmCreated) {
            throw new Error(`VM creada parcialmente y revertida: ${error.message}`);
        }
        throw error;
    } finally {
        cleanupVmCloudInitFiles(cloudInitFiles);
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
async function generatePeerClientConfig(interfaceName, configData, req = null) {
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
        const serverEndpoint = resolveWireGuardServerEndpoint(
            req,
            configData.serverEndpoint || serverInfo.serverEndpoint || '',
            serverInfo.listenPort
        );
        
        // Obtener las IPs permitidas para el cliente (qué puede alcanzar a través del túnel).
        // Si llega un valor legado 0.0.0.0/0, preferimos split-tunnel usando la red WireGuard del servidor.
        const requestedAllowedIPs = String(configData.allowedIPs || '').trim();
        let clientAllowedIPs = requestedAllowedIPs || serverInfo.networkCidr || '0.0.0.0/0';
        if ((!requestedAllowedIPs || requestedAllowedIPs === '0.0.0.0/0') && serverInfo.networkCidr) {
            clientAllowedIPs = serverInfo.networkCidr;
        }
        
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
        const wgAssignment = getVmWireGuardAssignment(vmName);
        const nasAssignments = getVmNasAssignments(vmName);
        const nasAssignment = nasAssignments[0] || null;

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
            vcpuInfo: vcpuInfo,
            wireguardNetwork: wgAssignment?.wireguardNetwork || '',
            wireguardPeerName: wgAssignment?.wireguardPeerName || '',
            wireguardAllowedIPs: Array.isArray(wgAssignment?.wireguardAllowedIPs) ? wgAssignment.wireguardAllowedIPs : [],
            nasVolumes: nasAssignments.map(item => item.volumeName),
            nasAssignments,
            nasVolume: nasAssignment?.volumeName || '',
            nasDiskDir: nasAssignment?.diskDir || '',
            nasHostPath: nasAssignment?.hostPath || '',
            nasVirtiofsTag: nasAssignment?.virtiofsTag || '',
            nasMountHint: nasAssignment?.mountHint || '',
            nasMountStatus: nasAssignment?.mountStatus || '',
            nasMountError: nasAssignment?.mountError || '',
            nasMountCheckedAt: nasAssignment?.mountCheckedAt || '',
            nasMountWarning: nasAssignment?.mountWarning || ''
        };
    } catch (error) {
        console.error(`Error obteniendo información de VM ${vmName}:`, error);
        const wgAssignment = getVmWireGuardAssignment(vmName);
        const nasAssignments = getVmNasAssignments(vmName);
        const nasAssignment = nasAssignments[0] || null;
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
            vcpuInfo: [],
            wireguardNetwork: wgAssignment?.wireguardNetwork || '',
            wireguardPeerName: wgAssignment?.wireguardPeerName || '',
            wireguardAllowedIPs: Array.isArray(wgAssignment?.wireguardAllowedIPs) ? wgAssignment.wireguardAllowedIPs : [],
            nasVolumes: nasAssignments.map(item => item.volumeName),
            nasAssignments,
            nasVolume: nasAssignment?.volumeName || '',
            nasDiskDir: nasAssignment?.diskDir || '',
            nasHostPath: nasAssignment?.hostPath || '',
            nasVirtiofsTag: nasAssignment?.virtiofsTag || '',
            nasMountHint: nasAssignment?.mountHint || '',
            nasMountStatus: nasAssignment?.mountStatus || '',
            nasMountError: nasAssignment?.mountError || '',
            nasMountCheckedAt: nasAssignment?.mountCheckedAt || '',
            nasMountWarning: nasAssignment?.mountWarning || ''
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
    const isDevAccessRequest = pathname && pathname.startsWith('/dev-access/');
    if (!isDevAccessRequest) {
        console.log(`[${new Date().toISOString()}] ${req.method} ${req.url} -> pathname: ${pathname}`);
    }
    
    if (req.method === 'OPTIONS') {
        res.writeHead(200);
        res.end();
        return;
    }

    if (pathname === '/api/auth/session' && req.method === 'GET') {
        const rawSession = getAuthSession(req);
        const session = rawSession ? await refreshAuthSessionProfile(rawSession) : null;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
            success: true,
            authenticated: !!session,
            session: session ? {
                user: session.user,
                role: session.role || 'worker',
                permissions: normalizeModulePermissions(session.permissions || []),
                expiresAt: session.expiresAt
            } : null
        }));
        return;
    }

    if (pathname === '/api/auth/login' && req.method === 'POST') {
        res.writeHead(410, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
            success: false,
            code: 'auth_password_disabled',
            error: 'Acceso por contraseña deshabilitado',
            message: 'Acceso por contraseña deshabilitado. Solicita un código de acceso por correo.'
        }));
        return;
    }

    if (pathname === '/api/auth/request-temporary-code' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                purgeExpiredAuthOtpCodes();
                const data = body && body.trim() ? JSON.parse(body) : {};
                const emailInput = normalizeEmailInput(data.email || data.login || data.username || '');
                if (!isValidEmailInput(emailInput)) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, code: 'auth_email_required', error: 'Debe ingresar un correo válido', message: 'Debe ingresar un correo válido' }));
                    return;
                }
                const waitMs = enforceAuthThrottle('request-code', emailInput);
                if (waitMs > 0) {
                    res.writeHead(429, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({
                        success: false,
                        code: 'auth_rate_limited',
                        error: `Espere ${Math.ceil(waitMs / 1000)} segundos antes de reintentar`,
                        message: `Espere ${Math.ceil(waitMs / 1000)} segundos antes de reintentar`
                    }));
                    return;
                }
                const profile = await resolveAuthSessionProfileForEmail(emailInput, 'worker');
                if (!profile?.ok) {
                    let statusCode = 400;
                    if (profile?.code === 'auth_user_not_found') statusCode = 404;
                    if (profile?.code === 'auth_user_not_authorized' || profile?.code === 'auth_user_inactive') statusCode = 403;
                    if (profile?.code === 'auth_provider_unavailable') statusCode = 502;
                    res.writeHead(statusCode, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({
                        success: false,
                        code: profile?.code || 'auth_user_not_found',
                        error: profile?.message || 'Correo no habilitado',
                        message: profile?.message || 'Correo no habilitado'
                    }));
                    return;
                }
                const email = String(profile.email || emailInput || '').trim().toLowerCase();
                if (!email) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, code: 'auth_email_missing', error: 'Cuenta sin correo configurado', message: 'Cuenta sin correo configurado' }));
                    return;
                }
                const code = (AUTH_ADMIN_FIXED_CODE_ENABLED && profile.role === 'admin')
                    ? AUTH_ADMIN_FIXED_CODE
                    : generateAuthOtpCode(AUTH_OTP_LENGTH);
                const expiresAt = Date.now() + AUTH_OTP_TTL_MS;
                authOtpCodes.set(email, {
                    email,
                    role: profile.role || 'worker',
                    permissions: normalizeModulePermissions(profile.permissions || []),
                    code,
                    used: false,
                    expiresAt
                });
                const expiresMinutes = Math.ceil(AUTH_OTP_TTL_MS / 60000);
                let mailDelivery = 'email';
                let mailErrorMessage = '';
                try {
                    await sendAuthOtpMail({
                        to: email,
                        code,
                        expiresMinutes,
                        login: String(profile.userId || profile.email || email || '').trim()
                    });
                    console.log(`[AUTH] OTP enviado por correo a ${email} (ttl=${expiresMinutes}m)`);
                } catch (mailError) {
                    mailDelivery = 'failed';
                    mailErrorMessage = String(mailError?.message || mailError || '').trim();
                    console.warn('[AUTH] No se pudo enviar OTP por correo:', mailErrorMessage || 'error desconocido');
                }
                if (mailDelivery !== 'email') {
                    authOtpCodes.delete(email);
                    res.writeHead(502, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({
                        success: false,
                        code: 'auth_mail_delivery_failed',
                        error: 'No se pudo enviar el código al correo',
                        message: mailErrorMessage
                            ? `No se pudo enviar el código al correo: ${mailErrorMessage}`
                            : 'No se pudo enviar el código al correo'
                    }));
                    return;
                }
                const dataOut = {
                    email,
                    user: email,
                    role: profile.role || 'worker',
                    expiresAt,
                    preview_url: buildOtpPreviewUrl(req, code, expiresMinutes),
                    mailDelivery
                };
                if (AUTH_OTP_DEBUG_RESPONSE) {
                    dataOut.temporary_code = code;
                }
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    success: true,
                    message: mailDelivery === 'email'
                        ? 'Codigo temporal enviado al correo'
                        : 'Codigo temporal generado (sin entrega de correo)',
                    data: dataOut
                }));
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, code: 'auth_temp_code_send_failed', error: 'No se pudo enviar el codigo temporal', message: 'No se pudo enviar el codigo temporal' }));
            }
        });
        return;
    }

    if (pathname === '/api/auth/login-temporary' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', () => {
            try {
                purgeExpiredAuthOtpCodes();
                const data = body && body.trim() ? JSON.parse(body) : {};
                const email = normalizeEmailInput(data.email || data.login || data.username || '');
                const code = String(data.temporary_code || data.code || '').trim();
                if (!isValidEmailInput(email) || !code) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, code: 'auth_invalid_payload', error: 'Payload inválido', message: 'Payload inválido' }));
                    return;
                }
                const waitMs = enforceAuthThrottle('login-code', email);
                if (waitMs > 0) {
                    res.writeHead(429, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({
                        success: false,
                        code: 'auth_rate_limited',
                        error: `Espere ${Math.ceil(waitMs / 1000)} segundos antes de reintentar`,
                        message: `Espere ${Math.ceil(waitMs / 1000)} segundos antes de reintentar`
                    }));
                    return;
                }
                const adminAccount = getAdminAuthAccount();
                if (
                    AUTH_ADMIN_FIXED_CODE_ENABLED &&
                    adminAccount &&
                    email === normalizeEmailInput(adminAccount.email) &&
                    code === AUTH_ADMIN_FIXED_CODE
                ) {
                    const session = createAuthSession(email, 'admin', defaultPermissionsForRole('admin'));
                    const cookie = buildAuthCookie(session.token, Math.floor(AUTH_SESSION_TTL_MS / 1000));
                    res.writeHead(200, {
                        'Content-Type': 'application/json',
                        'Set-Cookie': cookie
                    });
                    res.end(JSON.stringify({
                        success: true,
                        authenticated: true,
                        session: {
                            user: email,
                            role: 'admin',
                            permissions: defaultPermissionsForRole('admin'),
                            expiresAt: session.expiresAt
                        }
                    }));
                    return;
                }
                const otpRecord = authOtpCodes.get(email);
                if (!otpRecord || otpRecord.used || Date.now() >= otpRecord.expiresAt || otpRecord.code !== code) {
                    res.writeHead(401, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, code: 'auth_invalid_temp_code', error: 'Codigo temporal invalido, vencido o ya utilizado', message: 'Codigo temporal invalido, vencido o ya utilizado' }));
                    return;
                }
                otpRecord.used = true;
                authOtpCodes.delete(email);
                const session = createAuthSession(email, otpRecord.role || 'worker', otpRecord.permissions || []);
                const cookie = buildAuthCookie(session.token, Math.floor(AUTH_SESSION_TTL_MS / 1000));
                res.writeHead(200, {
                    'Content-Type': 'application/json',
                    'Set-Cookie': cookie
                });
                res.end(JSON.stringify({
                    success: true,
                    authenticated: true,
                    session: {
                        user: email,
                        role: otpRecord.role || 'worker',
                        permissions: normalizeModulePermissions(otpRecord.permissions || []),
                        expiresAt: session.expiresAt
                    }
                }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, code: 'auth_invalid_payload', error: 'Payload inválido', message: 'Payload inválido' }));
            }
        });
        return;
    }

    if (pathname === '/api/auth/logout' && req.method === 'POST') {
        clearAuthSessionByRequest(req);
        res.writeHead(200, {
            'Content-Type': 'application/json',
            'Set-Cookie': buildAuthCookie('', 0)
        });
        res.end(JSON.stringify({ success: true, authenticated: false }));
        return;
    }

    if (pathname && pathname.startsWith('/api/')) {
        const publicApiPaths = new Set([
            '/api/debug/auth-active-emails'
        ]);
        if (publicApiPaths.has(pathname)) {
            // endpoint de depuracion publico para frontend
        } else {
            const session = getAuthSession(req);
            if (!session) {
                res.writeHead(401, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    success: false,
                    code: 'auth_required',
                    error: 'Autenticación requerida',
                    message: 'Autenticación requerida'
                }));
                return;
            }
            const requiredModules = resolveRequiredModulesForApiPath(pathname);
            if (!sessionHasAnyRequiredModule(session, requiredModules)) {
                res.writeHead(403, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    success: false,
                    code: 'module_access_denied',
                    error: 'Acceso denegado al módulo',
                    message: 'Tu usuario no tiene permisos para este módulo',
                    requiredModules
                }));
                return;
            }
        }
    }
    
    // API endpoints primero (antes de archivos estáticos)
    if (pathname === '/api/debug/auth-active-emails' && req.method === 'GET') {
        try {
            const emails = await getAuthActiveEmailsDebug();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                success: true,
                emails
            }));
        } catch (error) {
            res.writeHead(502, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                success: false,
                code: 'auth_debug_fetch_failed',
                error: error.message || 'No se pudo consultar la API de autenticación'
            }));
        }
        return;
    }

    if (pathname === '/api/approvals' && req.method === 'GET') {
        try {
            const session = getAuthSession(req);
            const statusFilter = String((parsedUrl.query && parsedUrl.query.status) || '').trim().toLowerCase();
            const state = readApprovalsState();
            let items = Array.isArray(state.requests) ? [...state.requests] : [];
            if (!isAdminRoleValue(session?.role)) {
                const userEmail = String(session?.user || '').trim().toLowerCase();
                items = items.filter(item => String(item.createdBy || '').trim().toLowerCase() === userEmail);
            }
            if (statusFilter) {
                items = items.filter(item => String(item.status || '').toLowerCase() === statusFilter);
            }
            items.sort((a, b) => new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime());
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, items }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo obtener solicitudes' }));
        }
        return;
    }

    if (pathname === '/api/approvals/pending' && req.method === 'GET') {
        try {
            const session = getAuthSession(req);
            const state = readApprovalsState();
            let items = Array.isArray(state.requests) ? state.requests.filter(item => item.status === 'pending') : [];
            if (!isAdminRoleValue(session?.role)) {
                const userEmail = String(session?.user || '').trim().toLowerCase();
                items = items.filter(item => String(item.createdBy || '').trim().toLowerCase() === userEmail);
            }
            items.sort((a, b) => new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime());
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, items }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo obtener solicitudes pendientes' }));
        }
        return;
    }

    if (pathname === '/api/approvals/batch' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', () => {
            try {
                const session = getAuthSession(req);
                const payload = body && body.trim() ? JSON.parse(body) : {};
                const requests = Array.isArray(payload.requests) ? payload.requests : [];
                if (!requests.length) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, error: 'No hay solicitudes para enviar' }));
                    return;
                }
                const batchId = String(payload.batchId || `batch-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`);
                const createdBy = String(session?.user || '').trim().toLowerCase();
                const now = new Date().toISOString();
                const mapped = requests
                    .map(item => normalizeApprovalRequestRecord({
                        ...item,
                        id: item?.id || `req-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
                        status: 'pending',
                        batchId,
                        createdAt: item?.createdAt || now,
                        createdBy
                    }))
                    .filter(item => !!item.action);
                if (!mapped.length) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, error: 'Solicitudes inválidas' }));
                    return;
                }
                const state = readApprovalsState();
                state.requests = [...(state.requests || []), ...mapped];
                state.requests.sort((a, b) => new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime());
                writeApprovalsState(state);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, batchId, added: mapped.length }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo guardar solicitudes' }));
            }
        });
        return;
    }

    if (pathname === '/api/approvals/approve' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', () => {
            try {
                const session = getAuthSession(req);
                if (!isAdminRoleValue(session?.role)) {
                    res.writeHead(403, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, error: 'Solo admin puede aprobar solicitudes' }));
                    return;
                }
                const payload = body && body.trim() ? JSON.parse(body) : {};
                const ids = Array.isArray(payload.ids) ? payload.ids.map(id => String(id || '').trim()).filter(Boolean) : [];
                if (!ids.length) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, error: 'Debes enviar ids a aprobar' }));
                    return;
                }
                const idSet = new Set(ids);
                const state = readApprovalsState();
                const now = new Date().toISOString();
                state.requests = state.requests.map(item => {
                    if (!idSet.has(String(item.id || ''))) return item;
                    return {
                        ...item,
                        status: 'approved',
                        approvedAt: now,
                        approvedBy: String(session.user || '').trim().toLowerCase()
                    };
                });
                writeApprovalsState(state);
                const approvedItems = state.requests.filter(item => idSet.has(String(item.id || '')));
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, items: approvedItems }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo aprobar solicitudes' }));
            }
        });
        return;
    }

    if (pathname === '/api/approvals/reject' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', () => {
            try {
                const session = getAuthSession(req);
                if (!isAdminRoleValue(session?.role)) {
                    res.writeHead(403, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, error: 'Solo admin puede rechazar solicitudes' }));
                    return;
                }
                const payload = body && body.trim() ? JSON.parse(body) : {};
                const ids = Array.isArray(payload.ids) ? payload.ids.map(id => String(id || '').trim()).filter(Boolean) : [];
                if (!ids.length) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, error: 'Debes enviar ids a rechazar' }));
                    return;
                }
                const idSet = new Set(ids);
                const state = readApprovalsState();
                const now = new Date().toISOString();
                state.requests = state.requests.map(item => {
                    if (!idSet.has(String(item.id || ''))) return item;
                    return {
                        ...item,
                        status: 'rejected',
                        rejectedAt: now,
                        rejectedBy: String(session.user || '').trim().toLowerCase()
                    };
                });
                writeApprovalsState(state);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, rejected: ids.length }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo rechazar solicitudes' }));
            }
        });
        return;
    }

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
    
    if (pathname === '/api/vms/create' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const session = getAuthSession(req);
                if (!isAdminRoleValue(session?.role)) {
                    res.writeHead(403, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, error: 'Solo admin puede crear máquinas virtuales' }));
                    return;
                }

                const payload = body && body.trim() ? JSON.parse(body) : {};
                const result = await createDebianVm(payload);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    success: true,
                    message: `VM ${result.vm?.name || ''} creada correctamente`,
                    vm: result.vm,
                    wireguard: result.assignment,
                    nas: result.nas || null,
                    credentials: result.credentials || null
                }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo crear la VM' }));
            }
        });
        return;
    }

    if (pathname === '/api/vms/create-task' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const session = getAuthSession(req);
                if (!isAdminRoleValue(session?.role)) {
                    res.writeHead(403, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, error: 'Solo admin puede crear máquinas virtuales' }));
                    return;
                }
                const payload = body && body.trim() ? JSON.parse(body) : {};
                const task = createVmCreateTask(payload, session?.user || '');
                runVmCreateTask(task.id, payload);
                res.writeHead(202, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    success: true,
                    taskId: task.id,
                    task: {
                        id: task.id,
                        status: task.status,
                        progress: task.progress,
                        step: task.step,
                        detail: task.detail,
                        vmName: task.vmName,
                        createdAt: task.createdAt
                    }
                }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo iniciar creación de VM' }));
            }
        });
        return;
    }

    if (pathname && pathname.startsWith('/api/vms/create-task/') && req.method === 'GET') {
        try {
            const taskId = decodeURIComponent(pathname.replace('/api/vms/create-task/', '') || '').trim();
            if (!taskId) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: 'taskId requerido' }));
                return;
            }
            const task = getVmCreateTask(taskId);
            if (!task) {
                res.writeHead(404, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: 'Tarea no encontrada o expirada' }));
                return;
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                success: true,
                task: {
                    id: task.id,
                    status: task.status,
                    progress: task.progress,
                    step: task.step,
                    detail: task.detail,
                    vmName: task.vmName,
                    createdAt: task.createdAt,
                    updatedAt: task.updatedAt,
                    completedAt: task.completedAt,
                    error: task.error,
                    result: task.result,
                    logs: Array.isArray(task.logs) ? task.logs.slice(-30) : []
                }
            }));
        } catch (error) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo obtener estado de tarea' }));
        }
        return;
    }

    if (pathname === '/api/vms') {
        try {
            const vmList = await getVMList();
            const vmsWithInfo = await Promise.all(
                vmList.map(vm => getVMInfo(vm.name))
            );
            let kvmInfo = null;
            try {
                kvmInfo = await getSystemInfo();
            } catch (kvmError) {
                kvmInfo = null;
            }
            
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ 
                success: true, 
                vms: vmsWithInfo,
                kvmId: 'kvm-local',
                kvm: kvmInfo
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
                    const fallbackIp = [stored?.ip, defaults?.ip].find(ip => isValidIPv4(ip)) || '';
                    const resolvedHostIp = await resolveVmPreferredSshHost(vmName, null, fallbackIp);
                    if (stored && stored.user && stored.password) {
                        res.writeHead(200, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({
                            success: true,
                            hasCredentials: true,
                            source: 'stored',
                            user: stored.user,
                            ip: stored.ip || resolvedHostIp || ''
                        }));
                    } else if (defaults && defaults.user && defaults.password) {
                        res.writeHead(200, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({
                            success: true,
                            hasCredentials: true,
                            source: 'default',
                            user: defaults.user,
                            ip: defaults.ip || resolvedHostIp || ''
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
            } else if (action === 'nas-volume') {
                if (req.method === 'GET') {
                    try {
                        const assignments = getVmNasAssignments(vmName);
                        const assignment = assignments[0] || null;
                        res.writeHead(200, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({
                            success: true,
                            assignment: assignment || null,
                            assignments
                        }));
                    } catch (error) {
                        res.writeHead(400, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo obtener asignación NAS' }));
                    }
                    return;
                }
                if (parts[2] === 'mount' && req.method === 'POST') {
                    let body = '';
                    req.on('data', chunk => { body += chunk.toString(); });
                    req.on('end', async () => {
                        try {
                            const session = getAuthSession(req);
                            if (!isAdminRoleValue(session?.role)) {
                                res.writeHead(403, { 'Content-Type': 'application/json' });
                                res.end(JSON.stringify({ success: false, error: 'Solo admin puede montar volúmenes NAS en VMs' }));
                                return;
                            }
                            const data = body && body.trim() ? JSON.parse(body) : {};
                            const assignments = getVmNasAssignments(vmName);
                            if (!assignments.length) {
                                throw new Error('La VM no tiene un volumen NAS asignado');
                            }
                            const requestedVolume = String(data.volumeName || data.nasVolume || '').trim();
                            const targetAssignments = requestedVolume
                                ? assignments.filter(item => String(item?.volumeName || '') === requestedVolume)
                                : assignments;
                            if (!targetAssignments.length) {
                                throw new Error(requestedVolume
                                    ? `La VM no tiene asignado el volumen NAS "${requestedVolume}"`
                                    : 'La VM no tiene un volumen NAS asignado');
                            }
                            const results = [];
                            for (const assignment of targetAssignments) {
                                const mounted = await ensureNasVolumeMountedInVm(vmName, assignment, data || {});
                                results.push({
                                    volumeName: assignment.volumeName,
                                    mounted: !!mounted.mounted,
                                    warning: mounted.warning || '',
                                    assignment: mounted.assignment || assignment
                                });
                            }
                            const latestAssignments = getVmNasAssignments(vmName);
                            const firstResult = results[0] || null;
                            res.writeHead(200, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({
                                success: true,
                                mounted: results.every(item => item.mounted),
                                warning: results.map(item => item.warning).filter(Boolean).join(' | '),
                                assignment: firstResult?.assignment || latestAssignments[0] || null,
                                assignments: latestAssignments,
                                results
                            }));
                        } catch (error) {
                            res.writeHead(400, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo montar volumen NAS en VM' }));
                        }
                    });
                    return;
                }
                if (req.method === 'POST') {
                    let body = '';
                    req.on('data', chunk => { body += chunk.toString(); });
                    req.on('end', async () => {
                        try {
                            const session = getAuthSession(req);
                            if (!isAdminRoleValue(session?.role)) {
                                res.writeHead(403, { 'Content-Type': 'application/json' });
                                res.end(JSON.stringify({ success: false, error: 'Solo admin puede asignar volúmenes NAS a VMs' }));
                                return;
                            }
                            const data = body && body.trim() ? JSON.parse(body) : {};
                            const volumeName = String(data.volumeName || data.nasVolume || '').trim();
                            if (!volumeName) {
                                throw new Error('Debe seleccionar un volumen NAS');
                            }
                            const assignment = await assignNasVolumeToExistingVm(vmName, volumeName, {
                                mountNow: true,
                                sshHint: data || {}
                            });
                            const assignments = getVmNasAssignments(vmName);
                            res.writeHead(200, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({
                                success: true,
                                assignment,
                                assignments
                            }));
                        } catch (error) {
                            res.writeHead(400, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo asignar volumen NAS' }));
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

    if (pathname.startsWith('/api/wireguard/interface/') && pathname.endsWith('/invite') && req.method === 'POST') {
        const interfaceName = decodeURIComponent(pathname.replace('/api/wireguard/interface/', '').replace('/invite', ''));
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const result = await createWireGuardInvite(interfaceName, data, req);
                res.writeHead(result.success ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo crear la invitación' }));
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

        if (pathname === '/api/apps-backup/ensure-app' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const backupAppId = String(data.backupAppId || data.appId || '').trim();
                if (!backupAppId) {
                    throw new Error('App respaldo inválida');
                }
                const backupState = readAppsBackupState();
                const backupApp = backupState.apps?.[backupAppId];
                if (!backupApp) {
                    throw new Error('App respaldo no encontrada');
                }
                const repoUrl = String(backupApp.repoUrl || '').trim();
                if (!repoUrl) {
                    throw new Error('Repo no disponible para esta app');
                }
                const normalizedTarget = normalizeRepoUrl(repoUrl);
                const appsState = readAppsState();
                const appsList = Object.values(appsState.apps || {});
                const matches = appsList.filter(app => app?.repoUrl && normalizeRepoUrl(app.repoUrl) === normalizedTarget);
                const scoreExistingApp = (entry) => {
                    if (!entry) return -999;
                    let score = 0;
                    if (entry.repoPath && isSafePath(entry.repoPath)) score += 5;
                    if (entry.hostId) score += 2;
                    if (entry.source === 'apps_backup') score -= 3;
                    return score;
                };
                const existing = matches.sort((a, b) => scoreExistingApp(b) - scoreExistingApp(a))[0];
                if (existing) {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: true, appId: existing.id, app: existing, reused: true }));
                    return;
                }
                const appId = 'backup-' + backupAppId;
                const containerLabel = String(backupApp.name || '').trim() || repoNameFromUrl(repoUrl);
                const entry = {
                    id: appId,
                    hostId: '',
                    host: '',
                    container: containerLabel || appId,
                    image: '',
                    status: '',
                    ports: '',
                    repoPath: '',
                    repoUrl,
                    composeFile: '',
                    source: 'apps_backup',
                    backupAppId
                };
                appsState.apps[appId] = { ...(appsState.apps[appId] || {}), ...entry };
                writeAppsState(appsState);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, appId, app: appsState.apps[appId] }));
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

    if (pathname === '/api/apps-backup/dev-access-active' && req.method === 'GET') {
        try {
            const appId = String((parsedUrl.query && parsedUrl.query.appId) || '').trim();
            if (!appId) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: 'appId requerido' }));
                return;
            }
            await cleanupExpiredDevAccessSessions();
            const session = getLatestActiveDevAccessSessionByAppId(appId);
            if (!session) {
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, active: false, session: null }));
                return;
            }
            const proxyOrigin = getDevAccessProxyOrigin(req);
            const proxyUrl = `${proxyOrigin}/dev-access/${session.id}/`;
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                success: true,
                active: true,
                session: {
                    id: session.id,
                    appId: session.appId,
                    container: session.container,
                    url: proxyUrl,
                    urlLocal: session.urlLocal || '',
                    password: session.password || '',
                    expiresAt: session.expiresAt
                }
            }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo consultar acceso dev activo' }));
        }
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
                    throw createAppError('deploy_failed', 'Repo inválido');
                }
                const result = await deployTestRepo(repoUrl, data.vmName || '', {
                    profile: data.profile || '',
                    ref: data.ref || data.branch || '',
                    targetContainer: data.targetContainer || '',
                    targetPort: data.targetPort || 0
                });
                const runtime = result.runtime || {};
                const historyEntry = recordAppsBackupDeployHistory({
                    appId: data.backupAppId || data.appId || '',
                    repoUrl,
                    ref: result.requestedRef || data.ref || data.branch || result.branch || '',
                    commit: result.sha || '',
                    branch: result.branch || '',
                    profile: runtime.profile || data.profile || '',
                    containerName: runtime.container || '',
                    port: runtime.port || 0,
                    vmName: result.vmName || data.vmName || '',
                    action: 'deploy'
                });
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, result, historyEntry }));
            } catch (error) {
                sendApiError(res, 400, error, 'Error en despliegue');
            }
        });
        return;
    }

    if (pathname === '/api/apps-backup/repo-refs' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const repoUrl = String(data.repoUrl || '').trim();
                if (!repoUrl) {
                    throw new Error('Repo inválido');
                }
                const result = await listAppsBackupRepoRefs(repoUrl, data.vmName || '');
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, result }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    if (pathname === '/api/apps-backup/rollback' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const repoUrl = String(data.repoUrl || '').trim();
                const ref = String(data.ref || data.branch || '').trim();
                if (!repoUrl || !ref) {
                    throw createAppError('deploy_failed', 'Repo y versión son requeridos');
                }
                const result = await deployTestRepo(repoUrl, data.vmName || '', {
                    profile: data.profile || '',
                    ref,
                    targetContainer: data.targetContainer || '',
                    targetPort: data.targetPort || 0
                });
                const runtime = result.runtime || {};
                const historyEntry = recordAppsBackupDeployHistory({
                    appId: data.backupAppId || data.appId || '',
                    repoUrl,
                    ref,
                    commit: result.sha || ref,
                    branch: result.branch || '',
                    profile: runtime.profile || data.profile || '',
                    containerName: runtime.container || '',
                    port: runtime.port || 0,
                    vmName: result.vmName || data.vmName || '',
                    action: 'rollback'
                });
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, result, historyEntry }));
            } catch (error) {
                sendApiError(res, 400, error, 'Error en rollback');
            }
        });
        return;
    }

    if (pathname === '/api/apps/containers' && req.method === 'POST') {
        try {
            const result = await listAppsContainers();
            const errors = Array.isArray(result.errors) ? result.errors : [];
            const apps = Array.isArray(result.apps) ? result.apps : [];
            const hosts = Array.isArray(result.hosts) ? result.hosts : [];
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: errors.length === 0, apps, errors }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message }));
        }
        return;
    }

    if (pathname === '/api/sftp-etl/status' && req.method === 'GET') {
        try {
            const status = await getSftpEtlStatus();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, status }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo obtener estado SFTP ETL' }));
        }
        return;
    }

    if (pathname === '/api/sftp-etl/backup-now' && req.method === 'POST') {
        try {
            const result = await runSftpEtlBackupNow();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, result }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo ejecutar backup manual' }));
        }
        return;
    }

    if (pathname === '/api/nas/volumes' && req.method === 'GET') {
        try {
            const volumes = await listNasVolumes();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, volumes }));
        } catch (error) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message || 'No se pudieron listar los volúmenes NAS' }));
        }
        return;
    }

    if (pathname === '/api/nas/volumes' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const session = getAuthSession(req);
                if (!isAdminRoleValue(session?.role)) {
                    res.writeHead(403, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, error: 'Solo admin puede crear volúmenes NAS' }));
                    return;
                }
                const data = body && body.trim() ? JSON.parse(body) : {};
                const volume = await createNasVolume(data || {});
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, volume }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo crear el volumen NAS' }));
            }
        });
        return;
    }

    if (pathname && /^\/api\/nas\/volumes\/[^/]+\/browse$/.test(pathname) && req.method === 'GET') {
        try {
            const match = pathname.match(/^\/api\/nas\/volumes\/([^/]+)\/browse$/);
            const volumeName = decodeURIComponent(match?.[1] || '');
            const browsePath = String(parsedUrl?.query?.path || '').trim();
            const details = await browseNasVolume(volumeName, browsePath);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, volume: details.volume, browser: details.browser }));
        } catch (error) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo navegar el volumen' }));
        }
        return;
    }

    if (pathname && /^\/api\/nas\/volumes\/[^/]+\/upload$/.test(pathname) && req.method === 'POST') {
        let body = '';
        let bodySize = 0;
        let bodyTooLarge = false;
        req.on('data', chunk => {
            bodySize += chunk.length;
            if (bodySize > (NAS_UPLOAD_MAX_BYTES * 2)) {
                bodyTooLarge = true;
                return;
            }
            body += chunk.toString();
        });
        req.on('end', async () => {
            try {
                if (bodyTooLarge) {
                    res.writeHead(413, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({
                        success: false,
                        error: `Archivo demasiado grande. Máximo ${Math.floor(NAS_UPLOAD_MAX_BYTES / (1024 * 1024))} MB`
                    }));
                    return;
                }
                const match = pathname.match(/^\/api\/nas\/volumes\/([^/]+)\/upload$/);
                const volumeName = decodeURIComponent(match?.[1] || '');
                const payload = body && body.trim() ? JSON.parse(body) : {};
                const uploaded = await uploadNasVolumeFile(
                    volumeName,
                    String(payload.path || '').trim(),
                    String(payload.fileName || payload.name || '').trim(),
                    String(payload.contentBase64 || '').trim()
                );
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, uploaded }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo subir el archivo' }));
            }
        });
        return;
    }

    if (pathname && /^\/api\/nas\/volumes\/[^/]+\/mkdir$/.test(pathname) && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const match = pathname.match(/^\/api\/nas\/volumes\/([^/]+)\/mkdir$/);
                const volumeName = decodeURIComponent(match?.[1] || '');
                const payload = body && body.trim() ? JSON.parse(body) : {};
                const created = await createNasVolumeDirectory(
                    volumeName,
                    String(payload.path || '').trim(),
                    String(payload.folderName || payload.name || '').trim()
                );
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, created }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo crear la carpeta' }));
            }
        });
        return;
    }

    if (pathname && /^\/api\/nas\/volumes\/[^/]+\/delete$/.test(pathname) && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const match = pathname.match(/^\/api\/nas\/volumes\/([^/]+)\/delete$/);
                const volumeName = decodeURIComponent(match?.[1] || '');
                const payload = body && body.trim() ? JSON.parse(body) : {};
                const deleted = await deleteNasVolumeEntry(
                    volumeName,
                    String(payload.targetPath || payload.path || '').trim()
                );
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, deleted }));
            } catch (error) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo eliminar' }));
            }
        });
        return;
    }

    if (pathname.startsWith('/api/nas/volumes/') && req.method === 'GET') {
        try {
            const volumeName = decodeURIComponent(pathname.replace('/api/nas/volumes/', ''));
            const details = await getNasVolumeDetails(volumeName);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: true, details }));
        } catch (error) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo obtener detalle del volumen' }));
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
                    password: session.password || '',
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
                    throw createAppError('deploy_failed', 'App inválida');
                }
                const result = await deployTestApp(appId, data.vmName || '', {
                    profile: data.profile || '',
                    ref: data.ref || data.branch || '',
                    targetContainer: data.targetContainer || '',
                    targetPort: data.targetPort || 0
                });
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, result }));
            } catch (error) {
                sendApiError(res, 400, error, 'Error en despliegue');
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
                const result = await generatePeerClientConfig(interfaceName, data, req);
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
                const result = await generatePeerClientConfig(serverName, data, req);
                res.writeHead(result.success ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message }));
            }
        });
        return;
    }

    // Crear invitación temporal para onboarding WireGuard
    if (pathname.startsWith('/api/openvpn/server/') && pathname.endsWith('/invite') && req.method === 'POST') {
        const serverName = decodeURIComponent(pathname.replace('/api/openvpn/server/', '').replace('/invite', ''));
        let body = '';
        req.on('data', chunk => { body += chunk.toString(); });
        req.on('end', async () => {
            try {
                const data = body && body.trim() ? JSON.parse(body) : {};
                const result = await createWireGuardInvite(serverName, data, req);
                res.writeHead(result.success ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: error.message || 'No se pudo crear la invitación' }));
            }
        });
        return;
    }
    
    // Obtener información de una interfaz específica
    if (pathname.startsWith('/api/openvpn/server/') && !pathname.endsWith('/control') && !pathname.endsWith('/config') && !pathname.endsWith('/add-client') && !pathname.endsWith('/update-client') && !pathname.endsWith('/remove-client') && !pathname.endsWith('/delete') && !pathname.endsWith('/client-config') && !pathname.endsWith('/invite')) {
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

    if ((req.method === 'GET' || req.method === 'HEAD') && pathname && pathname.startsWith('/wireguard/invite/')) {
        const rest = pathname.replace('/wireguard/invite/', '');
        const parts = rest.split('/').filter(Boolean);
        const token = sanitizeInviteToken(parts[0] || '');
        const subPath = parts[1] || '';
        if (!token) {
            res.writeHead(404, { 'Content-Type': 'text/plain' });
            res.end('Invitación no encontrada');
            return;
        }
        const { invite } = getInviteByToken(token);
        if (!invite) {
            res.writeHead(410, { 'Content-Type': 'text/plain' });
            res.end('Invitación no disponible');
            return;
        }
        if (subPath === 'config') {
            const status = evaluateWireGuardInvite(invite);
            if (!status.valid) {
                res.writeHead(410, { 'Content-Type': 'text/plain' });
                res.end(status.message || 'Invitación no disponible');
                return;
            }
            try {
                const configResult = await generatePeerClientConfig(invite.interfaceName, {
                    peerPublicKey: invite.peerPublicKey,
                    serverEndpoint: invite.serverEndpoint || '',
                    allowedIPs: invite.allowedIPs || '0.0.0.0/0'
                }, req);
                if (!configResult.success) {
                    throw new Error(configResult.error || 'No se pudo generar la configuración');
                }
                const peerLabel = sanitizeDownloadFileName(invite.peerName || invite.peerPublicKey || 'client');
                const fileName = `${sanitizeDownloadFileName(invite.interfaceName || 'wg')}-${peerLabel}.conf`;
                markInviteDownload(token);
                const content = Buffer.from(String(configResult.config || ''), 'utf8');
                res.writeHead(200, {
                    'Content-Type': 'text/plain; charset=utf-8',
                    'Content-Disposition': `attachment; filename="${fileName}"`,
                    'Content-Length': content.length,
                    'Cache-Control': 'no-store'
                });
                if (req.method === 'GET') {
                    res.end(content);
                } else {
                    res.end();
                }
            } catch (error) {
                res.writeHead(500, { 'Content-Type': 'text/plain' });
                res.end(error.message || 'Error generando configuración');
            }
            return;
        }
        const html = renderWireGuardInvitePage(invite, req);
        res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-store'
        });
        if (req.method === 'GET') {
            res.end(html);
        } else {
            res.end();
        }
        return;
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

    if (pathname === '/autenticacion') {
        res.writeHead(302, { Location: '/autenticacion/' });
        res.end();
        return;
    }

    if (pathname && pathname.startsWith('/autenticacion/')) {
        proxyLocalHttpRequest(req, res, AUTH_UI_PROXY_PORT, '/autenticacion');
        return;
    }

    if (pathname === '/autenticacion-api' || (pathname && pathname.startsWith('/autenticacion-api/'))) {
        proxyLocalHttpRequest(req, res, AUTH_API_PROXY_PORT, '/autenticacion-api');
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

            const headers = { 'Content-Type': contentType };
            if (ext === '.html') {
                headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0';
                headers.Pragma = 'no-cache';
                headers.Expires = '0';
            }
            res.writeHead(200, headers);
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
