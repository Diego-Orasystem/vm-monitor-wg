// API Base URL (usa el mismo host/puerto desde el que se cargó la página)
const API_BASE = window.location.origin;

// Datos en memoria (se cargan desde el servidor)
let appData = {
    kvms: [],
    vms: {},
    configurations: {}
};

// Estado de la aplicación
let currentLayer = 0;
let currentKVM = null;
let currentVM = null;
let currentConfig = null;
let currentSubConfig = null;
let metricsUpdateInterval = null;
let currentVMStorageData = null;
let currentVMNetworkData = null;
let vmAlerts = {}; // Almacenar alertas por VM
let openvpnUpdateInterval = null; // Intervalo para actualizar OpenVPN
let wireguardExpandedClients = {}; // Expandir/contraer lista de clientes por red
let vmProcessCredentials = {}; // Credenciales SSH por VM (solo en memoria)
let vmProcessLastUpdate = {}; // Timestamp de última actualización
let vmProcessCredentialStatus = {}; // Estado de credenciales (servidor/default)
let vmProcessLastDemoPid = {}; // PID del último proceso demo por VM
let vmDeploySelection = {}; // Selección de repo/compose por VM
let vmDeployRepos = {}; // Repos detectados por VM
let vmDeployContainers = {}; // Contenedores por VM
let vmDeployOutput = {}; // Salidas de despliegue por VM
let vmDeployHistory = {}; // Historial de despliegues por VM
let vmHealthChecks = {}; // Health checks por VM
let currentDevOpsVm = null;
let vmCreateWireGuardNetworks = [];
let vmCreateNasVolumes = [];
let vmCreateSubmitting = false;

let appsState = { apps: {}, favorites: [], categories: [], testPool: [] };
let appsContainers = [];
let appsCategoryOpen = {};
let appsDeployTargets = {};
let appsDevAccessTimer = null;
let appsDevAccessMode = 'admin';
const APPS_DEV_ACCESS_STORAGE_KEY = 'appsDevAccessSessions';
const APPS_DEV_ACCESS_REPO_STORAGE_KEY = 'appsDevAccessRepoSelection';
const APPS_DEV_ACCESS_HIDE_STORAGE_KEY = 'appsDevAccessHiddenPaths';
const APPS_DEV_ACCESS_HIDE_PRESETS = [
    { id: 'env', label: '.env', value: '.env' },
    { id: 'env-all', label: '.env.*', value: '.env.*' },
    { id: 'pem', label: '*.pem', value: '*.pem' },
    { id: 'key', label: '*.key', value: '*.key' },
    { id: 'crt', label: '*.crt', value: '*.crt' },
    { id: 'secrets', label: 'secrets.*', value: 'secrets.*' },
    { id: 'credentials', label: 'credentials.*', value: 'credentials.*' },
    { id: 'local-config', label: 'config/local.*', value: 'config/local.*' }
];
const DEMO_ROLE_STORAGE_KEY = 'demoRole';
const DEMO_PERMISSIONS_STORAGE_KEY = 'demoPermissions';
const DEMO_APPROVAL_DRAFT_STORAGE_KEY = 'demoApprovalDrafts';
const APPROVAL_SEEN_STORAGE_KEY = 'approvalSeenByUser';
const DEMO_ROLE_ADMIN = 'admin';
const DEMO_ROLE_WORKER = 'worker';
const DEMO_MODULES = Object.freeze({
    KVM: 'module:kvm',
    WIREGUARD: 'module:wireguard',
    APPS: 'module:apps',
    APPS_BACKUP: 'module:apps-backup',
    DOMAINS: 'module:domains',
    OPENVPN: 'module:openvpn'
});
const DEMO_ALL_MODULES = Object.freeze(Object.values(DEMO_MODULES));
const DEMO_DEFAULT_WORKER_MODULES = Object.freeze([
    DEMO_MODULES.KVM,
    DEMO_MODULES.APPS_BACKUP,
    DEMO_MODULES.DOMAINS
]);
let appsDevBranches = [];
let approvalRequestsCache = [];
let appsDevAccessRepoCandidates = [];
let appsBackupState = { apps: {}, deployments: {}, history: [] };
let appsBackupMachines = [];
let appsBackupContainers = [];
let appsBackupRepoRefsCache = {};
let appsBackupDeployUiState = {};
const APPS_BACKUP_PROXY_DEFAULT = { scheme: 'http', host: '10.4.0.131', portMode: 'same', fixedPort: '', allowedPorts: [3000] };
let appsBackupFilter = '';
let appsBackupMenuOpen = {};
let domainsState = { domains: [] };
let domainsFilter = '';
let sftpEtlState = { status: null, lastUpdated: 0, error: '' };
let sftpEtlBackupBusy = false;
let nasVolumeBrowserState = { volumeName: '', currentPath: '', parentPath: '' };
const NAS_UPLOAD_MAX_BYTES = 20 * 1024 * 1024;
const SFTP_ETL_CONFIG = Object.freeze({
    vmName: 'debian12-etl-volumes01',
    hostId: 'debian12-etl-volumes01',
    wireguardHost: '10.8.0.13',
    lanHost: '192.168.122.121',
    sftpPort: 2222,
    sftpUsers: ['can', 'cas']
});

function renderIcon(name, extraClass = '') {
    const className = extraClass ? `icon ${extraClass}` : 'icon';
    return `<svg class="${className}" aria-hidden="true"><use href="#icon-${name}"></use></svg>`;
}

function renderStatusDot(state, extraClass = '') {
    const className = extraClass ? `status-dot status-${state} ${extraClass}` : `status-dot status-${state}`;
    return `<span class="${className}" aria-hidden="true"></span>`;
}

function setAppsBackupLayout(isActive) {
    document.body.classList.toggle('apps-backup-full', !!isActive);
}

function setAppsLayout(isActive) {
    document.body.classList.toggle('apps-full', !!isActive);
}

function setWireGuardLayout(isActive) {
    document.body.classList.toggle('wireguard-full', !!isActive);
}

function setNasLayout(isActive) {
    document.body.classList.toggle('nas-full', !!isActive);
}

function getDemoRole() {
    const raw = (localStorage.getItem(DEMO_ROLE_STORAGE_KEY) || '').trim();
    return raw === DEMO_ROLE_ADMIN ? DEMO_ROLE_ADMIN : DEMO_ROLE_WORKER;
}

function normalizeDemoModulePermission(value) {
    const normalized = String(value || '').trim().toLowerCase();
    if (!normalized) return '';
    const aliases = {
        'module:kvm': DEMO_MODULES.KVM,
        'kvm': DEMO_MODULES.KVM,
        'kvm/vm': DEMO_MODULES.KVM,
        'vm': DEMO_MODULES.KVM,
        'module:wireguard': DEMO_MODULES.WIREGUARD,
        'wireguard': DEMO_MODULES.WIREGUARD,
        'wg': DEMO_MODULES.WIREGUARD,
        'module:apps': DEMO_MODULES.APPS,
        'apps': DEMO_MODULES.APPS,
        'module:apps-backup': DEMO_MODULES.APPS_BACKUP,
        'apps-backup': DEMO_MODULES.APPS_BACKUP,
        'apps_backup': DEMO_MODULES.APPS_BACKUP,
        'apps respaldo': DEMO_MODULES.APPS_BACKUP,
        'apps(desarrollador)': DEMO_MODULES.APPS_BACKUP,
        'backup': DEMO_MODULES.APPS_BACKUP,
        'module:domains': DEMO_MODULES.DOMAINS,
        'domains': DEMO_MODULES.DOMAINS,
        'dominios': DEMO_MODULES.DOMAINS,
        'module:openvpn': DEMO_MODULES.OPENVPN,
        'openvpn': DEMO_MODULES.OPENVPN
    };
    if (aliases[normalized]) return aliases[normalized];
    return DEMO_ALL_MODULES.includes(normalized) ? normalized : '';
}

function normalizeDemoModulePermissions(values) {
    const raw = Array.isArray(values)
        ? values
        : (typeof values === 'string' ? values.split(',') : []);
    const normalized = raw
        .map(item => normalizeDemoModulePermission(item))
        .filter(Boolean);
    return Array.from(new Set(normalized));
}

function getDemoPermissionsRaw() {
    try {
        const stored = localStorage.getItem(DEMO_PERMISSIONS_STORAGE_KEY);
        if (!stored) return null;
        const parsed = JSON.parse(stored);
        if (!Array.isArray(parsed)) return null;
        return normalizeDemoModulePermissions(parsed);
    } catch (error) {
        return null;
    }
}

function setDemoPermissions(permissions) {
    const normalized = normalizeDemoModulePermissions(permissions || []);
    localStorage.setItem(DEMO_PERMISSIONS_STORAGE_KEY, JSON.stringify(normalized));
    return normalized;
}

function getEffectiveModulePermissions() {
    if (isAdminRole()) {
        return [...DEMO_ALL_MODULES];
    }
    const explicit = getDemoPermissionsRaw();
    if (explicit !== null) {
        return explicit;
    }
    return [...DEMO_DEFAULT_WORKER_MODULES];
}

function hasModuleAccess(requiredModules) {
    if (isAdminRole()) return true;
    const required = normalizeDemoModulePermissions(requiredModules);
    if (!required.length) return true;
    const granted = new Set(getEffectiveModulePermissions());
    return required.some(item => granted.has(item));
}

function getFirstAllowedPanel() {
    if (hasModuleAccess([DEMO_MODULES.KVM])) return 'kvm';
    if (hasModuleAccess([DEMO_MODULES.WIREGUARD, DEMO_MODULES.OPENVPN])) return 'wireguard';
    if (hasModuleAccess([DEMO_MODULES.APPS])) return 'apps';
    if (hasModuleAccess([DEMO_MODULES.APPS_BACKUP])) return 'apps-backup';
    if (hasModuleAccess([DEMO_MODULES.DOMAINS])) return 'domains';
    return '';
}

function navigateToFirstAllowedPanel() {
    const panel = getFirstAllowedPanel();
    if (panel === 'kvm') {
        showKvmPanel();
        return;
    }
    if (panel === 'wireguard') {
        showOpenVPNPanel();
        return;
    }
    if (panel === 'apps') {
        showAppsPanel();
        return;
    }
    if (panel === 'apps-backup') {
        showAppsBackupPanel();
        return;
    }
    if (panel === 'domains') {
        showDomainsPanel();
        return;
    }
    showNotification('No tienes módulos habilitados para esta aplicación', 'warning');
}

function setDemoRole(role) {
    const nextRole = role === DEMO_ROLE_ADMIN ? DEMO_ROLE_ADMIN : DEMO_ROLE_WORKER;
    localStorage.setItem(DEMO_ROLE_STORAGE_KEY, nextRole);
    if (nextRole === DEMO_ROLE_ADMIN) {
        setDemoPermissions(DEMO_ALL_MODULES);
    } else if (getDemoPermissionsRaw() === null) {
        setDemoPermissions(DEMO_DEFAULT_WORKER_MODULES);
    }
    updateRoleBadge();
    updateApprovalBadge();
    refreshApprovalData({ notify: false }).catch(() => {});
    applyRoleRestrictions();
    closeRoleModal();
    showNotification(`Rol demo: ${nextRole === DEMO_ROLE_ADMIN ? 'Admin' : 'Trabajador'}`, 'success');
}

function isAdminRole() {
    return getDemoRole() === DEMO_ROLE_ADMIN;
}

function isWorkerRole() {
    return !isAdminRole();
}

function syncRoleClasses() {
    const isAdmin = isAdminRole();
    const root = document.documentElement;
    if (root) {
        root.classList.toggle('role-admin', isAdmin);
        root.classList.toggle('role-worker', !isAdmin);
    }
    const body = document.body;
    if (body) {
        body.classList.toggle('role-admin', isAdmin);
        body.classList.toggle('role-worker', !isAdmin);
    }
}

function isKvmPanelVisible() {
    const panels = ['layer0', 'layer1', 'layer2', 'layer3', 'layer4'];
    return panels.some(id => {
        const el = document.getElementById(id);
        return el && !el.classList.contains('hidden');
    });
}

function isAdminPanelVisible() {
    const panels = ['openvpnPanel', 'appsPanel', 'sftpEtlPanel', 'domainsPanel'];
    return panels.some(id => {
        const el = document.getElementById(id);
        return el && !el.classList.contains('hidden');
    });
}

function guardKvmAccess(options = {}) {
    if (hasModuleAccess([DEMO_MODULES.KVM])) {
        return true;
    }
    if (options.notify !== false) {
        showNotification('No tienes acceso al módulo KVM/VM', 'warning');
    }
    if (options.redirect !== false) {
        navigateToFirstAllowedPanel();
    }
    return false;
}

function guardAdminSection(sectionLabel) {
    if (isAdminRole()) {
        return true;
    }
    const label = sectionLabel ? ` ${sectionLabel}` : '';
    showNotification(`Solo el admin puede acceder a${label}`, 'warning');
    showAppsBackupPanel();
    return false;
}

function applyRoleRestrictions() {
    syncRoleClasses();
    const canKvm = hasModuleAccess([DEMO_MODULES.KVM]);
    const canWireGuard = hasModuleAccess([DEMO_MODULES.WIREGUARD, DEMO_MODULES.OPENVPN]);
    const canApps = hasModuleAccess([DEMO_MODULES.APPS]);
    const canDomains = hasModuleAccess([DEMO_MODULES.DOMAINS]);
    const canAppsBackup = hasModuleAccess([DEMO_MODULES.APPS_BACKUP]);
    const canSftpEtl = hasModuleAccess([DEMO_MODULES.APPS_BACKUP]);
    const kvmBtn = document.getElementById('kvmNavBtn');
    if (kvmBtn) {
        kvmBtn.style.display = canKvm ? 'inline-flex' : 'none';
    }
    const openvpnBtn = document.getElementById('openvpnNavBtn');
    if (openvpnBtn) {
        openvpnBtn.style.display = canWireGuard ? 'inline-flex' : 'none';
    }
    const appsBtn = document.getElementById('appsNavBtn');
    if (appsBtn) {
        appsBtn.style.display = canApps ? 'inline-flex' : 'none';
    }
    const domainsBtn = document.getElementById('domainsNavBtn');
    if (domainsBtn) {
        domainsBtn.style.display = canDomains ? 'inline-flex' : 'none';
    }
    const appsBackupBtn = document.getElementById('appsBackupNavBtn');
    if (appsBackupBtn) {
        appsBackupBtn.style.display = canAppsBackup ? 'inline-flex' : 'none';
    }
    const sftpEtlBtn = document.getElementById('sftpEtlNavBtn');
    if (sftpEtlBtn) {
        sftpEtlBtn.style.display = canSftpEtl ? 'inline-flex' : 'none';
    }
    const openvpnPanel = document.getElementById('openvpnPanel');
    if (openvpnPanel && !openvpnPanel.classList.contains('hidden') && !canWireGuard) {
        navigateToFirstAllowedPanel();
    }
    const appsPanel = document.getElementById('appsPanel');
    if (appsPanel && !appsPanel.classList.contains('hidden') && !canApps) {
        navigateToFirstAllowedPanel();
    }
    const appsBackupPanel = document.getElementById('appsBackupPanel');
    if (appsBackupPanel && !appsBackupPanel.classList.contains('hidden') && !canAppsBackup) {
        navigateToFirstAllowedPanel();
    }
    const sftpEtlPanel = document.getElementById('sftpEtlPanel');
    if (sftpEtlPanel && !sftpEtlPanel.classList.contains('hidden') && !canSftpEtl) {
        navigateToFirstAllowedPanel();
    }
    const domainsPanel = document.getElementById('domainsPanel');
    if (domainsPanel && !domainsPanel.classList.contains('hidden') && !canDomains) {
        navigateToFirstAllowedPanel();
    }
    if (isKvmPanelVisible() && !canKvm) {
        navigateToFirstAllowedPanel();
    }
}

function updateRoleBadge() {
    const badge = document.getElementById('roleBadge');
    if (!badge) return;
    const isAdmin = isAdminRole();
    badge.textContent = isAdmin ? 'Admin' : 'Trabajador';
    badge.classList.toggle('is-admin', isAdmin);
}

function normalizeApprovalValue(value, fallbackUnit = '') {
    if (value === null || value === undefined || value === '') return null;
    if (typeof value === 'number' && Number.isFinite(value)) {
        return { value, unit: fallbackUnit };
    }
    if (typeof value === 'string') {
        const numeric = Number(value);
        if (Number.isFinite(numeric)) {
            return { value: numeric, unit: fallbackUnit };
        }
    }
    if (typeof value === 'object' && value) {
        const numeric = Number(value.value);
        if (Number.isFinite(numeric)) {
            return { value: numeric, unit: value.unit || fallbackUnit };
        }
    }
    return null;
}

function cloneApprovalValue(value) {
    if (!value) return null;
    return { value: value.value, unit: value.unit || '' };
}

function normalizeApprovalMinutes(value) {
    const numeric = Number(value);
    if (!Number.isFinite(numeric)) return null;
    return Math.max(1, Math.round(numeric));
}

function normalizeApprovalRequest(item) {
    const base = item && typeof item === 'object' ? item : {};
    const context = base.context && typeof base.context === 'object' ? base.context : {};
    const requested = normalizeApprovalValue(base.requested || context.requested, context.unit || '');
    const approved = normalizeApprovalValue(base.approved || context.approved, requested?.unit || context.unit || '');
    const requestedMinutes = normalizeApprovalMinutes(base.requestedMinutes ?? context.requestedMinutes);
    const approvedMinutes = normalizeApprovalMinutes(base.approvedMinutes ?? context.approvedMinutes ?? requestedMinutes);
    return {
        ...base,
        context,
        kind: base.kind || context.kind || base.action || 'request',
        resource: base.resource || context.resource || '',
        vmName: base.vmName || context.vmName || '',
        requested,
        approved: approved || (requested ? cloneApprovalValue(requested) : null),
        requestedMinutes,
        approvedMinutes,
        batchId: base.batchId || context.batchId || ''
    };
}

function loadApprovalRequests() {
    return (approvalRequestsCache || []).map(item => normalizeApprovalRequest(item));
}

function loadApprovalDrafts() {
    try {
        const raw = localStorage.getItem(DEMO_APPROVAL_DRAFT_STORAGE_KEY);
        const parsed = raw ? JSON.parse(raw) : [];
        const items = Array.isArray(parsed) ? parsed : [];
        return items.map(item => normalizeApprovalRequest(item));
    } catch (error) {
        return [];
    }
}

function saveApprovalRequests(requests) {
    approvalRequestsCache = Array.isArray(requests)
        ? requests.map(item => normalizeApprovalRequest(item))
        : [];
}

function saveApprovalDrafts(requests) {
    localStorage.setItem(DEMO_APPROVAL_DRAFT_STORAGE_KEY, JSON.stringify(requests || []));
}

function getPendingApprovals() {
    return loadApprovalRequests().filter(item => item.status === 'pending');
}

function getPendingDrafts() {
    return loadApprovalDrafts().filter(item => item.status === 'draft' || item.status === 'pending');
}

function updateApprovalBadge() {
    const btn = document.getElementById('approvalBtn');
    const countEl = document.getElementById('approvalCount');
    const pending = isAdminRole()
        ? getPendingApprovals().length
        : (getPendingDrafts().length + getPendingApprovals().length);
    if (btn) {
        btn.style.display = 'inline-flex';
        const label = isAdminRole() ? 'Solicitudes' : 'Enviar solicitud';
        btn.dataset.label = label;
        btn.title = label;
        btn.setAttribute('aria-label', label);
    }
    if (countEl) {
        countEl.textContent = String(pending);
        countEl.classList.toggle('is-visible', pending > 0);
    }
}

function getCurrentAuthUserEmail() {
    try {
        const raw = localStorage.getItem('vmMonitorSessionBasic');
        if (!raw) return '';
        const parsed = JSON.parse(raw);
        return String(parsed?.user || '').trim().toLowerCase();
    } catch (error) {
        return '';
    }
}

function loadApprovalSeenState() {
    try {
        const raw = localStorage.getItem(APPROVAL_SEEN_STORAGE_KEY);
        const parsed = raw ? JSON.parse(raw) : {};
        return parsed && typeof parsed === 'object' ? parsed : {};
    } catch (error) {
        return {};
    }
}

function saveApprovalSeenState(state) {
    try {
        localStorage.setItem(APPROVAL_SEEN_STORAGE_KEY, JSON.stringify(state || {}));
    } catch (error) {
        // noop
    }
}

async function notifyApprovalStatusForWorker() {
    if (isAdminRole()) return;
    const userEmail = getCurrentAuthUserEmail();
    if (!userEmail) return;
    const seenState = loadApprovalSeenState();
    const seen = new Set(Array.isArray(seenState[userEmail]) ? seenState[userEmail] : []);
    const statuses = ['approved', 'rejected'];
    const unseen = [];
    for (const status of statuses) {
        try {
            const response = await fetch(`${API_BASE}/api/approvals?status=${encodeURIComponent(status)}`);
            const data = await response.json();
            if (!data.success) continue;
            const items = Array.isArray(data.items) ? data.items : [];
            items.forEach(item => {
                const id = String(item?.id || '').trim();
                if (!id) return;
                const key = `${status}:${id}`;
                if (!seen.has(key)) {
                    unseen.push({ status, item });
                    seen.add(key);
                }
            });
        } catch (error) {
            // noop
        }
    }
    if (unseen.length) {
        unseen
            .sort((a, b) => new Date(a.item?.createdAt || 0).getTime() - new Date(b.item?.createdAt || 0).getTime())
            .forEach(entry => {
                const label = getApprovalLabel(entry.item?.action);
                if (entry.status === 'approved') {
                    showNotification(`${label} autorizada`, 'success');
                } else {
                    showNotification(`${label} rechazada`, 'warning');
                }
            });
        seenState[userEmail] = Array.from(seen).slice(-500);
        saveApprovalSeenState(seenState);
    }
}

async function fetchApprovalRequestsFromServer(status = '') {
    const query = status ? `?status=${encodeURIComponent(status)}` : '';
    const response = await fetch(`${API_BASE}/api/approvals${query}`);
    const data = await response.json();
    if (!data.success) {
        throw new Error(data.error || 'No se pudieron cargar solicitudes');
    }
    approvalRequestsCache = Array.isArray(data.items)
        ? data.items.map(item => normalizeApprovalRequest(item))
        : [];
    return approvalRequestsCache;
}

async function refreshApprovalData(options = {}) {
    const opts = options || {};
    try {
        await fetchApprovalRequestsFromServer('pending');
    } catch (error) {
        if (opts.notify !== false) {
            showNotification(error.message || 'No se pudieron cargar solicitudes', 'error');
        }
    }
    if (!isAdminRole()) {
        await notifyApprovalStatusForWorker();
    }
    updateApprovalBadge();
}

function requestApproval(action, context = {}) {
    if (isAdminRole()) {
        return true;
    }
    const drafts = loadApprovalDrafts();
    const id = `req-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const draft = {
        id,
        action,
        context,
        status: 'draft',
        createdAt: new Date().toISOString()
    };
    drafts.push(normalizeApprovalRequest(draft));
    saveApprovalDrafts(drafts);
    updateApprovalBadge();
    showNotification('Agregado a la solicitud en lote', 'info');
    return false;
}

async function executeApprovedRequest(request) {
    if (!request || !request.action) {
        return false;
    }
    const context = request.context || {};
    if (request.action === 'deploy_test') {
        const vmName = context.vmName || '';
        const label = vmName ? `Desplegando test en ${vmName}...` : 'Desplegando test...';
        const overlay = document.getElementById('loadingOverlay');
        const overlayWasActive = !!overlay && overlay.classList.contains('active');
        if (!overlayWasActive) {
            showLoadingOverlay(label);
        }
        try {
            if (context.source === 'apps' && context.appId) {
                const result = await appsDeployTestRequest(context.appId, vmName);
                appsAppendOutput(`Despliegue test en ${result.vmName}: ${result.output || 'OK'}`, 'info');
                showNotification(`Despliegue test en ${result.vmName} ejecutado`, 'success');
                return true;
            }
            if (context.source === 'apps_backup') {
                const backupAppId = context.backupAppId || context.appId || '';
                const sourceAppId = context.sourceAppId || context.appId || '';
                const result = await appsBackupDeployTestRequest(backupAppId, sourceAppId, context.repoUrl || '', vmName, context.ref || '', {
                    profile: context.profile || '',
                    targetContainer: context.targetContainer || '',
                    targetPort: context.targetPort || 0
                });
                showNotification(`Despliegue test en ${result.vmName} ejecutado`, 'success');
                return true;
            }
        } finally {
            if (!overlayWasActive) {
                hideLoadingOverlay();
            }
        }
    }
    if (request.action === 'vm_resource') {
        const vmName = request.vmName || context.vmName || '';
        const resource = request.resource || context.resource || '';
        const approved = getApprovalApprovedValue(request) || getApprovalRequestedValue(request);
        if (!vmName || !resource || !approved) {
            return false;
        }
        await configureVmResourceRequest(vmName, resource, approved.value, approved.unit);
        showNotification(`Recursos actualizados en ${vmName}`, 'success');
        return true;
    }
    if (request.action === 'dev_access_create') {
        const appId = context.appId || '';
        const minutes = getApprovalApprovedMinutes(request) || getApprovalRequestedMinutes(request) || 60;
        if (!appId) return false;
        await appsCreateDevAccessRequest(appId, minutes, context.path || '', context.hiddenPaths || []);
        showNotification(`Acceso dev creado para ${appId}`, 'success');
        return true;
    }
    if (request.action === 'dev_access_revoke') {
        const appId = context.appId || '';
        if (!appId) return false;
        await appsRevokeDevAccessRequest(appId, context.sessionId || '');
        showNotification(`Acceso dev revocado para ${appId}`, 'success');
        return true;
    }
    if (request.action === 'domain_change') {
        await executeApprovedDomainChange(request);
        return true;
    }
    if (request.action === 'vm_control' && context.vmName && context.action) {
        await controlVM(context.vmName, context.action);
        return true;
    }
    return false;
}

function getApprovalLabel(action) {
    const map = {
        dev_access_create: 'Crear acceso VS Code',
        dev_access_revoke: 'Revocar acceso VS Code',
        deploy_test: 'Desplegar test',
        domain_change: 'Cambios de dominios',
        vm_resource: 'Ajuste de recursos',
        vm_control: 'Control de VM'
    };
    return map[action] || 'Solicitud';
}

function formatApprovalContext(context) {
    if (!context) return '';
    if (typeof context === 'string') return context;
    if (typeof context !== 'object') return '';
    const parts = Object.entries(context)
        .filter(([, value]) => {
            if (value === undefined || value === null) return false;
            if (typeof value === 'object') return false;
            return String(value).trim() !== '';
        })
        .map(([key, value]) => `${key}: ${value}`);
    return parts.join(' · ');
}

function formatApprovalValue(value) {
    if (!value) return '';
    const numeric = Number(value.value);
    if (!Number.isFinite(numeric)) return '';
    const unit = value.unit ? ` ${value.unit}` : '';
    return `${numeric}${unit}`;
}

function formatBatchId(batchId) {
    if (!batchId) return '';
    const text = String(batchId);
    return text.length > 8 ? text.slice(-8) : text;
}

function getApprovalRequestedValue(request) {
    return request?.requested || request?.context?.requested || null;
}

function getApprovalApprovedValue(request) {
    return request?.approved || request?.context?.approved || null;
}

function getApprovalRequestedMinutes(request) {
    return request?.requestedMinutes ?? request?.context?.requestedMinutes ?? null;
}

function getApprovalApprovedMinutes(request) {
    return request?.approvedMinutes ?? request?.context?.approvedMinutes ?? getApprovalRequestedMinutes(request);
}

function getApprovalInputConfig(request) {
    if (!request) return null;
    if (request.action === 'vm_resource') {
        const requested = getApprovalRequestedValue(request);
        const approved = getApprovalApprovedValue(request) || requested;
        if (!requested && !approved) return null;
        const unit = approved?.unit || requested?.unit || '';
        const value = approved?.value ?? requested?.value ?? '';
        const isMemory = request.resource === 'memory' || request.resource === 'ram';
        const step = isMemory ? 0.5 : 1;
        return {
            id: `approval-approved-${request.id}`,
            value,
            unit,
            min: 1,
            step
        };
    }
    if (request.action === 'dev_access_create') {
        const value = getApprovalApprovedMinutes(request) || getApprovalRequestedMinutes(request) || 60;
        return {
            id: `approval-minutes-${request.id}`,
            value,
            unit: 'min',
            min: 1,
            max: 1440,
            step: 1
        };
    }
    return null;
}

function applyApprovalEdits(request) {
    if (!request) return request;
    const updated = { ...request };
    if (request.action === 'vm_resource') {
        const config = getApprovalInputConfig(request);
        if (config) {
            const input = document.getElementById(config.id);
            const numeric = Number(input?.value);
            if (!Number.isFinite(numeric) || numeric <= 0) {
                throw new Error('Valor aprobado inválido');
            }
            updated.approved = { value: numeric, unit: config.unit };
        }
        return updated;
    }
    if (request.action === 'dev_access_create') {
        const config = getApprovalInputConfig(request);
        if (config) {
            const input = document.getElementById(config.id);
            const numeric = Number(input?.value);
            if (!Number.isFinite(numeric) || numeric < 1 || numeric > 1440) {
                throw new Error('Tiempo aprobado inválido');
            }
            updated.approvedMinutes = Math.round(numeric);
        }
        return updated;
    }
    return updated;
}

function toggleApprovalSelectAll(checked) {
    document.querySelectorAll('.approval-select').forEach(input => {
        input.checked = !!checked;
    });
}

function removeDraftRequest(requestId) {
    const drafts = loadApprovalDrafts();
    const updated = drafts.filter(item => item.id !== requestId);
    saveApprovalDrafts(updated);
    updateApprovalBadge();
    renderApprovalPanel();
}

function clearDraftRequests() {
    saveApprovalDrafts([]);
    updateApprovalBadge();
    renderApprovalPanel();
}

async function sendApprovalBatch() {
    const drafts = loadApprovalDrafts();
    if (!drafts.length) {
        showNotification('No hay solicitudes en lote', 'warning');
        return;
    }
    const batchId = `batch-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
    try {
        const response = await fetch(`${API_BASE}/api/approvals/batch`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ requests: drafts, batchId })
        });
        const data = await response.json();
        if (!data.success) {
            throw new Error(data.error || 'No se pudo enviar la solicitud');
        }
        saveApprovalDrafts([]);
        await refreshApprovalData({ notify: false });
        renderApprovalPanel();
        showNotification('Solicitud enviada al admin', 'success');
    } catch (error) {
        showNotification(error.message || 'No se pudo enviar la solicitud', 'error');
    }
}

function getSelectedApprovalIds() {
    return Array.from(document.querySelectorAll('.approval-select:checked'))
        .map(input => input.dataset.id)
        .filter(Boolean);
}

async function approveSelectedRequests() {
    const ids = getSelectedApprovalIds();
    if (!ids.length) {
        showNotification('Selecciona al menos una solicitud', 'warning');
        return;
    }
    await approveRequestsByIds(ids);
}

async function rejectSelectedRequests() {
    const ids = getSelectedApprovalIds();
    if (!ids.length) {
        showNotification('Selecciona al menos una solicitud', 'warning');
        return;
    }
    await rejectRequestsByIds(ids);
}

async function approveRequestsByIds(ids) {
    const requests = loadApprovalRequests();
    const idSet = new Set(ids);
    const now = new Date().toISOString();
    const toExecute = [];
    let editError = '';
    const updatedRequests = requests.map(item => {
        if (!idSet.has(item.id)) return item;
        try {
            const updated = applyApprovalEdits(item);
            updated.status = 'approved';
            updated.approvedAt = now;
            toExecute.push(updated);
            return updated;
        } catch (error) {
            editError = error.message || 'Error en aprobación';
            return item;
        }
    });
    if (editError) {
        showNotification(editError, 'error');
        return;
    }
    if (!toExecute.length) {
        showNotification('No hay solicitudes válidas para aprobar', 'warning');
        return;
    }
    try {
        const response = await fetch(`${API_BASE}/api/approvals/approve`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ids })
        });
        const data = await response.json();
        if (!data.success) {
            throw new Error(data.error || 'No se pudo aprobar solicitudes');
        }
        const idSetApproved = new Set(ids.map(id => String(id)));
        approvalRequestsCache = updatedRequests.filter(item => !(idSetApproved.has(String(item.id || '')) && item.status === 'approved'));
        updateApprovalBadge();
        renderApprovalPanel();
    } catch (error) {
        showNotification(error.message || 'No se pudo aprobar solicitudes', 'error');
        return;
    }
    let failures = 0;
    const shouldShowOverlay = toExecute.some(item => item.action === 'deploy_test');
    if (shouldShowOverlay) {
        showLoadingOverlay('Autorizando despliegue...');
    }
    try {
        for (const request of toExecute) {
            try {
                const executed = await executeApprovedRequest(request);
                if (!executed) {
                    failures += 1;
                }
            } catch (error) {
                failures += 1;
            }
        }
    } finally {
        if (shouldShowOverlay) {
            hideLoadingOverlay();
        }
    }
    if (failures) {
        showNotification(`Aprobadas, pero ${failures} solicitud(es) no se pudieron ejecutar`, 'warning');
    } else {
        showNotification('Solicitudes autorizadas', 'success');
    }
}

async function rejectRequestsByIds(ids) {
    try {
        const response = await fetch(`${API_BASE}/api/approvals/reject`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ids })
        });
        const data = await response.json();
        if (!data.success) {
            throw new Error(data.error || 'No se pudo rechazar solicitudes');
        }
        const idSet = new Set(ids.map(id => String(id)));
        approvalRequestsCache = loadApprovalRequests().filter(item => !idSet.has(String(item.id || '')));
        updateApprovalBadge();
        renderApprovalPanel();
        showNotification('Solicitudes rechazadas', 'success');
    } catch (error) {
        showNotification(error.message || 'No se pudo rechazar solicitudes', 'error');
    }
}

function renderApprovalPanel() {
    const container = document.getElementById('approvalList');
    if (!container) return;
    if (!isAdminRole()) {
        const drafts = getPendingDrafts();
        const pendingServer = getPendingApprovals();
        if (!drafts.length && !pendingServer.length) {
            container.innerHTML = '<div class="card-description">No hay solicitudes en lote.</div>';
            return;
        }
        container.innerHTML = `
            ${pendingServer.length ? `
                <div class="approval-toolbar">
                    <div class="approval-toolbar-title">Solicitudes enviadas (pendiente admin)</div>
                </div>
                <div class="approval-list" style="margin-bottom:12px;">
                    ${pendingServer.map(item => {
                        const title = getApprovalLabel(item.action);
                        const meta = formatApprovalContext(item.context);
                        const created = item.createdAt ? new Date(item.createdAt).toLocaleString('es-ES') : '';
                        const requestedValue = getApprovalRequestedValue(item);
                        const requestedMinutes = getApprovalRequestedMinutes(item);
                        const requestedLabel = requestedValue
                            ? `Solicitado: ${formatApprovalValue(requestedValue)}`
                            : (requestedMinutes ? `Solicitado: ${requestedMinutes} min` : '');
                        return `
                            <div class="approval-item">
                                <div class="approval-item-header">
                                    <div class="approval-item-title">${title}</div>
                                </div>
                                ${meta ? `<div class="approval-item-meta">${appsEscapeHtml(meta)}</div>` : ''}
                                ${requestedLabel ? `<div class="approval-item-meta">${appsEscapeHtml(requestedLabel)}</div>` : ''}
                                ${created ? `<div class="approval-item-meta">Enviado: ${created}</div>` : ''}
                            </div>
                        `;
                    }).join('')}
                </div>
            ` : ''}
            <div class="approval-toolbar">
                <div class="approval-toolbar-title">Solicitud en lote</div>
                <div class="approval-toolbar-actions">
                    <button class="control-btn btn-secondary btn-small" type="button" onclick="clearDraftRequests()">Limpiar</button>
                    <button class="control-btn btn-primary btn-small" type="button" onclick="sendApprovalBatch()">Enviar lote</button>
                </div>
            </div>
            <div class="approval-list">
                ${drafts.map(item => {
                    const title = getApprovalLabel(item.action);
                    const meta = formatApprovalContext(item.context);
                    const created = item.createdAt ? new Date(item.createdAt).toLocaleString('es-ES') : '';
                    const detailParts = [];
                    if (item.vmName) detailParts.push(`VM: ${item.vmName}`);
                    if (item.resource) {
                        const resourceLabel = item.resource === 'memory' || item.resource === 'ram'
                            ? 'RAM'
                            : (item.resource === 'cpu' || item.resource === 'vcpu' ? 'CPU' : item.resource);
                        detailParts.push(`Recurso: ${resourceLabel}`);
                    }
                    const detailLine = detailParts.join(' · ');
                    const requestedValue = getApprovalRequestedValue(item);
                    const requestedMinutes = getApprovalRequestedMinutes(item);
                    const requestedLabel = requestedValue
                        ? `Solicitado: ${formatApprovalValue(requestedValue)}`
                        : (requestedMinutes ? `Solicitado: ${requestedMinutes} min` : '');
                    return `
                        <div class="approval-item">
                            <div class="approval-item-header">
                                <div class="approval-item-title">${title}</div>
                                <button class="control-btn btn-secondary btn-small" type="button" onclick="removeDraftRequest('${item.id}')">Quitar</button>
                            </div>
                            ${detailLine ? `<div class="approval-item-meta">${appsEscapeHtml(detailLine)}</div>` : ''}
                            ${meta ? `<div class="approval-item-meta">${appsEscapeHtml(meta)}</div>` : ''}
                            ${requestedLabel ? `<div class="approval-item-meta">${appsEscapeHtml(requestedLabel)}</div>` : ''}
                            ${created ? `<div class="approval-item-meta">Agregado: ${created}</div>` : ''}
                        </div>
                    `;
                }).join('')}
            </div>
        `;
        return;
    }
    const pending = getPendingApprovals();
    if (!pending.length) {
        container.innerHTML = '<div class="card-description">No hay solicitudes pendientes.</div>';
        return;
    }
    container.innerHTML = `
        <div class="approval-toolbar">
            <label class="approval-select-all">
                <input type="checkbox" id="approvalSelectAll" onchange="toggleApprovalSelectAll(this.checked)">
                Seleccionar todas
            </label>
            <div class="approval-toolbar-actions">
                <button class="control-btn btn-secondary btn-small" type="button" onclick="rejectSelectedRequests()">Rechazar seleccionadas</button>
                <button class="control-btn btn-primary btn-small" type="button" onclick="approveSelectedRequests()">Aprobar seleccionadas</button>
            </div>
        </div>
        <div class="approval-list">
            ${pending.map(item => {
                const title = getApprovalLabel(item.action);
                const meta = formatApprovalContext(item.context);
                const created = item.createdAt ? new Date(item.createdAt).toLocaleString('es-ES') : '';
                const batchText = item.batchId ? `Lote: ${formatBatchId(item.batchId)}` : '';
                const detailParts = [];
                if (item.vmName) detailParts.push(`VM: ${item.vmName}`);
                if (item.resource) {
                    const resourceLabel = item.resource === 'memory' || item.resource === 'ram'
                        ? 'RAM'
                        : (item.resource === 'cpu' || item.resource === 'vcpu' ? 'CPU' : item.resource);
                    detailParts.push(`Recurso: ${resourceLabel}`);
                }
                const detailLine = detailParts.join(' · ');
                const requestedValue = getApprovalRequestedValue(item);
                const requestedMinutes = getApprovalRequestedMinutes(item);
                const requestedLabel = requestedValue
                    ? `Solicitado: ${formatApprovalValue(requestedValue)}`
                    : (requestedMinutes ? `Solicitado: ${requestedMinutes} min` : '');
                const inputConfig = getApprovalInputConfig(item);
                const inputHtml = inputConfig ? `
                    <div class="approval-item-inputs">
                        <label>
                            Aprobar
                            <input type="number" id="${inputConfig.id}" value="${appsEscapeHtml(String(inputConfig.value))}"
                                min="${inputConfig.min}" ${inputConfig.max ? `max="${inputConfig.max}"` : ''} step="${inputConfig.step}">
                            <span class="approval-input-unit">${appsEscapeHtml(inputConfig.unit)}</span>
                        </label>
                    </div>
                ` : '';
                return `
                    <div class="approval-item">
                        <div class="approval-item-header">
                            <label class="approval-item-select">
                                <input type="checkbox" class="approval-select" data-id="${item.id}">
                            </label>
                            <div class="approval-item-title">${title}</div>
                        </div>
                        ${detailLine ? `<div class="approval-item-meta">${appsEscapeHtml(detailLine)}</div>` : ''}
                        ${batchText ? `<div class="approval-item-meta">${appsEscapeHtml(batchText)}</div>` : ''}
                        ${meta ? `<div class="approval-item-meta">${appsEscapeHtml(meta)}</div>` : ''}
                        ${requestedLabel ? `<div class="approval-item-meta">${appsEscapeHtml(requestedLabel)}</div>` : ''}
                        ${created ? `<div class="approval-item-meta">Solicitado: ${created}</div>` : ''}
                        ${inputHtml}
                        <div class="approval-item-actions">
                            <button class="control-btn btn-secondary btn-small" type="button" onclick="rejectRequestsByIds(['${item.id}'])">Rechazar</button>
                            <button class="control-btn btn-primary btn-small" type="button" onclick="approveRequest('${item.id}')">Autorizar</button>
                        </div>
                    </div>
                `;
            }).join('')}
        </div>
    `;
}

async function approveRequest(requestId) {
    await approveRequestsByIds([requestId]);
}

async function openApprovalPanel() {
    await refreshApprovalData({ notify: false });
    renderApprovalPanel();
    const panel = document.getElementById('approvalPanel');
    if (panel) {
        panel.classList.add('active');
    }
}

function closeApprovalPanel(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const panel = document.getElementById('approvalPanel');
    if (panel) {
        panel.classList.remove('active');
    }
}

function openRoleModal() {
    const modal = document.getElementById('roleModal');
    if (modal) {
        modal.classList.add('active');
    }
}

function closeRoleModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('roleModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

const WG_DEVOPS_DEMO_CONFIG = {
    vmName: 'sapflowfront',
    host: '10.90.0.176',
    user: 'develop',
    password: 'CHANGE_ME',
    sudoPassword: 'CHANGE_ME',
    repoPath: '/home/develop/github-minio',
    composeFile: '/home/develop/github-minio/docker-compose.yml',
    container: 'github-minio-minio-1'
};
let wgDemoLastPid = null;
let wgDemoSelectedContainer = '';

// Inicialización
async function initializeVmMonitorApp() {
    updateTimestamp();
    setInterval(updateTimestamp, 1000);
    updateRoleBadge();
    await refreshApprovalData({ notify: false });
    setInterval(() => {
        refreshApprovalData({ notify: false }).catch(() => {});
    }, 15000);
    await loadRealData();
    const initialPanel = getFirstAllowedPanel();
    if (initialPanel === 'kvm') {
        renderLayer0();
    } else if (initialPanel === 'wireguard') {
        showOpenVPNPanel();
    } else if (initialPanel === 'apps') {
        showAppsPanel();
    } else if (initialPanel === 'apps-backup') {
        showAppsBackupPanel();
    } else if (initialPanel === 'domains') {
        showDomainsPanel();
    } else {
        document.querySelectorAll('.content-panel').forEach(panel => panel.classList.add('hidden'));
        showNotification('No tienes módulos habilitados para esta aplicación', 'warning');
    }
    applyRoleRestrictions();
}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initializeVmMonitorApp);
} else {
    initializeVmMonitorApp();
}

// Cargar datos reales del servidor
async function loadRealData() {
    try {
        console.log('Cargando datos reales desde:', API_BASE);
        
        // Cargar KVMs
        const kvmsResponse = await fetch(`${API_BASE}/api/kvms`);
        if (!kvmsResponse.ok) {
            throw new Error(`HTTP error! status: ${kvmsResponse.status}`);
        }
        const kvmsData = await kvmsResponse.json();
        
        console.log('KVMs recibidos:', kvmsData);
        
        if (kvmsData.success) {
            appData.kvms = kvmsData.kvms;
            console.log('KVMs asignados:', appData.kvms);
        }
        
        // Cargar VMs
        const vmsResponse = await fetch(`${API_BASE}/api/vms`);
        if (!vmsResponse.ok) {
            throw new Error(`HTTP error! status: ${vmsResponse.status}`);
        }
        const vmsData = await vmsResponse.json();
        
        console.log('VMs recibidos:', vmsData);
        
        if (vmsData.success) {
            // Organizar VMs por KVM
            appData.vms = {};
            appData.vms[vmsData.kvmId] = vmsData.vms;
            console.log('VMs organizados:', appData.vms);
        }
        
        console.log('Datos cargados exitosamente:', appData);
    } catch (error) {
        console.error('Error cargando datos reales:', error);
        console.log('Usando datos iniciales como fallback');
    }
}

// Actualizar timestamp
function updateTimestamp() {
    const now = new Date();
    const timeElement = document.getElementById('currentTime');
    if (timeElement) {
        timeElement.textContent = 
        now.toLocaleString('es-ES', { 
            year: 'numeric', 
            month: '2-digit', 
            day: '2-digit', 
            hour: '2-digit', 
            minute: '2-digit',
            second: '2-digit'
        });
    }
}

function getVmDomId(vmName) {
    return String(vmName || '').replace(/[^a-zA-Z0-9_-]/g, '_');
}

// Navegar a una capa específica
function goToLayer(layer) {
    currentLayer = layer;
    setAppsBackupLayout(false);
    setAppsLayout(false);
    setWireGuardLayout(false);
    setNasLayout(false);
    
    // Limpiar intervalos de OpenVPN si se cambia de panel
    if (openvpnUpdateInterval) {
        clearInterval(openvpnUpdateInterval);
        openvpnUpdateInterval = null;
    }
    
    // Ocultar todos los paneles
    document.querySelectorAll('.content-panel').forEach(panel => {
        panel.classList.add('hidden');
    });
    
    // Mostrar el panel correspondiente
    const panel = document.getElementById(`layer${layer}`);
    if (panel) {
        panel.classList.remove('hidden');
    }
    
    // Ocultar panel de OpenVPN si no es el activo
    const openvpnPanel = document.getElementById('openvpnPanel');
    if (openvpnPanel && layer !== 'openvpn') {
        openvpnPanel.classList.add('hidden');
    }
    
    // Actualizar breadcrumb
    updateBreadcrumb();
}

// Actualizar breadcrumb
function updateBreadcrumb() {
    const breadcrumb = document.getElementById('breadcrumb');
    if (!breadcrumb) return;
    
    let html = '';
    if (currentLayer >= 0) {
        html += `<span class="breadcrumb-item ${currentLayer === 0 ? 'active' : ''}" onclick="goToLayer(0)">KVM Hosts</span>`;
    }
    if (currentLayer >= 1 && currentKVM) {
        html += `<span class="breadcrumb-separator">/</span>`;
        html += `<span class="breadcrumb-item ${currentLayer === 1 ? 'active' : ''}" onclick="goBackToLayer(1)">VMs</span>`;
    }
    if (currentLayer >= 2 && currentVM) {
        html += `<span class="breadcrumb-separator">/</span>`;
        html += `<span class="breadcrumb-item ${currentLayer === 2 ? 'active' : ''}">Config</span>`;
    }
    
    breadcrumb.innerHTML = html;
}

// Renderizar sidebar según la capa actual
function renderSidebar() {
    const sidebarContent = document.getElementById('sidebarContent');
    if (!sidebarContent) return;
    
    if (currentLayer === 0) {
        // Mostrar lista de KVMs
        const kvms = appData.kvms || [];
        sidebarContent.innerHTML = kvms.map((kvm, index) => `
            <div class="sidebar-item ${currentKVM === kvm.id ? 'active' : ''}" 
                 onclick="selectKVM('${kvm.id}', ${index})">
                <span class="sidebar-item-name">${kvm.name}</span>
                <span class="sidebar-item-badge ${kvm.status === 'online' ? 'badge-success' : 'badge-warning'}">${kvm.status}</span>
            </div>
        `).join('');
    } else if (currentLayer === 1 && currentKVM) {
        // Mostrar lista de VMs
        const vms = (appData.vms && appData.vms[currentKVM]) ? appData.vms[currentKVM] : [];
        sidebarContent.innerHTML = vms.map((vm, index) => {
            const vmId = vm.id || vm.name;
            const alerts = vmAlerts[vmId] || [];
            const hasAlerts = alerts.length > 0;
            const isOffline = vm.status === 'offline';
            
            return `
            <div class="sidebar-item ${currentVM === vmId ? 'active' : ''}" 
                 onclick="selectVM('${vmId}', ${index})">
                <div style="display: flex; align-items: center; gap: 8px; flex: 1;">
                    <span class="sidebar-item-name">${vm.name}</span>
                    ${hasAlerts ? `
                        <span class="alert-icon" onclick="event.stopPropagation(); showVMAlerts('${vmId}')" title="Ver alertas (${alerts.length})">
                            ${renderIcon('alert-triangle', 'icon-sm')}
                        </span>
                    ` : ''}
                    ${isOffline ? `
                        <button class="sidebar-start-btn" onclick="event.stopPropagation(); controlVM('${vm.name}', 'start')" title="Iniciar VM">
                            ${renderIcon('play', 'icon-sm')}
                        </button>
                    ` : ''}
                </div>
                <span class="sidebar-item-badge ${vm.status === 'online' ? 'badge-success' : vm.status === 'offline' ? 'badge-secondary' : 'badge-warning'}">${vm.status}</span>
            </div>
        `;
        }).join('');
    } else {
        sidebarContent.innerHTML = '';
    }
}

// Renderizar Capa 0: Máquinas KVM Físicas
function renderLayer0() {
    if (!guardKvmAccess()) {
        return;
    }
    currentLayer = 0;
    currentKVM = null;
    currentVM = null;
    
    goToLayer(0);
    renderSidebar();
    
    const contentArea = document.getElementById('kvmContent');
    if (!contentArea) return;
    
    const kvms = appData.kvms || [];
    
    if (kvms.length === 0) {
        contentArea.innerHTML = '<div class="card-description">No hay máquinas KVM disponibles</div>';
        return;
    }
    
    // Mostrar información de KVMs en grid
    contentArea.innerHTML = `
        <div class="card-grid">
            ${kvms.map((kvm, index) => `
                <div class="card">
                    <div class="card-header">
                        <div class="card-title">${kvm.name}</div>
                        <div style="display: flex; gap: 8px; align-items: center;">
                            <button class="info-btn" onclick="event.stopPropagation(); showKVMInfo('${kvm.id}')" title="Ver información detallada de ${kvm.name}">
                                ${renderIcon('info', 'icon-sm')} Info
                            </button>
                            <span class="card-badge ${kvm.status === 'online' ? 'badge-success' : 'badge-warning'}">${kvm.status}</span>
                        </div>
                    </div>
                    <div class="card-description">${kvm.description || 'Sin descripción'}</div>
                    <div class="card-meta">
                        <span>IP: ${kvm.ip || 'N/A'}</span>
                        <span>${renderIcon('arrow-right', 'icon-xs')}</span>
                    </div>
                    <div class="card-meta">
                        <span>CPU: ${kvm.cpu || 'N/A'}</span>
                        <span>RAM: ${kvm.ram || 'N/A'}</span>
                    </div>
                    <div style="margin-top: 12px; padding-top: 12px; border-top: 1px solid var(--border-color);">
                        <button class="control-btn btn-primary" style="width: 100%;" onclick="event.stopPropagation(); selectKVM('${kvm.id}', ${index})">
                            Ver Máquinas Virtuales ${renderIcon('arrow-right', 'icon-xs')}
                        </button>
                    </div>
                </div>
            `).join('')}
        </div>
    `;
}

// Seleccionar KVM
function selectKVM(kvmId, tabIndex) {
    if (!guardKvmAccess()) {
        return;
    }
    currentKVM = kvmId;
    currentVM = null;
    currentLayer = 1;
    
    goToLayer(1);
    renderSidebar();
    
    const kvms = appData.kvms || [];
    const kvm = kvms.find(k => k.id === kvmId);
    
    if (!kvm) {
        console.error(`KVM ${kvmId} no encontrado`);
        return;
    }
    
    // Actualizar título
    const title = document.getElementById('layer1Title');
    if (title) {
        title.textContent = `Máquinas Virtuales - ${kvm.name}`;
    }
    
    // Cargar VMs para este KVM
    renderVMsForKVM(kvmId);
}

// Renderizar VMs para un KVM específico
async function renderVMsForKVM(kvmId) {
    const contentArea = document.getElementById('vmContent');
    if (!contentArea) return;
    
    const vms = (appData.vms && appData.vms[kvmId]) ? appData.vms[kvmId] : [];
    const canCreateVm = isAdminRole();
    
    if (vms.length === 0 && !canCreateVm) {
        contentArea.innerHTML = '<div class="card-description">No hay máquinas virtuales disponibles para este KVM</div>';
        return;
    }
    
    // Detectar alertas para todas las VMs
    for (const vm of vms) {
        await detectVMAlerts(vm);
    }
    renderSidebar(); // Actualizar sidebar para mostrar alertas
    
    // Mostrar grid de VMs
    contentArea.innerHTML = `
        <div class="card-grid">
            ${vms.map((vm, index) => `
                <div class="card" onclick="selectVM('${vm.id || vm.name}', ${index})">
                    <div class="card-header">
                        <div class="card-title">${vm.name}</div>
                        <span class="card-badge ${vm.status === 'online' ? 'badge-success' : vm.status === 'offline' ? 'badge-secondary' : 'badge-warning'}">${vm.status}</span>
                    </div>
                    <div class="card-description">${vm.description || 'Sin descripción'}</div>
                    <div class="card-meta">
                        <span>IP: ${vm.ip || 'N/A'}</span>
                        <span>→</span>
                    </div>
                    <div class="card-meta">
                        <span>CPU: ${vm.cpu || 'N/A'}</span>
                        <span>RAM: ${vm.ram || 'N/A'}</span>
                    </div>
                    ${vm.wireguardNetwork ? `
                        <div class="card-meta">
                            <span>WireGuard: ${vm.wireguardNetwork}</span>
                            <span>${(vm.wireguardAllowedIPs || []).join(', ') || 'Pendiente'}</span>
                        </div>
                    ` : ''}
                    ${((Array.isArray(vm.nasVolumes) && vm.nasVolumes.length) || vm.nasVolume) ? `
                        <div class="card-meta">
                            <span>NAS: ${Array.isArray(vm.nasVolumes) && vm.nasVolumes.length ? vm.nasVolumes.join(', ') : vm.nasVolume}</span>
                            <span>${vm.nasMountHint || vm.nasVirtiofsTag || 'adjunto'}</span>
                        </div>
                    ` : ''}
                </div>
            `).join('')}
            ${canCreateVm ? `
                <div class="card vm-create-card" onclick="openCreateVmModal('${kvmId}')">
                    <div class="vm-create-card-content">
                        <div class="vm-create-card-icon">${renderIcon('plus', 'icon-xl')}</div>
                        <div class="vm-create-card-title">Crear VM Debian</div>
                        <div class="vm-create-card-subtitle">Nombre, recursos y red WireGuard obligatoria</div>
                    </div>
                </div>
            ` : ''}
        </div>
    `;
    
}

async function loadCreateVmWireGuardNetworks() {
    const response = await fetch(`${API_BASE}/api/openvpn/servers`);
    if (!response.ok) {
        throw new Error(`No se pudieron cargar redes WireGuard (${response.status})`);
    }
    const data = await response.json();
    if (!data.success) {
        throw new Error(data.error || 'No se pudieron cargar redes WireGuard');
    }
    vmCreateWireGuardNetworks = (data.servers || [])
        .map(item => ({
            name: String(item?.name || '').trim(),
            cidr: String(item?.server || item?.ipAddress || '').trim()
        }))
        .filter(item => item.name);
    return vmCreateWireGuardNetworks;
}

async function loadCreateVmNasVolumes() {
    const response = await fetch(`${API_BASE}/api/nas/volumes`);
    if (!response.ok) {
        throw new Error(`No se pudieron cargar volúmenes NAS (${response.status})`);
    }
    const data = await response.json();
    if (!data.success) {
        throw new Error(data.error || 'No se pudieron cargar volúmenes NAS');
    }
    vmCreateNasVolumes = Array.isArray(data.volumes)
        ? data.volumes.map(item => ({
            name: String(item?.name || '').trim(),
            mountPoint: String(item?.mountPoint || '').trim(),
            hostPath: String(item?.hostPath || '').trim(),
            requestedSizeGB: Number(item?.requestedSizeGB || 0) || 0
        })).filter(item => item.name)
        : [];
    return vmCreateNasVolumes;
}

function renderCreateVmModalBody(kvmId) {
    const modalBody = document.getElementById('createVmModalBody');
    if (!modalBody) return;
    const hasNetworks = vmCreateWireGuardNetworks.length > 0;
    const compatibleNasVolumes = vmCreateNasVolumes.filter(item => item.hostPath && !item.hostPath.startsWith('/var/lib/docker/'));
    const hasNasVolumes = compatibleNasVolumes.length > 0;
    const networkOptions = vmCreateWireGuardNetworks
        .map(network => `<option value="${network.name}">${network.name}${network.cidr ? ` (${network.cidr})` : ''}</option>`)
        .join('');
    const nasOptions = compatibleNasVolumes
        .map(volume => `<option value="${appsEscapeHtml(volume.name)}">${appsEscapeHtml(volume.name)}${volume.hostPath ? ` (${appsEscapeHtml(volume.hostPath)})` : ''}</option>`)
        .join('');

    modalBody.innerHTML = `
        <div class="form-group">
            <label for="createVmName">Nombre de VM</label>
            <input id="createVmName" type="text" placeholder="debian12-mi-vm" autocomplete="off">
            <small style="color: var(--text-secondary);">Solo letras, números, punto, guion o guion bajo.</small>
        </div>
        <div class="create-vm-form-grid">
            <div class="form-group">
                <label for="createVmCpu">vCPU</label>
                <input id="createVmCpu" type="number" min="1" max="32" value="2">
            </div>
            <div class="form-group">
                <label for="createVmRam">RAM (MB)</label>
                <input id="createVmRam" type="number" min="1024" max="131072" value="4096">
            </div>
            <div class="form-group">
                <label for="createVmDisk">Disco (GB)</label>
                <input id="createVmDisk" type="number" min="20" max="2048" value="40">
            </div>
        </div>
        <div class="form-group">
            <label for="createVmWireGuardNetwork">Red WireGuard (obligatorio)</label>
            <select id="createVmWireGuardNetwork">
                <option value="">Seleccionar red...</option>
                ${networkOptions}
            </select>
            ${!hasNetworks ? '<small style="color: var(--danger-color);">No hay redes WireGuard disponibles. Crea una red primero.</small>' : ''}
        </div>
        <div class="form-group">
            <label for="createVmNasVolume">Volumen NAS externo (opcional, tipo pendrive compartido)</label>
            <select id="createVmNasVolume">
                <option value="">Seleccionar volumen...</option>
                ${nasOptions}
            </select>
            ${!hasNasVolumes ? '<small style="color: var(--text-secondary);">No hay volúmenes NAS compatibles disponibles ahora. La VM igual se puede crear.</small>' : ''}
            ${(vmCreateNasVolumes.length > compatibleNasVolumes.length) ? '<small style="color: var(--text-secondary);">Algunos volúmenes internos de Docker fueron ocultados porque no sirven como almacenamiento NAS para VMs.</small>' : ''}
        </div>
        <div class="form-group">
            <label for="createVmSshUser">Usuario SSH (detalle obligatorio)</label>
            <input id="createVmSshUser" type="text" placeholder="vmadmin" autocomplete="off" value="vmadmin">
        </div>
        <div class="create-vm-form-grid">
            <div class="form-group">
                <label for="createVmSshPassword">Contraseña SSH</label>
                <input id="createVmSshPassword" type="password" placeholder="Contraseña de la VM" autocomplete="new-password">
            </div>
            <div class="form-group">
                <label for="createVmSshSudoPassword">Contraseña sudo (opcional)</label>
                <input id="createVmSshSudoPassword" type="password" placeholder="Si vacío, usa la SSH" autocomplete="new-password">
            </div>
        </div>
        <small style="color: var(--text-secondary); margin-top: -8px; display: block;">Se guardarán para esta VM y se mostrarán en el detalle al finalizar.</small>
        <input id="createVmKvmId" type="hidden" value="${kvmId}">
        <div class="form-actions">
            <button type="button" class="control-btn btn-secondary" onclick="closeCreateVmModal()">Cancelar</button>
            <button type="button" class="control-btn btn-primary" id="createVmSubmitBtn" onclick="submitCreateVm()" ${hasNetworks ? '' : 'disabled'}>
                Crear VM
            </button>
        </div>
    `;
}

async function openCreateVmModal(kvmId) {
    if (!isAdminRole()) {
        showNotification('Solo admin puede crear máquinas virtuales', 'warning');
        return;
    }
    const modal = document.getElementById('createVmModal');
    if (!modal) return;
    try {
        showLoadingOverlay('Cargando redes y volúmenes...');
        await Promise.all([loadCreateVmWireGuardNetworks(), loadCreateVmNasVolumes()]);
        renderCreateVmModalBody(kvmId);
        modal.classList.add('active');
    } catch (error) {
        showNotification(error.message || 'No se pudo abrir el formulario de creación', 'error');
    } finally {
        hideLoadingOverlay();
    }
}

function closeCreateVmModal(event) {
    if (event && event.target && event.target.id !== 'createVmModal') return;
    const modal = document.getElementById('createVmModal');
    if (!modal) return;
    modal.classList.remove('active');
}

function showCreateVmResultModal(result = {}) {
    const modalId = 'createVmResultModal';
    const oldModal = document.getElementById(modalId);
    if (oldModal) oldModal.remove();

    const vm = result?.vm || {};
    const wireguard = result?.wireguard || result?.assignment || {};
    const nas = result?.nas || {};
    const warning = String(result?.warning || '').trim();
    const credentials = result?.credentials || null;
    const wgHostFromAllowedIps = Array.isArray(wireguard?.wireguardAllowedIPs)
        ? wireguard.wireguardAllowedIPs
            .map(item => String(item || '').split('/')[0].trim())
            .find(item => /^\d{1,3}(\.\d{1,3}){3}$/.test(item))
        : '';
    const vmDetectedIp = (vm?.ip && vm.ip !== 'N/A') ? String(vm.ip) : '';
    const safeVmName = appsEscapeHtml(vm?.name || 'N/A');
    const safeVmId = appsEscapeHtml(vm?.id || 'N/A');
    const safeVmIp = appsEscapeHtml(vmDetectedIp || 'N/A');
    const safeVmStatus = appsEscapeHtml(vm?.status || 'N/A');
    const safeWgName = appsEscapeHtml(wireguard?.wireguardNetwork || 'N/A');
    const safeWgIps = appsEscapeHtml((wireguard?.wireguardAllowedIPs || []).join(', ') || 'N/A');
    const safeNasVolume = appsEscapeHtml(nas?.volumeName || vm?.nasVolume || 'N/A');
    const safeNasTag = appsEscapeHtml(nas?.virtiofsTag || vm?.nasVirtiofsTag || 'N/A');
    const safeNasMountHint = appsEscapeHtml(nas?.mountHint || vm?.nasMountHint || 'N/A');

    const hasCreds = !!(credentials?.user && credentials?.password);
    const credUser = hasCreds ? String(credentials.user) : '';
    const credPassword = hasCreds ? String(credentials.password || '') : '';
    const credSudo = hasCreds ? String(credentials.sudoPassword || credentials.password || '') : '';
    const credHost = hasCreds ? String(credentials.ip || wgHostFromAllowedIps || vmDetectedIp || '') : '';

    const unique = String(Date.now());
    const userInputId = `createVmCredUser_${unique}`;
    const passInputId = `createVmCredPass_${unique}`;
    const sudoInputId = `createVmCredSudo_${unique}`;
    const hostInputId = `createVmCredHost_${unique}`;

    const modalHtml = `
        <div class="modal-overlay" id="${modalId}" onclick="closeCreateVmResultModal(event)">
            <div class="modal-content modal-large" onclick="event.stopPropagation()">
                <div class="modal-header">
                    <h3>VM creada: ${safeVmName}</h3>
                    <button class="modal-close" onclick="closeCreateVmResultModal()">&times;</button>
                </div>
                <div class="modal-body">
                    ${warning ? `<div class="sftp-alert sftp-alert-warning" style="margin-bottom:12px;">${appsEscapeHtml(warning)}</div>` : ''}
                    <div class="modal-info-section vm-create-result-grid">
                        <div class="modal-info-item">
                            <span class="modal-info-label">ID</span>
                            <span class="modal-info-value">${safeVmId}</span>
                        </div>
                        <div class="modal-info-item">
                            <span class="modal-info-label">Estado</span>
                            <span class="modal-info-value">${safeVmStatus}</span>
                        </div>
                        <div class="modal-info-item">
                            <span class="modal-info-label">IP detectada</span>
                            <span class="modal-info-value">${safeVmIp}</span>
                        </div>
                        <div class="modal-info-item">
                            <span class="modal-info-label">WireGuard</span>
                            <span class="modal-info-value">${safeWgName}</span>
                        </div>
                        <div class="modal-info-item">
                            <span class="modal-info-label">Host SSH (WireGuard)</span>
                            <span class="modal-info-value">${appsEscapeHtml(wgHostFromAllowedIps || 'N/A')}</span>
                        </div>
                        <div class="modal-info-item">
                            <span class="modal-info-label">Allowed IPs</span>
                            <span class="modal-info-value">${safeWgIps}</span>
                        </div>
                        <div class="modal-info-item">
                            <span class="modal-info-label">Volumen NAS</span>
                            <span class="modal-info-value">${safeNasVolume}</span>
                        </div>
                        <div class="modal-info-item">
                            <span class="modal-info-label">Tag NAS en VM</span>
                            <span class="modal-info-value">${safeNasTag}</span>
                        </div>
                        <div class="modal-info-item">
                            <span class="modal-info-label">Mount sugerido</span>
                            <span class="modal-info-value">${safeNasMountHint}</span>
                        </div>
                    </div>
                    ${hasCreds ? `
                        <h4 style="margin: 18px 0 10px 0;">Credenciales SSH guardadas</h4>
                        <div class="vm-create-credential-row">
                            <input id="${hostInputId}" type="text" readonly value="${appsEscapeHtml(credHost)}" placeholder="IP WireGuard pendiente">
                            <button class="control-btn btn-secondary" type="button" onclick="appsCopyFromInput('${hostInputId}')">Copiar host</button>
                        </div>
                        <div class="vm-create-credential-row">
                            <input id="${userInputId}" type="text" readonly value="${appsEscapeHtml(credUser)}">
                            <button class="control-btn btn-secondary" type="button" onclick="appsCopyFromInput('${userInputId}')">Copiar usuario</button>
                        </div>
                        <div class="vm-create-credential-row">
                            <input id="${passInputId}" type="text" readonly value="${appsEscapeHtml(credPassword)}">
                            <button class="control-btn btn-secondary" type="button" onclick="appsCopyFromInput('${passInputId}')">Copiar contraseña</button>
                        </div>
                        <div class="vm-create-credential-row">
                            <input id="${sudoInputId}" type="text" readonly value="${appsEscapeHtml(credSudo)}">
                            <button class="control-btn btn-secondary" type="button" onclick="appsCopyFromInput('${sudoInputId}')">Copiar sudo</button>
                        </div>
                    ` : `
                        <div class="card-description" style="margin-top: 16px;">No se guardaron credenciales SSH para esta VM.</div>
                    `}
                    <div class="form-actions">
                        <button type="button" class="control-btn btn-primary" onclick="closeCreateVmResultModal()">Cerrar</button>
                    </div>
                </div>
            </div>
        </div>
    `;
    document.body.insertAdjacentHTML('beforeend', modalHtml);
    const modal = document.getElementById(modalId);
    if (modal) modal.classList.add('active');
}

function closeCreateVmResultModal(event) {
    if (event && event.target !== event.currentTarget) return;
    const modal = document.getElementById('createVmResultModal');
    if (modal) modal.remove();
}

async function startVmCreateTask(payload) {
    const response = await fetch(`${API_BASE}/api/vms/create-task`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload || {})
    });
    const data = await response.json();
    if (!response.ok || !data.success || !data.taskId) {
        throw new Error(data.error || `No se pudo iniciar creación de VM (${response.status})`);
    }
    return String(data.taskId);
}

async function fetchVmCreateTask(taskId) {
    const response = await fetch(`${API_BASE}/api/vms/create-task/${encodeURIComponent(taskId)}`);
    const data = await response.json();
    if (!response.ok || !data.success || !data.task) {
        throw new Error(data.error || `No se pudo consultar tarea (${response.status})`);
    }
    return data.task;
}

async function waitForVmCreateTask(taskId, vmName) {
    const startedAt = Date.now();
    const timeoutMs = 35 * 60 * 1000;
    while ((Date.now() - startedAt) < timeoutMs) {
        const task = await fetchVmCreateTask(taskId);
        const progress = Number(task.progress || 0);
        const step = String(task.step || 'Procesando').trim();
        const detail = String(task.detail || '').trim();
        showLoadingOverlay(
            `Creando VM ${vmName}: ${step}${detail ? ` · ${detail}` : ''}`,
            progress
        );
        if (task.status === 'success') {
            return task.result || {};
        }
        if (task.status === 'error') {
            throw new Error(task.error || detail || 'Error durante creación de VM');
        }
        await new Promise(resolve => setTimeout(resolve, 1800));
    }
    throw new Error('Timeout esperando creación de VM');
}

async function submitCreateVm() {
    if (vmCreateSubmitting) return;
    const nameInput = document.getElementById('createVmName');
    const cpuInput = document.getElementById('createVmCpu');
    const ramInput = document.getElementById('createVmRam');
    const diskInput = document.getElementById('createVmDisk');
    const wgInput = document.getElementById('createVmWireGuardNetwork');
    const nasVolumeInput = document.getElementById('createVmNasVolume');
    const kvmInput = document.getElementById('createVmKvmId');
    const sshUserInput = document.getElementById('createVmSshUser');
    const sshPasswordInput = document.getElementById('createVmSshPassword');
    const sshSudoPasswordInput = document.getElementById('createVmSshSudoPassword');
    const submitBtn = document.getElementById('createVmSubmitBtn');

    const vmName = String(nameInput?.value || '').trim();
    const vcpus = parseInt(cpuInput?.value || '', 10);
    const ramMB = parseInt(ramInput?.value || '', 10);
    const diskGB = parseInt(diskInput?.value || '', 10);
    const wireguardNetwork = String(wgInput?.value || '').trim();
    const nasVolume = String(nasVolumeInput?.value || '').trim();
    const kvmId = String(kvmInput?.value || currentKVM || '').trim();
    const sshUser = String(sshUserInput?.value || '').trim();
    const sshPassword = String(sshPasswordInput?.value || '');
    const sshSudoPassword = String(sshSudoPasswordInput?.value || '').trim();

    if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,62}$/.test(vmName)) {
        showNotification('Nombre de VM inválido', 'warning');
        return;
    }
    if (!Number.isInteger(vcpus) || vcpus < 1 || vcpus > 32) {
        showNotification('vCPU debe estar entre 1 y 32', 'warning');
        return;
    }
    if (!Number.isInteger(ramMB) || ramMB < 1024 || ramMB > 131072) {
        showNotification('RAM inválida (1024 - 131072 MB)', 'warning');
        return;
    }
    if (!Number.isInteger(diskGB) || diskGB < 20 || diskGB > 2048) {
        showNotification('Disco inválido (20 - 2048 GB)', 'warning');
        return;
    }
    if (!wireguardNetwork) {
        showNotification('Debes seleccionar una red WireGuard', 'warning');
        return;
    }
    if (!/^[a-zA-Z0-9._-]+$/.test(sshUser)) {
        showNotification('Usuario SSH inválido', 'warning');
        return;
    }
    if (!sshPassword) {
        showNotification('Debes ingresar contraseña SSH para mostrar el detalle', 'warning');
        return;
    }

    vmCreateSubmitting = true;
    if (submitBtn) submitBtn.disabled = true;
    try {
        showLoadingOverlay(`Creando VM ${vmName}: preparando tarea...`, 1);
        const createPayload = {
            vmName,
            vcpus,
            ramMB,
            diskGB,
            kvmId,
            wireguardNetwork,
            nasVolume,
            sshUser,
            sshPassword,
            sshSudoPassword
        };
        const taskId = await startVmCreateTask(createPayload);
        const taskResult = await waitForVmCreateTask(taskId, vmName);
        const data = taskResult;
        let resultPayload = taskResult;
        if (!resultPayload.credentials && data?.vm?.name) {
            try {
                const credsRes = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(data.vm.name)}/ssh-credentials`);
                const credsData = await credsRes.json();
                const normalizedCreds = (credsRes.ok && credsData?.success && credsData?.hasCredentials && credsData?.user)
                    ? {
                        user: String(credsData.user),
                        password: sshPassword,
                        sudoPassword: sshSudoPassword || sshPassword,
                        ip: String(credsData.ip || '')
                    }
                    : null;
                if (normalizedCreds) {
                    resultPayload = { ...resultPayload, credentials: normalizedCreds };
                }
            } catch (credError) {
                // Si falla la lectura de credenciales guardadas, se usa respaldo del formulario.
            }
        }
        if (!resultPayload.credentials) {
            const wgFallbackIp = Array.isArray(data?.wireguard?.wireguardAllowedIPs)
                ? data.wireguard.wireguardAllowedIPs
                    .map(item => String(item || '').split('/')[0].trim())
                    .find(item => /^\d{1,3}(\.\d{1,3}){3}$/.test(item))
                : '';
            resultPayload = {
                ...resultPayload,
                credentials: {
                    user: sshUser,
                    password: sshPassword,
                    sudoPassword: sshSudoPassword || sshPassword,
                    ip: wgFallbackIp || ((data?.vm?.ip && data.vm.ip !== 'N/A') ? data.vm.ip : '')
                }
            };
        }

        if (data.bootstrapPending) {
            showNotification(data.warning || `VM ${vmName} creada, bootstrap de red pendiente`, 'warning');
        } else {
            showNotification(
                nasVolume
                    ? `VM ${vmName} creada, agregada a ${wireguardNetwork} y con NAS externo ${nasVolume}`
                    : `VM ${vmName} creada y agregada a ${wireguardNetwork}`,
                'success'
            );
        }
        closeCreateVmModal();
        showCreateVmResultModal(resultPayload);
        await loadRealData();
        if (currentKVM) {
            await renderVMsForKVM(currentKVM);
        }
        renderSidebar();
    } catch (error) {
        showNotification(error.message || 'No se pudo crear la VM', 'error');
    } finally {
        vmCreateSubmitting = false;
        if (submitBtn) submitBtn.disabled = false;
        hideLoadingOverlay();
    }
}

// Ir a Capa 1: Máquinas Virtuales (compatibilidad)
function goToLayer1(vmId) {
    if (!guardKvmAccess()) {
        return;
    }
    currentVM = vmId;
    currentLayer = 1;
    goToLayer(1);
    selectVM(vmId, 0);
}

// Seleccionar VM
async function selectVM(vmId, tabIndex) {
    if (!guardKvmAccess()) {
        return;
    }
    currentVM = vmId;
    
    const vms = (appData.vms && appData.vms[currentKVM]) ? appData.vms[currentKVM] : [];
    const vm = vms.find(v => v.id === vmId || v.name === vmId);
    
    if (!vm) {
        console.error(`VM ${vmId} no encontrada en KVM ${currentKVM}`);
        return;
    }
    
    // Limpiar intervalo anterior si existe
    if (metricsUpdateInterval) {
        clearInterval(metricsUpdateInterval);
        metricsUpdateInterval = null;
    }
    
    renderSidebar();
    
    // Renderizar contenido inicial
    await renderVMContent(vm);
    
    // Detectar alertas para esta VM
    await detectVMAlerts(vm);
    renderSidebar(); // Actualizar sidebar para mostrar alertas
    
    // Si la VM está corriendo, cargar métricas y actualizar cada 5 segundos
    if (vm.status === 'online') {
        await updateVMMetrics(vm.name);
        metricsUpdateInterval = setInterval(() => updateVMMetrics(vm.name), 5000);
    }
}

// Detectar alertas en una VM
async function detectVMAlerts(vm) {
    const vmId = vm.id || vm.name;
    const alerts = [];
    
    // Cargar métricas si la VM está corriendo
    if (vm.status === 'online') {
        const metrics = await loadVMMetrics(vm.name);
        if (metrics) {
            // Alerta de RAM alta (>90%)
            if (metrics.memoryUsagePercent > 90) {
                alerts.push({
                    type: 'warning',
                    icon: 'database',
                    title: 'Uso de RAM Alto',
                    message: `La VM está usando ${metrics.memoryUsagePercent}% de su RAM asignada (${metrics.memoryCurrentGB} GB / ${metrics.memoryMaximumGB} GB)`
                });
            }
        }
    }
    
    // Cargar discos para detectar problemas
    const disks = await loadVMDisks(vm.name);
    if (disks && disks.length > 0) {
        const ghostDisks = disks.filter(d => d.isGhost);
        const unformattedDisks = disks.filter(d => !d.formatted && !d.isGhost && d.exists);
        
        if (ghostDisks.length > 0) {
            alerts.push({
                type: 'danger',
                icon: 'alert-triangle',
                title: 'Discos Fantasma Detectados',
                message: `Se encontraron ${ghostDisks.length} disco(s) fantasma(s) (creados pero no formateados ni en uso): ${ghostDisks.map(d => d.target).join(', ')}`
            });
        }
        
        if (unformattedDisks.length > 0) {
            alerts.push({
                type: 'warning',
                icon: 'disc',
                title: 'Discos Sin Formatear',
                message: `Se encontraron ${unformattedDisks.length} disco(s) sin formatear: ${unformattedDisks.map(d => d.target).join(', ')}`
            });
        }
    }
    
    // Guardar alertas
    vmAlerts[vmId] = alerts;
    return alerts;
}

// Mostrar modal de alertas de una VM
function showVMAlerts(vmId) {
    const alerts = vmAlerts[vmId] || [];
    if (alerts.length === 0) {
        showNotification('No hay alertas para esta VM', 'info');
        return;
    }
    
    const modal = document.getElementById('vmAlertsModal');
    const modalTitle = document.getElementById('vmAlertsModalTitle');
    const modalBody = document.getElementById('vmAlertsModalBody');
    
    if (!modal || !modalTitle || !modalBody) return;
    
    const vms = (appData.vms && appData.vms[currentKVM]) ? appData.vms[currentKVM] : [];
    const vm = vms.find(v => (v.id || v.name) === vmId);
    const vmName = vm ? vm.name : vmId;
    
    modalTitle.textContent = `Alertas - ${vmName}`;
    
    modalBody.innerHTML = `
        <div class="alerts-list">
            ${alerts.map((alert, index) => `
                <div class="alert-item alert-${alert.type}">
                    <div class="alert-icon-large">${renderIcon(alert.icon, 'icon-lg')}</div>
                    <div class="alert-content">
                        <div class="alert-title">${alert.title}</div>
                        <div class="alert-message">${alert.message}</div>
                </div>
                </div>
            `).join('')}
                </div>
    `;
    
    modal.classList.add('active');
}

// Cerrar modal de alertas
function closeVMAlertsModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('vmAlertsModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

// ==================== PROCESOS POR VM (SSH) ====================
function getVmProcessCredentialLabel(vmName) {
    const sessionCreds = vmProcessCredentials[vmName];
    if (sessionCreds && sessionCreds.user) {
        return `En sesión (${sessionCreds.user})`;
    }
    const status = vmProcessCredentialStatus[vmName];
    if (status && status.hasCredentials) {
        if (status.source === 'default') {
            return `Credenciales automáticas (${status.user})`;
        }
        if (status.source === 'stored') {
            return `Credenciales guardadas (${status.user})`;
        }
    }
    return 'Sin credenciales';
}

async function refreshVmProcessCredentialStatus(vmName) {
    try {
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/ssh-credentials`);
        if (!response.ok) {
            return null;
        }
        const data = await response.json();
        if (data && data.success) {
            vmProcessCredentialStatus[vmName] = {
                hasCredentials: data.hasCredentials || false,
                source: data.source || null,
                user: data.user || '',
                ip: data.ip || ''
            };
            updateVmProcessCredentialStatusUI(vmName);
            return vmProcessCredentialStatus[vmName];
        }
    } catch (error) {
        console.error('Error consultando credenciales:', error);
    }
    return null;
}

function updateVmProcessCredentialStatusUI(vmName) {
    const statusEl = document.getElementById(`process-cred-status-${getVmDomId(vmName)}`);
    if (statusEl) {
        statusEl.textContent = getVmProcessCredentialLabel(vmName);
    }
}

function showVmProcessCredentialsModal(vmName) {
    const modalId = 'vmProcessCredsModal';
    let modal = document.getElementById(modalId);
    if (!modal) {
        const modalHtml = `
            <div class="modal-overlay" id="${modalId}" onclick="closeVmProcessCredentialsModal(event)">
                <div class="modal-content modal-large" onclick="event.stopPropagation()">
                    <div class="modal-header">
                        <h3 id="vmProcessCredsTitle">Credenciales SSH</h3>
                        <button class="modal-close" onclick="closeVmProcessCredentialsModal()">&times;</button>
                    </div>
                    <div class="modal-body">
                        <form id="vmProcessCredsForm" onsubmit="saveVmProcessCredentials(event)">
                            <input type="hidden" id="vmProcessCredsName" name="vmName">
                            <div class="form-group">
                                <label>Usuario SSH:</label>
                                <input type="text" id="vmProcessUser" name="user" placeholder="vmadmin, root, ubuntu" required>
                            </div>
                            <div class="form-group">
                                <label>Contraseña SSH:</label>
                                <input type="password" id="vmProcessPassword" name="password" required>
                            </div>
                            <div class="form-group">
                                <label>IP de la VM (opcional):</label>
                                <input type="text" id="vmProcessIp" name="ip" placeholder="Si se deja vacío, se usa la IP detectada">
                            </div>
                            <div class="form-group">
                                <label>Contraseña sudo (opcional):</label>
                                <input type="password" id="vmProcessSudoPassword" name="sudoPassword" placeholder="Si se deja vacío, se usa la misma contraseña SSH">
                                <small style="color: var(--text-secondary);">Si no marcas guardar, queda solo en esta sesión</small>
                            </div>
                            <div class="form-group">
                                <label class="checkbox-row">
                                    <input type="checkbox" id="vmProcessSaveServer">
                                    Guardar credenciales en servidor
                                </label>
                                <small style="color: var(--text-secondary);">Se conservarán para futuras sesiones</small>
                            </div>
                            <div class="form-actions">
                                <button type="button" class="control-btn btn-secondary" onclick="closeVmProcessCredentialsModal()">
                                    Cancelar
                                </button>
                                <button type="submit" class="control-btn btn-success">
                                    Guardar
                                </button>
                            </div>
                        </form>
                    </div>
                </div>
            </div>
        `;
        document.body.insertAdjacentHTML('beforeend', modalHtml);
        modal = document.getElementById(modalId);
    }
    document.getElementById('vmProcessCredsTitle').textContent = `Credenciales SSH - ${vmName}`;
    document.getElementById('vmProcessCredsName').value = vmName;
    const existing = vmProcessCredentials[vmName] || {};
    document.getElementById('vmProcessUser').value = existing.user || '';
    document.getElementById('vmProcessPassword').value = existing.password || '';
    document.getElementById('vmProcessIp').value = existing.ip || '';
    document.getElementById('vmProcessSudoPassword').value = existing.sudoPassword || '';
    const status = vmProcessCredentialStatus[vmName];
    document.getElementById('vmProcessSaveServer').checked = status && status.source === 'stored';
    modal.classList.add('active');
}

function closeVmProcessCredentialsModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('vmProcessCredsModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

async function saveVmProcessCredentials(event) {
    event.preventDefault();
    const form = event.target;
    const data = new FormData(form);
    const vmName = data.get('vmName');
    const saveOnServer = document.getElementById('vmProcessSaveServer').checked;

    vmProcessCredentials[vmName] = {
        user: data.get('user'),
        password: data.get('password'),
        ip: data.get('ip') || '',
        sudoPassword: data.get('sudoPassword') || ''
    };
    updateVmProcessCredentialStatusUI(vmName);

    if (saveOnServer) {
        try {
            const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/ssh-credentials`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    action: 'save',
                    user: vmProcessCredentials[vmName].user,
                    password: vmProcessCredentials[vmName].password,
                    ip: vmProcessCredentials[vmName].ip,
                    sudoPassword: vmProcessCredentials[vmName].sudoPassword
                })
            });
            const result = await response.json();
            if (!result.success) {
                showNotification(result.error || 'No se pudo guardar credenciales', 'error');
            } else {
                await refreshVmProcessCredentialStatus(vmName);
            }
        } catch (error) {
            showNotification(`Error guardando credenciales: ${error.message}`, 'error');
        }
    }

    closeVmProcessCredentialsModal();
    loadVmProcesses(vmName);
}

async function loadVmProcesses(vmName) {
    const vmId = getVmDomId(vmName);
    const container = document.getElementById(`vm-processes-${vmId}`);
    if (container) {
        container.innerHTML = '<div class="card-description">Cargando procesos...</div>';
    }

    const creds = vmProcessCredentials[vmName];
    const payload = {
        limit: 50
    };
    if (creds && creds.user && creds.password) {
        payload.user = creds.user;
        payload.password = creds.password;
        payload.ip = creds.ip;
        payload.sudoPassword = creds.sudoPassword;
    }
    if (vmProcessLastDemoPid[vmName]) {
        payload.includePid = vmProcessLastDemoPid[vmName];
    }

    try {
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/processes`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await response.json();
        if (!data.success) {
            throw new Error(data.error || 'Error consultando procesos');
        }
        vmProcessLastUpdate[vmName] = new Date().toISOString();
        renderVmProcessTable(vmName, data.processes || []);
    } catch (error) {
        const message = String(error.message || '');
        if (message.includes('credenciales') || message.includes('SSH')) {
            showNotification('Configura credenciales SSH para ver procesos', 'warning');
            showVmProcessCredentialsModal(vmName);
            return;
        }
        if (container) {
            container.innerHTML = `<div class="card-description" style="color: var(--error-color);">Error: ${message}</div>`;
        }
    }
}

async function createVmSleepProcess(vmName) {
    const vmId = getVmDomId(vmName);
    const input = document.getElementById(`sleep-seconds-${vmId}`);
    const seconds = input ? parseInt(input.value, 10) : 60;
    if (!Number.isInteger(seconds) || seconds < 1 || seconds > 3600) {
        showNotification('El tiempo debe estar entre 1 y 3600 segundos', 'warning');
        return;
    }

    const payload = { seconds };
    const creds = vmProcessCredentials[vmName];
    if (creds && creds.user && creds.password) {
        payload.user = creds.user;
        payload.password = creds.password;
        payload.ip = creds.ip;
        payload.sudoPassword = creds.sudoPassword;
    }

    try {
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/process/example`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await response.json();
        if (!data.success) {
            throw new Error(data.error || 'No se pudo crear el proceso');
        }
        vmProcessLastDemoPid[vmName] = data.pid;
        showNotification(`Proceso creado (PID ${data.pid}) por ${data.seconds}s`, 'success');
        loadVmProcesses(vmName);
    } catch (error) {
        showNotification(`Error: ${error.message}`, 'error');
    }
}

function renderVmProcessModalBody(vm) {
    const vmId = getVmDomId(vm.name);
    const credStatus = getVmProcessCredentialLabel(vm.name);
    const lastUpdate = vmProcessLastUpdate[vm.name] ? new Date(vmProcessLastUpdate[vm.name]).toLocaleTimeString('es-ES') : 'Sin actualizar';
    const hasCreds = (vmProcessCredentials[vm.name] && vmProcessCredentials[vm.name].user && vmProcessCredentials[vm.name].password) ||
        (vmProcessCredentialStatus[vm.name] && vmProcessCredentialStatus[vm.name].hasCredentials);
    const description = hasCreds ? 'Pulsa "Actualizar procesos" para ver el detalle' : 'Configura credenciales para ver procesos';
    return `
        <div class="process-controls">
            <div>
                <button class="control-btn btn-info" onclick="showVmProcessCredentialsModal('${vm.name}')">Credenciales SSH</button>
                <button class="control-btn btn-primary" onclick="loadVmProcesses('${vm.name}')">Actualizar procesos</button>
            </div>
            <div class="process-status">
                <span id="process-cred-status-${vmId}">${credStatus}</span>
                <span id="process-lastupdate-${vmId}">Última actualización: ${lastUpdate}</span>
            </div>
        </div>
        <div class="process-demo-control">
            <div class="detail-section-title">Proceso de prueba</div>
            <div class="process-demo-row">
                <input type="number" id="sleep-seconds-${vmId}" min="1" max="3600" value="60">
                <button class="control-btn btn-secondary" onclick="createVmSleepProcess('${vm.name}')">
                    Crear sleep (s)
                </button>
            </div>
            <div class="card-description">Se verá como <code>vm-monitor-sleep</code> en la lista de procesos.</div>
        </div>
        <div id="vm-processes-${vmId}" class="process-table-container">
            <div class="card-description">${description}</div>
        </div>
        <div class="process-service-control">
            <div class="detail-section-title">Gestión de servicios</div>
            <div class="service-control-row">
                <input type="text" id="service-name-${vmId}" placeholder="Nombre del servicio (ej: cron, ssh, nginx)">
                <button class="control-btn btn-success btn-small" onclick="controlVmService('${vm.name}', 'start')">Start</button>
                <button class="control-btn btn-warning btn-small" onclick="controlVmService('${vm.name}', 'restart')">Restart</button>
                <button class="control-btn btn-danger btn-small" onclick="controlVmService('${vm.name}', 'stop')">Stop</button>
            </div>
        </div>
    `;
}

function showVMProcessModal(vmName) {
    const vms = (appData.vms && appData.vms[currentKVM]) ? appData.vms[currentKVM] : [];
    const vm = vms.find(v => v.name === vmName || v.id === vmName);
    if (!vm) {
        showNotification('VM no encontrada', 'error');
        return;
    }
    const modal = document.getElementById('vmProcessModal');
    const modalTitle = document.getElementById('vmProcessModalTitle');
    const modalBody = document.getElementById('vmProcessModalBody');
    if (!modal || !modalTitle || !modalBody) return;
    modalTitle.textContent = `Procesos y servicios - ${vm.name}`;
    modalBody.innerHTML = renderVmProcessModalBody(vm);
    modal.classList.add('active');
    refreshVmProcessCredentialStatus(vm.name).then(() => {
        if (vmProcessCredentials[vm.name] || (vmProcessCredentialStatus[vm.name] && vmProcessCredentialStatus[vm.name].hasCredentials)) {
            loadVmProcesses(vm.name);
        }
    });
}

function closeVMProcessModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('vmProcessModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

function getDeployCredentialsOrWarn(vmName) {
    const creds = vmProcessCredentials[vmName];
    if (!creds || !creds.user || !creds.password) {
        showNotification('Configura credenciales SSH para usar despliegue', 'warning');
        showVmProcessCredentialsModal(vmName);
        return null;
    }
    return creds;
}

function renderDeployModalBody(vmName) {
    const vmId = getVmDomId(vmName);
    const creds = vmProcessCredentials[vmName];
    const hasCreds = !!(creds && creds.user && creds.password);
    const repos = vmDeployRepos[vmName] || [];
    const selection = vmDeploySelection[vmName];
    const containers = vmDeployContainers[vmName] || [];
    const output = vmDeployOutput[vmName] || '';

    const selectionText = selection ? `${selection.path}${selection.composeFile ? ` (${selection.composeFile})` : ''}` : 'No seleccionado';
    const disableAttr = hasCreds ? '' : 'disabled';

    return `
        <div class="deploy-section">
            <div class="detail-section-title">Credenciales</div>
            <div class="deploy-credentials">
                <span>${hasCreds ? `Credenciales cargadas (${creds.user})` : 'Sin credenciales'}</span>
                <button class="control-btn btn-info" onclick="showVmProcessCredentialsModal('${vmName}')">Configurar credenciales</button>
            </div>
            ${hasCreds ? '' : '<div class="card-description">Debes ingresar credenciales SSH para usar este módulo.</div>'}
        </div>

        <div class="deploy-section">
            <div class="detail-section-title">Detectar proyectos</div>
            <div class="deploy-actions">
                <button class="control-btn btn-primary" onclick="detectDeployRepos('${vmName}')" ${disableAttr}>Detectar</button>
                <button class="control-btn btn-success" onclick="runDeploy('${vmName}')" ${disableAttr}>Despliegue nuevo</button>
            </div>
            <div class="deploy-selection">Seleccionado: <strong>${selectionText}</strong></div>
            <div class="deploy-repo-list">
                ${repos.length ? repos.map(repo => `
                    <div class="deploy-repo-item">
                        <div class="deploy-repo-main">
                            <div><strong>Ruta:</strong> <code>${repo.path}</code></div>
                            <div><strong>Branch:</strong> ${repo.branch || 'N/A'}</div>
                            <div><strong>Compose:</strong> ${repo.composeFile || 'No encontrado'}</div>
                        </div>
                        <div>
                            <button class="control-btn btn-secondary" onclick="selectDeployRepo('${vmName}', ${JSON.stringify(repo.path).replace(/"/g, '&quot;')}, ${JSON.stringify(repo.composeFile || '').replace(/"/g, '&quot;')})" ${disableAttr}>Usar</button>
                        </div>
                    </div>
                `).join('') : '<div class="card-description">No hay repos detectados</div>'}
            </div>
            ${output ? `<pre class="deploy-output">${output}</pre>` : ''}
        </div>

        <div class="deploy-section">
            <div class="detail-section-title">Docker</div>
            <div class="deploy-actions">
                <button class="control-btn btn-primary" onclick="loadDockerContainers('${vmName}')" ${disableAttr}>Cargar contenedores</button>
            </div>
            ${containers.length ? `
                <div class="deploy-docker-table">
                    <div class="deploy-docker-row deploy-docker-header">
                        <div>ID</div><div>Nombre</div><div>Imagen</div><div>Estado</div><div>Puertos</div><div>Acciones</div>
                    </div>
                    ${containers.map(c => `
                        <div class="deploy-docker-row">
                            <div><code>${c.id || ''}</code></div>
                            <div>${c.name || ''}</div>
                            <div>${c.image || ''}</div>
                            <div>${c.status || ''}</div>
                            <div>${c.ports || ''}</div>
                            <div class="deploy-docker-actions">
                                <button class="control-btn btn-success btn-small" onclick="controlDockerContainer('${vmName}', '${c.name || c.id}', 'start')" ${disableAttr}>Start</button>
                                <button class="control-btn btn-warning btn-small" onclick="controlDockerContainer('${vmName}', '${c.name || c.id}', 'restart')" ${disableAttr}>Restart</button>
                                <button class="control-btn btn-danger btn-small" onclick="controlDockerContainer('${vmName}', '${c.name || c.id}', 'stop')" ${disableAttr}>Stop</button>
                                <button class="control-btn btn-info btn-small" onclick="showDockerLogsModal('${vmName}', '${c.name || c.id}')" ${disableAttr}>Logs</button>
                            </div>
                        </div>
                    `).join('')}
                </div>
            ` : '<div class="card-description">No hay contenedores cargados</div>'}

            <div class="deploy-exec">
                <div class="detail-section-title">Ejecutar comando</div>
                <div class="deploy-exec-row">
                    <input type="text" id="docker-exec-container-${vmId}" placeholder="Contenedor (nombre o ID)">
                    <input type="text" id="docker-exec-command-${vmId}" placeholder="Comando (ej: ls -la)">
                    <button class="control-btn btn-secondary" onclick="execDockerCommand('${vmName}')" ${disableAttr}>Ejecutar</button>
                </div>
            </div>
        </div>
    `;
}

function isModalActive(modalId) {
    const modal = document.getElementById(modalId);
    return !!(modal && modal.classList.contains('active'));
}

function renderDevOpsModalBody(vm) {
    const historyHtml = renderDeployHistorySection(vm.name);
    const healthHtml = renderHealthChecksSection(vm.name);
    return `
        <div class="devops-section">
            <div class="detail-section-title">Procesos y servicios</div>
            ${renderVmProcessModalBody(vm)}
        </div>
        <div class="devops-section">
            <div class="detail-section-title">Despliegue y Docker</div>
            ${renderDeployModalBody(vm.name)}
        </div>
        <div class="devops-section">
            <div class="detail-section-title">Historial y rollback</div>
            ${historyHtml}
        </div>
        <div class="devops-section">
            <div class="detail-section-title">Health checks</div>
            ${healthHtml}
        </div>
    `;
}

function renderDevOpsModal(vmName) {
    const modalTitle = document.getElementById('vmDevOpsModalTitle');
    const modalBody = document.getElementById('vmDevOpsModalBody');
    if (!modalTitle || !modalBody) return;
    const vms = (appData.vms && appData.vms[currentKVM]) ? appData.vms[currentKVM] : [];
    const vm = vms.find(v => v.name === vmName || v.id === vmName);
    if (!vm) return;
    modalTitle.textContent = `DevOps - ${vm.name}`;
    modalBody.innerHTML = renderDevOpsModalBody(vm);
}

function refreshDevOpsModal(vmName) {
    if (isModalActive('vmDevOpsModal') && currentDevOpsVm === vmName) {
        renderDevOpsModal(vmName);
        updateVmProcessCredentialStatusUI(vmName);
    }
}

function refreshDeployViews(vmName) {
    refreshDevOpsModal(vmName);
    if (isModalActive('vmDeployModal')) {
        showDeployModal(vmName);
    }
}

function showDevOpsModal(vmName) {
    const modal = document.getElementById('vmDevOpsModal');
    if (!modal) return;
    const vms = (appData.vms && appData.vms[currentKVM]) ? appData.vms[currentKVM] : [];
    const vm = vms.find(v => v.name === vmName || v.id === vmName);
    if (!vm) {
        showNotification('VM no encontrada', 'error');
        return;
    }
    currentDevOpsVm = vm.name;
    renderDevOpsModal(vm.name);
    modal.classList.add('active');
    refreshVmProcessCredentialStatus(vm.name).then(() => {
        if (vmProcessCredentials[vm.name] || (vmProcessCredentialStatus[vm.name] && vmProcessCredentialStatus[vm.name].hasCredentials)) {
            loadVmProcesses(vm.name);
        }
    });
    loadDeployHistory(vm.name);
    loadHealthChecks(vm.name);
}

function closeDevOpsModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('vmDevOpsModal');
    if (modal) {
        modal.classList.remove('active');
    }
    currentDevOpsVm = null;
}

function showDeployModal(vmName) {
    const modal = document.getElementById('vmDeployModal');
    const modalTitle = document.getElementById('vmDeployModalTitle');
    const modalBody = document.getElementById('vmDeployModalBody');
    if (!modal || !modalTitle || !modalBody) return;
    modalTitle.textContent = `Despliegue - ${vmName}`;
    modalBody.innerHTML = renderDeployModalBody(vmName);
    modal.classList.add('active');
}

function closeDeployModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('vmDeployModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

function shortSha(value) {
    if (!value) return 'N/A';
    const text = String(value);
    return text.length > 8 ? text.slice(0, 8) : text;
}

function formatDevOpsTimestamp(value) {
    if (!value) return 'N/A';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) {
        return String(value);
    }
    return date.toLocaleString('es-ES');
}

function renderDeployHistorySection(vmName) {
    const history = vmDeployHistory[vmName] || [];
    const creds = vmProcessCredentials[vmName];
    const hasCreds = !!(creds && creds.user && creds.password);
    if (!history.length) {
        return '<div class="card-description">Sin historial de despliegues.</div>';
    }
    return `
        <div class="devops-list">
            ${history.map(entry => {
                const actionLabel = entry.action === 'rollback' ? 'Rollback' : 'Deploy';
                const statusClass = entry.success ? 'badge-success' : 'badge-danger';
                const statusLabel = entry.success ? 'OK' : 'Fallo';
                const duration = entry.durationMs ? `${Math.round(entry.durationMs / 1000)}s` : '';
                const commitInfo = entry.action === 'rollback'
                    ? `${shortSha(entry.beforeSha)} → ${shortSha(entry.targetSha || entry.afterSha)}`
                    : `${shortSha(entry.beforeSha)} → ${shortSha(entry.afterSha)}`;
                const canRollback = entry.action === 'deploy' && entry.beforeSha;
                return `
                    <div class="devops-item">
                        <div class="devops-item-main">
                            <div><strong>Fecha:</strong> ${formatDevOpsTimestamp(entry.timestamp)}</div>
                            <div><strong>Acción:</strong> ${actionLabel} <span class="badge ${statusClass}">${statusLabel}</span> ${duration ? `(${duration})` : ''}</div>
                            <div><strong>Ruta:</strong> <code>${entry.path || 'N/A'}</code></div>
                            <div><strong>Commit:</strong> <code>${commitInfo}</code></div>
                            ${entry.error ? `<div><strong>Error:</strong> ${entry.error}</div>` : ''}
                        </div>
                        <div class="devops-item-actions">
                            ${canRollback ? `<button class="control-btn btn-warning btn-small" onclick="rollbackDeploy('${vmName}', '${entry.id}')" ${hasCreds ? '' : 'disabled'}>Rollback</button>` : ''}
                        </div>
                    </div>
                `;
            }).join('')}
        </div>
    `;
}

async function loadDeployHistory(vmName) {
    try {
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/deploy/history`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({})
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudo cargar historial');
        vmDeployHistory[vmName] = data.history || [];
        refreshDevOpsModal(vmName);
    } catch (error) {
        console.error('Error cargando historial:', error);
    }
}

async function rollbackDeploy(vmName, entryId) {
    const creds = getDeployCredentialsOrWarn(vmName);
    if (!creds) return;
    if (!confirm('¿Deseas ejecutar rollback a este despliegue?')) {
        return;
    }
    try {
        showLoadingOverlay('Ejecutando rollback...');
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/deploy/rollback`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ...creds, entryId })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'Rollback fallido');
        vmDeployOutput[vmName] = data.output || '';
        if (data.history) {
            vmDeployHistory[vmName] = data.history;
        }
        showNotification('Rollback completado', 'success');
        refreshDeployViews(vmName);
    } catch (error) {
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

function renderHealthChecksSection(vmName) {
    const vmId = getVmDomId(vmName);
    const checks = vmHealthChecks[vmName] || [];
    return `
        <div class="deploy-section">
            <div class="detail-section-title">Nuevo health check</div>
            <div class="deploy-exec-row">
                <input type="text" id="health-name-${vmId}" placeholder="Nombre (ej: API)">
                <input type="text" id="health-url-${vmId}" placeholder="URL (http://ip:puerto/health)">
                <input type="number" id="health-timeout-${vmId}" placeholder="Timeout ms" min="1000" max="30000" value="5000">
                <button class="control-btn btn-secondary" onclick="saveHealthCheck('${vmName}')">Guardar</button>
            </div>
            <div class="card-description">Se ejecuta desde el servidor y valida código 2xx-3xx.</div>
        </div>
        ${checks.length ? `
            <div class="devops-list">
                ${checks.map(check => {
                    const result = check.lastResult || null;
                    const statusLabel = result ? (result.ok ? 'OK' : 'Fallo') : 'Sin ejecutar';
                    const statusClass = result ? (result.ok ? 'badge-success' : 'badge-danger') : 'badge-secondary';
                    const details = result ? (result.status ? `HTTP ${result.status}` : (result.error || 'Error')) : 'N/A';
                    const duration = result && result.durationMs ? `${result.durationMs} ms` : '';
                    const timestamp = result && result.timestamp ? formatDevOpsTimestamp(result.timestamp) : '';
                    return `
                        <div class="devops-item">
                            <div class="devops-item-main">
                                <div><strong>${check.name}</strong> <span class="badge ${statusClass}">${statusLabel}</span></div>
                                <div><strong>URL:</strong> <code>${check.url}</code></div>
                                <div><strong>Resultado:</strong> ${details} ${duration}</div>
                                ${timestamp ? `<div><strong>Última ejecución:</strong> ${timestamp}</div>` : ''}
                            </div>
                            <div class="devops-item-actions">
                                <button class="control-btn btn-info btn-small" onclick="runHealthCheck('${vmName}', '${check.id}')">Ejecutar</button>
                                <button class="control-btn btn-danger btn-small" onclick="deleteHealthCheck('${vmName}', '${check.id}')">Eliminar</button>
                            </div>
                        </div>
                    `;
                }).join('')}
            </div>
        ` : '<div class="card-description">No hay health checks configurados.</div>'}
    `;
}

async function loadHealthChecks(vmName) {
    try {
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/health/list`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({})
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudo cargar health checks');
        vmHealthChecks[vmName] = data.checks || [];
        refreshDevOpsModal(vmName);
    } catch (error) {
        console.error('Error cargando health checks:', error);
    }
}

async function saveHealthCheck(vmName) {
    const vmId = getVmDomId(vmName);
    const name = document.getElementById(`health-name-${vmId}`)?.value.trim();
    const url = document.getElementById(`health-url-${vmId}`)?.value.trim();
    const timeoutValue = document.getElementById(`health-timeout-${vmId}`)?.value.trim();
    if (!name || !url) {
        showNotification('Nombre y URL son obligatorios', 'warning');
        return;
    }
    const timeoutMs = parseInt(timeoutValue || '5000', 10);
    try {
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/health/save`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name, url, timeoutMs })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudo guardar');
        vmHealthChecks[vmName] = data.checks || [];
        showNotification('Health check guardado', 'success');
        const nameInput = document.getElementById(`health-name-${vmId}`);
        const urlInput = document.getElementById(`health-url-${vmId}`);
        if (nameInput) nameInput.value = '';
        if (urlInput) urlInput.value = '';
        refreshDevOpsModal(vmName);
    } catch (error) {
        showNotification(`Error: ${error.message}`, 'error');
    }
}

async function runHealthCheck(vmName, checkId) {
    try {
        showLoadingOverlay('Ejecutando health check...');
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/health/run`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: checkId })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudo ejecutar');
        vmHealthChecks[vmName] = data.checks || [];
        refreshDevOpsModal(vmName);
    } catch (error) {
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

async function deleteHealthCheck(vmName, checkId) {
    if (!confirm('¿Deseas eliminar este health check?')) {
        return;
    }
    try {
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/health/delete`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: checkId })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudo eliminar');
        vmHealthChecks[vmName] = data.checks || [];
        refreshDevOpsModal(vmName);
    } catch (error) {
        showNotification(`Error: ${error.message}`, 'error');
    }
}

async function detectDeployRepos(vmName) {
    const creds = getDeployCredentialsOrWarn(vmName);
    if (!creds) return;
    try {
        showLoadingOverlay('Detectando proyectos...');
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/deploy/discover`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(creds)
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudo detectar');
        vmDeployRepos[vmName] = data.repos || [];
        refreshDeployViews(vmName);
    } catch (error) {
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

async function selectDeployRepo(vmName, path, composeFile) {
    const creds = getDeployCredentialsOrWarn(vmName);
    if (!creds) return;
    try {
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/deploy/select`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ...creds, path, composeFile })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudo seleccionar');
        vmDeploySelection[vmName] = data.selection;
        refreshDeployViews(vmName);
    } catch (error) {
        showNotification(`Error: ${error.message}`, 'error');
    }
}

async function runDeploy(vmName) {
    const creds = getDeployCredentialsOrWarn(vmName);
    if (!creds) return;
    const selection = vmDeploySelection[vmName];
    if (!selection) {
        showNotification('Selecciona un proyecto primero', 'warning');
        return;
    }
    try {
        showLoadingOverlay('Ejecutando despliegue...');
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/deploy/run`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ...creds, path: selection.path, composeFile: selection.composeFile })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'Despliegue fallido');
        vmDeployOutput[vmName] = data.output || '';
        if (data.history) {
            vmDeployHistory[vmName] = data.history;
        }
        showNotification('Despliegue completado', 'success');
        refreshDeployViews(vmName);
        loadDeployHistory(vmName);
    } catch (error) {
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

async function loadDockerContainers(vmName) {
    const creds = getDeployCredentialsOrWarn(vmName);
    if (!creds) return;
    try {
        showLoadingOverlay('Cargando contenedores...');
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/docker/list`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(creds)
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudo cargar');
        vmDeployContainers[vmName] = data.containers || [];
        refreshDeployViews(vmName);
    } catch (error) {
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

async function controlDockerContainer(vmName, container, action) {
    const creds = getDeployCredentialsOrWarn(vmName);
    if (!creds) return;
    try {
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/docker/control`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ...creds, container, action })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudo ejecutar');
        showNotification('Acción ejecutada', 'success');
        await loadDockerContainers(vmName);
    } catch (error) {
        showNotification(`Error: ${error.message}`, 'error');
    }
}

async function execDockerCommand(vmName) {
    const creds = getDeployCredentialsOrWarn(vmName);
    if (!creds) return;
    const vmId = getVmDomId(vmName);
    const container = document.getElementById(`docker-exec-container-${vmId}`).value.trim();
    const command = document.getElementById(`docker-exec-command-${vmId}`).value.trim();
    if (!container || !command) {
        showNotification('Completa contenedor y comando', 'warning');
        return;
    }
    try {
        showLoadingOverlay('Ejecutando comando...');
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/docker/exec`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ...creds, container, command })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudo ejecutar');
        vmDeployOutput[vmName] = data.output || '';
        refreshDeployViews(vmName);
    } catch (error) {
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

async function showDockerLogsModal(vmName, container) {
    const creds = getDeployCredentialsOrWarn(vmName);
    if (!creds) return;
    try {
        showLoadingOverlay('Cargando logs...');
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/docker/logs`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ...creds, container, tail: 200 })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudo cargar logs');
        const modal = document.getElementById('dockerLogsModal');
        const title = document.getElementById('dockerLogsModalTitle');
        const body = document.getElementById('dockerLogsModalBody');
        if (modal && title && body) {
            title.textContent = `Logs - ${container}`;
            body.innerHTML = `<pre class="deploy-output">${data.logs || ''}</pre>`;
            modal.classList.add('active');
        }
    } catch (error) {
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

function closeDockerLogsModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('dockerLogsModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

function renderVmProcessTable(vmName, processes) {
    const vmId = getVmDomId(vmName);
    const container = document.getElementById(`vm-processes-${vmId}`);
    if (!container) return;
    if (!processes || processes.length === 0) {
        container.innerHTML = '<div class="card-description">No se encontraron procesos</div>';
        return;
    }
    const rows = processes.map(proc => {
        const highCpu = proc.cpu >= 80;
        const highMem = proc.mem >= 30;
        const isDemo = vmProcessLastDemoPid[vmName] && proc.pid === vmProcessLastDemoPid[vmName];
        const rowClass = isDemo ? 'process-row-demo' : (highCpu || highMem ? 'process-row-high' : (proc.cpu >= 50 || proc.mem >= 20 ? 'process-row-warn' : ''));
        return `
            <tr class="${rowClass}">
                <td>${proc.pid}</td>
                <td>${proc.user}</td>
                <td>${proc.cpu.toFixed(1)}%</td>
                <td>${proc.mem.toFixed(1)}%</td>
                <td>${proc.etime}</td>
                <td class="process-command">${proc.command}${isDemo ? ' <span class="process-demo-badge">demo</span>' : ''}</td>
                <td>
                    <button class="control-btn btn-warning btn-small" onclick="killVmProcess('${vmName}', ${proc.pid}, 'TERM')">Terminar</button>
                    <button class="control-btn btn-danger btn-small" onclick="killVmProcess('${vmName}', ${proc.pid}, 'KILL')">Forzar</button>
                </td>
            </tr>
        `;
    }).join('');
    container.innerHTML = `
        <table class="process-table">
            <thead>
                <tr>
                    <th>PID</th>
                    <th>Usuario</th>
                    <th>CPU</th>
                    <th>MEM</th>
                    <th>Tiempo</th>
                    <th>Comando</th>
                    <th>Acciones</th>
                </tr>
            </thead>
            <tbody>${rows}</tbody>
        </table>
    `;
    const lastUpdate = document.getElementById(`process-lastupdate-${vmId}`);
    if (lastUpdate && vmProcessLastUpdate[vmName]) {
        lastUpdate.textContent = `Última actualización: ${new Date(vmProcessLastUpdate[vmName]).toLocaleTimeString('es-ES')}`;
    }
}

async function killVmProcess(vmName, pid, signal) {
    const creds = vmProcessCredentials[vmName];
    if (!creds || !creds.user || !creds.password) {
        const status = await refreshVmProcessCredentialStatus(vmName);
        if (!status || !status.hasCredentials) {
            showNotification('Configura credenciales SSH primero', 'warning');
            showVmProcessCredentialsModal(vmName);
            return;
        }
    }
    if (!confirm(`¿Deseas ${signal === 'KILL' ? 'forzar' : 'terminar'} el proceso ${pid}?`)) {
        return;
    }
    try {
        const payload = {
            pid: pid,
            signal: signal
        };
        if (creds && creds.user && creds.password) {
            payload.user = creds.user;
            payload.password = creds.password;
            payload.ip = creds.ip;
            payload.sudoPassword = creds.sudoPassword;
        }
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/process/kill`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await response.json();
        if (data.success) {
            showNotification(`Proceso ${pid} detenido`, 'success');
            loadVmProcesses(vmName);
        } else {
            showNotification(`Error: ${data.error}`, 'error');
        }
    } catch (error) {
        showNotification(`Error: ${error.message}`, 'error');
    }
}

async function controlVmService(vmName, action) {
    const creds = vmProcessCredentials[vmName];
    if (!creds || !creds.user || !creds.password) {
        const status = await refreshVmProcessCredentialStatus(vmName);
        if (!status || !status.hasCredentials) {
            showNotification('Configura credenciales SSH primero', 'warning');
            showVmProcessCredentialsModal(vmName);
            return;
        }
    }
    const vmId = getVmDomId(vmName);
    const serviceInput = document.getElementById(`service-name-${vmId}`);
    if (!serviceInput || !serviceInput.value.trim()) {
        showNotification('Ingresa el nombre del servicio', 'warning');
        return;
    }
    const service = serviceInput.value.trim();
    try {
        const payload = {
            service: service,
            action: action
        };
        if (creds && creds.user && creds.password) {
            payload.user = creds.user;
            payload.password = creds.password;
            payload.ip = creds.ip;
            payload.sudoPassword = creds.sudoPassword;
        }
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/service/control`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await response.json();
        if (data.success) {
            showNotification(`Servicio ${service}: ${action} OK`, 'success');
        } else {
            showNotification(`Error: ${data.error}`, 'error');
        }
    } catch (error) {
        showNotification(`Error: ${error.message}`, 'error');
    }
}

// Cargar métricas en tiempo real
async function loadVMMetrics(vmName) {
    try {
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/metrics`);
        if (!response.ok) return null;
        const data = await response.json();
        return data.success ? data.metrics : null;
    } catch (error) {
        console.error('Error cargando métricas:', error);
        return null;
    }
}

// Cargar información de vCPUs
async function loadVMVcpuInfo(vmName) {
    try {
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/vcpuinfo`);
        if (!response.ok) return [];
        const data = await response.json();
        return data.success ? data.vcpuInfo : [];
    } catch (error) {
        console.error('Error cargando información de vCPU:', error);
        return [];
    }
}

// Renderizar métricas en tiempo real
function renderMetrics(metrics, vcpuInfo) {
    if (!metrics) {
        return '<div class="card-description">Métricas no disponibles (VM apagada)</div>';
    }
    
    return `
        <div class="metrics-grid">
            <div class="metric-card">
                <div class="metric-label">Memoria</div>
                <div class="metric-value">${metrics.memoryCurrentGB || 0} GB / ${metrics.memoryMaximumGB || 0} GB</div>
                <div class="metric-bar">
                    <div class="metric-bar-fill" style="width: ${metrics.memoryUsagePercent || 0}%; background: ${(metrics.memoryUsagePercent || 0) > 90 ? '#c0392b' : (metrics.memoryUsagePercent || 0) > 70 ? '#e67e22' : '#27ae60'}"></div>
                </div>
                <div class="metric-detail">${metrics.memoryUsagePercent || 0}% usado</div>
                </div>
            
            <div class="metric-card">
                <div class="metric-label">vCPUs</div>
                <div class="metric-value">${metrics.vcpuCurrent || 0} / ${metrics.vcpuMaximum || 0}</div>
                <div class="metric-detail">vCPUs activos</div>
                </div>
            
            <div class="metric-card">
                <div class="metric-label">Tiempo de CPU</div>
                <div class="metric-value">${metrics.cpuTimeHours || 0} horas</div>
                <div class="metric-detail">Usuario: ${metrics.cpuUserHours || 0}h | Sistema: ${metrics.cpuSystemHours || 0}h</div>
                </div>
                </div>
        ${vcpuInfo && vcpuInfo.length > 0 ? `
            <div class="vcpu-section" style="margin-top: 16px;">
                <div class="detail-section-title">Información de vCPUs</div>
                <div class="vcpu-grid">
                    ${vcpuInfo.map(vcpu => `
                        <div class="vcpu-card">
                            <div class="vcpu-header">vCPU ${vcpu.vcpu}</div>
                            <div class="vcpu-detail"><strong>CPU Física:</strong> ${vcpu.cpu || 'N/A'}</div>
                            <div class="vcpu-detail"><strong>Estado:</strong> ${vcpu.state || 'N/A'}</div>
                            <div class="vcpu-detail"><strong>Tiempo CPU:</strong> ${vcpu.cpuTime || 'N/A'}</div>
                </div>
                    `).join('')}
                </div>
            </div>
        ` : ''}
    `;
}

// Cargar discos de una VM
async function loadVMDisks(vmName) {
    try {
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/disks`);
        if (!response.ok) return [];
        const data = await response.json();
        return data.success ? data.disks : [];
    } catch (error) {
        console.error('Error cargando discos:', error);
        return [];
    }
}

// Cargar pools de almacenamiento
async function loadStoragePools() {
    try {
        const response = await fetch(`${API_BASE}/api/storage/pools`);
        if (!response.ok) return [];
        const data = await response.json();
        return data.success ? data.pools : [];
    } catch (error) {
        console.error('Error cargando pools:', error);
        return [];
    }
}

// Cargar interfaces de red de una VM
async function loadVMInterfaces(vmName) {
    try {
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/interfaces`);
        if (!response.ok) return [];
        const data = await response.json();
        return data.success ? data.interfaces : [];
    } catch (error) {
        console.error('Error cargando interfaces:', error);
        return [];
    }
}

// Cargar IPs de una VM
async function loadVMIPs(vmName) {
    try {
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/ips`);
        if (!response.ok) return [];
        const data = await response.json();
        return data.success ? data.ips : [];
    } catch (error) {
        console.error('Error cargando IPs:', error);
        return [];
    }
}

// Cargar interfaces WireGuard dentro de una VM (requiere credenciales SSH)
async function loadVMWireGuard(vmName) {
    const payload = {};
    const creds = vmProcessCredentials[vmName];
    if (creds && creds.user && creds.password) {
        payload.user = creds.user;
        payload.password = creds.password;
        payload.ip = creds.ip;
        payload.sudoPassword = creds.sudoPassword;
    }
    try {
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/wireguard`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await response.json();
        if (data.success) {
            return { interfaces: data.interfaces || [], source: data.source || null };
        }
        return { interfaces: [], error: data.error || 'No se pudo consultar WireGuard' };
    } catch (error) {
        console.error('Error cargando WireGuard:', error);
        return { interfaces: [], error: error.message };
    }
}

// Cargar redes virtuales
async function loadVirtualNetworks() {
    try {
        const response = await fetch(`${API_BASE}/api/networks`);
        if (!response.ok) return [];
        const data = await response.json();
        return data.success ? data.networks : [];
    } catch (error) {
        console.error('Error cargando redes virtuales:', error);
        return [];
    }
}

// Renderizar información de almacenamiento
function renderStorageInfo(disks, pools, volumes) {
    // Separar discos en categorías
    const formattedDisks = disks.filter(d => d.formatted && !d.isGhost);
    const unformattedDisks = disks.filter(d => !d.formatted && !d.isGhost && d.exists);
    const ghostDisks = disks.filter(d => d.isGhost);
    const otherDisks = disks.filter(d => !d.exists || (!d.formatted && !d.isGhost && !d.exists));
    
    return `
        <div class="storage-section">
            <div class="detail-section-title">Información de Almacenamiento</div>
            
            ${ghostDisks.length > 0 ? `
                <div class="storage-subsection ghost-section">
                    <div class="subsection-title">
                        ${renderIcon('alert-triangle', 'icon-sm')} Discos Fantasma (Creados pero no formateados ni en uso)
                        <span class="badge badge-danger">${ghostDisks.length}</span>
                    </div>
                    <div class="storage-list">
                        ${ghostDisks.map(disk => `
                            <div class="storage-item ghost-disk">
                                <div class="storage-item-header">
                                    <span class="storage-label">${disk.target}</span>
                                    <span class="badge badge-warning">FANTASMA</span>
                                </div>
                                <div class="storage-item-path">
                                    <code>${disk.source}</code>
                                </div>
                                <div class="storage-item-details">
                                    <span class="detail-badge">Tamaño: ${disk.sizeGB} GB</span>
                                    <span class="detail-badge detail-badge-danger">No formateado</span>
                                    <span class="detail-badge detail-badge-danger">No montado</span>
                                </div>
                            </div>
                        `).join('')}
                    </div>
                </div>
            ` : ''}
            
            <div class="storage-subsection">
                <div class="subsection-title">Discos Formateados y en Uso</div>
                ${formattedDisks.length > 0 ? `
                    <div class="storage-list">
                        ${formattedDisks.map(disk => `
                            <div class="storage-item">
                                <div class="storage-item-header">
                                    <span class="storage-label">${disk.target}</span>
                                    ${disk.mounted ? '<span class="badge badge-success">MONTADO</span>' : '<span class="badge badge-info">FORMATEADO</span>'}
                                </div>
                                <div class="storage-item-path">
                                    <code>${disk.source}</code>
                                </div>
                                <div class="storage-item-details">
                                    <span class="detail-badge">Tamaño: ${disk.sizeGB} GB</span>
                                    <span class="detail-badge detail-badge-success">FS: ${disk.filesystem || 'N/A'}</span>
                                    ${disk.mounted ? '<span class="detail-badge detail-badge-success">En uso</span>' : '<span class="detail-badge">No montado</span>'}
                                    ${disk.uuid ? `<span class="detail-badge">UUID: ${disk.uuid.substring(0, 8)}...</span>` : ''}
                                </div>
                            </div>
                        `).join('')}
                    </div>
                ` : '<div class="card-description">No hay discos formateados</div>'}
            </div>
            
            ${unformattedDisks.length > 0 ? `
                <div class="storage-subsection">
                    <div class="subsection-title">
                        Discos No Formateados
                        <span class="badge badge-warning">${unformattedDisks.length}</span>
                    </div>
                    <div class="storage-list">
                        ${unformattedDisks.map(disk => `
                            <div class="storage-item unformatted-disk">
                                <div class="storage-item-header">
                                    <span class="storage-label">${disk.target}</span>
                                    <span class="badge badge-warning">NO FORMATEADO</span>
                                </div>
                                <div class="storage-item-path">
                                    <code>${disk.source}</code>
                                </div>
                                <div class="storage-item-details">
                                    <span class="detail-badge">Tamaño: ${disk.sizeGB} GB</span>
                                    <span class="detail-badge detail-badge-warning">Sin sistema de archivos</span>
                                    ${disk.mounted ? `<span class="detail-badge detail-badge-danger">${renderIcon('alert-triangle', 'icon-xs')} Montado sin formato</span>` : '<span class="detail-badge">No montado</span>'}
                                </div>
                            </div>
                        `).join('')}
                    </div>
                </div>
            ` : ''}
            
            ${otherDisks.length > 0 ? `
                <div class="storage-subsection">
                    <div class="subsection-title">Otros Dispositivos</div>
                    <div class="storage-list">
                        ${otherDisks.map(disk => `
                            <div class="storage-item">
                                <div class="storage-item-header">
                                    <span class="storage-label">${disk.target}</span>
                                    ${!disk.exists ? '<span class="badge badge-secondary">NO EXISTE</span>' : ''}
                                </div>
                                <div class="storage-item-path">
                                    <code>${disk.source}</code>
                                </div>
                            </div>
                        `).join('')}
                    </div>
                </div>
            ` : ''}
            
            <div class="storage-subsection">
                <div class="subsection-title">Pools de Almacenamiento</div>
                ${pools.length > 0 ? `
                    <div class="storage-list">
                        ${pools.map(pool => `
                            <div class="storage-item">
                                <div class="storage-item-header">
                                    <span class="storage-label">${pool.name}</span>
                                    <span class="badge ${pool.state === 'running' ? 'badge-success' : 'badge-secondary'}">${pool.state}</span>
                                </div>
                                <div class="storage-item-path">
                                    <code>${pool.path || 'N/A'}</code>
                                </div>
                            </div>
                        `).join('')}
                    </div>
                ` : '<div class="card-description">No hay pools de almacenamiento disponibles</div>'}
            </div>
        </div>
    `;
}

// Renderizar información de red
function renderWireGuardInfo(wireguard, vmName) {
    if (!wireguard) {
        return '<div class="card-description">No hay datos de WireGuard</div>';
    }
    if (wireguard.error) {
        return `
            <div class="card-description" style="color: var(--error-color);">
                ${wireguard.error}
            </div>
            <div style="margin-top: 12px;">
                <button class="control-btn btn-info" onclick="showVmProcessCredentialsModal('${vmName}')">
                    Configurar credenciales SSH
                </button>
            </div>
        `;
    }
    if (!wireguard.interfaces || wireguard.interfaces.length === 0) {
        return '<div class="card-description">No hay interfaces WireGuard en la VM</div>';
    }
    return `
        <div class="network-list">
            ${wireguard.interfaces.map(wg => `
                <div class="network-item">
                    <div class="network-item-header">
                        <span class="network-label">${wg.name}</span>
                        <span class="badge badge-info">WireGuard</span>
                    </div>
                    ${wg.listenPort ? `<div class="network-item-detail"><strong>Listen:</strong> ${wg.listenPort}</div>` : ''}
                    ${wg.publicKey ? `<div class="network-item-detail"><strong>PublicKey:</strong> <code>${wg.publicKey.substring(0, 20)}...</code></div>` : ''}
                    ${wg.addresses && wg.addresses.length > 0 ? `
                        <div class="network-item-detail">
                            <strong>Direcciones:</strong>
                            ${wg.addresses.map(addr => `<code>${addr.address}${addr.prefix ? '/' + addr.prefix : ''}</code>`).join(' ')}
                        </div>
                    ` : ''}
                    <div class="network-item-detail">
                        <strong>Peers:</strong> ${wg.peers ? wg.peers.length : 0}
                    </div>
                </div>
            `).join('')}
        </div>
    `;
}

function renderNetworkInfo(interfaces, ips, networks, wireguard, vmName) {
    return `
        <div class="network-section">
            <div class="detail-section-title">Información de Red</div>
            
            <div class="network-subsection">
                <div class="subsection-title">Interfaces de Red</div>
                ${interfaces.length > 0 ? `
                    <div class="network-list">
                        ${interfaces.map(iface => `
                            <div class="network-item">
                                <div class="network-item-header">
                                    <span class="network-label">${iface.interface || iface.name || 'N/A'}</span>
                                    <span class="badge badge-info">${iface.type || 'N/A'}</span>
                                </div>
                                <div class="network-item-detail">
                                    <strong>Source:</strong> <code>${iface.source || 'N/A'}</code>
                                </div>
                                <div class="network-item-detail">
                                    <strong>Model:</strong> ${iface.model || 'N/A'}
                                </div>
                                <div class="network-item-detail">
                                    <strong>MAC:</strong> <code>${iface.mac || 'N/A'}</code>
                                </div>
                            </div>
                        `).join('')}
                    </div>
                ` : '<div class="card-description">No hay interfaces de red disponibles</div>'}
            </div>
            
            <div class="network-subsection">
                <div class="subsection-title">Direcciones IP</div>
                ${ips.length > 0 ? `
                    <div class="network-list">
                        ${ips.map(ip => `
                            <div class="network-item">
                                <div class="network-item-header">
                                    <span class="network-label">${ip.interface || ip.name || 'N/A'}</span>
                                </div>
                                <div class="network-item-detail">
                                    <strong>IP:</strong> <code>${ip.ip || ip.addr || 'N/A'}</code>
                                </div>
                                ${ip.mask || ip.prefix ? `<div class="network-item-detail"><strong>Prefijo:</strong> /${ip.prefix || ip.mask}</div>` : ''}
                            </div>
                        `).join('')}
                    </div>
                ` : '<div class="card-description">No hay direcciones IP asignadas</div>'}
            </div>

            <div class="network-subsection">
                <div class="subsection-title">WireGuard</div>
                ${renderWireGuardInfo(wireguard, vmName)}
            </div>
            
            <div class="network-subsection">
                <div class="subsection-title">Redes Virtuales</div>
                ${networks.length > 0 ? `
                    <div class="network-list">
                        ${networks.map(net => `
                            <div class="network-item">
                                <div class="network-item-header">
                                    <span class="network-label">${net.name}</span>
                                    <span class="badge ${net.state === 'active' ? 'badge-success' : 'badge-secondary'}">${net.state}</span>
                                </div>
                                <div class="network-item-detail">
                                    <strong>Tipo:</strong> ${net.type || 'N/A'}
                                </div>
                            </div>
                        `).join('')}
                    </div>
                ` : '<div class="card-description">No hay redes virtuales disponibles</div>'}
            </div>
        </div>
    `;
}

function buildVmControlHtml(vm) {
    return `
        <div class="vm-controls">
            ${vm.status === 'online' ? `
                <button class="control-btn btn-warning" onclick="controlVM('${vm.name}', 'shutdown')" title="Apagar VM de forma segura">
                    ${renderIcon('power', 'icon-sm')} Apagar
                </button>
                <button class="control-btn btn-danger" onclick="controlVM('${vm.name}', 'destroy')" title="Forzar apagado">
                    ${renderIcon('alert-triangle', 'icon-sm')} Forzar Apagado
                </button>
                <button class="control-btn btn-info" onclick="controlVM('${vm.name}', 'reboot')" title="Reiniciar VM">
                    ${renderIcon('refresh', 'icon-sm')} Reiniciar
                </button>
                <button class="control-btn btn-secondary" onclick="controlVM('${vm.name}', 'suspend')" title="Suspender VM">
                    ${renderIcon('pause', 'icon-sm')} Suspender
                </button>
            ` : `
                <button class="control-btn btn-success" onclick="controlVM('${vm.name}', 'start')" title="Iniciar VM">
                    ${renderIcon('play', 'icon-sm')} Iniciar
                </button>
                ${vm.status === 'suspended' ? `
                    <button class="control-btn btn-info" onclick="controlVM('${vm.name}', 'resume')" title="Reanudar VM">
                        ${renderIcon('play', 'icon-sm')} Reanudar
                    </button>
                ` : ''}
            `}
        </div>
    `;
}

function buildVmInfoHtml(vm) {
    return `
        <div class="detail-section-title">Información de la VM</div>
        <div style="font-size: 12px; line-height: 1.8;">
            <div><strong>Nombre:</strong> ${vm.name}</div>
            <div><strong>Estado:</strong> <span class="badge ${vm.status === 'online' ? 'badge-success' : vm.status === 'offline' ? 'badge-secondary' : 'badge-warning'}">${vm.status}</span></div>
            <div><strong>IP:</strong> <code>${vm.ip || 'N/A'}</code></div>
            <div><strong>CPU:</strong> ${vm.cpu || 'N/A'}</div>
            <div><strong>RAM:</strong> ${vm.ram || 'N/A'}</div>
            <div><strong>Disco:</strong> ${vm.disk || 'N/A'}</div>
            ${vm.uuid ? `<div><strong>UUID:</strong> <code style="font-size: 10px;">${vm.uuid}</code></div>` : ''}
            ${vm.autostart ? `<div><strong>Autostart:</strong> ${vm.autostart}</div>` : ''}
        </div>
    `;
}

// Renderizar contenido de VM con diseño de múltiples columnas
async function renderVMContent(vm) {
    const contentArea = document.getElementById('vmContent');
    if (!contentArea) return;
    
    // Cargar métricas si la VM está corriendo
    let metricsHtml = '';
    if (vm.status === 'online') {
        const metrics = await loadVMMetrics(vm.name);
        const vcpuInfo = await loadVMVcpuInfo(vm.name);
        metricsHtml = renderMetrics(metrics, vcpuInfo);
    } else {
        metricsHtml = '<div class="card-description">Métricas disponibles solo para VMs en ejecución</div>';
    }
    
    // Cargar información de almacenamiento (guardar para el modal)
    const disks = await loadVMDisks(vm.name);
    const pools = await loadStoragePools();
    currentVMStorageData = { disks, pools, volumes: [] };
    
    // Cargar información de red (guardar para el modal)
    const interfaces = await loadVMInterfaces(vm.name);
    const ips = await loadVMIPs(vm.name);
    const networks = await loadVirtualNetworks();
    const wireguard = await loadVMWireGuard(vm.name);
    currentVMNetworkData = { interfaces, ips, networks, wireguard, vmName: vm.name };
    
    // Contar elementos para mostrar resumen
    const storageCount = disks.length + pools.length;
    const wgCount = wireguard && wireguard.interfaces ? wireguard.interfaces.length : 0;
    const networkCount = interfaces.length + ips.length + networks.length + wgCount;
    
    const actionsHtml = `
        <button class="modal-trigger-btn" onclick="showVMInfoControlModal('${vm.name}')">
            <div class="modal-trigger-icon">${renderIcon('sliders', 'icon-xl')}</div>
            <div style="font-weight: 600; margin-bottom: 4px;">Información y control</div>
            <div style="font-size: 12px; color: var(--text-secondary);">Detalles, control y ajustes</div>
        </button>
        <button class="modal-trigger-btn" onclick="showVMProcessModal('${vm.name}')">
            <div class="modal-trigger-icon">${renderIcon('activity', 'icon-xl')}</div>
            <div style="font-weight: 600; margin-bottom: 4px;">Procesos y servicios</div>
            <div style="font-size: 12px; color: var(--text-secondary);">Tabla de procesos y acciones</div>
        </button>
        <button class="modal-trigger-btn" onclick="showDeployModal('${vm.name}')">
            <div class="modal-trigger-icon">${renderIcon('rocket', 'icon-xl')}</div>
            <div style="font-weight: 600; margin-bottom: 4px;">Despliegue</div>
            <div style="font-size: 12px; color: var(--text-secondary);">Docker y despliegues</div>
        </button>
    `;
    
    const vmHeaderHtml = `
        <div class="vm-detail-header">
            <div class="vm-detail-title">${vm.name}</div>
            <div class="vm-detail-subtitle">Detalle de la VM seleccionada</div>
        </div>
    `;

    // Layout de múltiples columnas - Dashboard completo
    contentArea.innerHTML = `
        <div class="vm-dashboard">
            ${vmHeaderHtml}
            <!-- Acciones en cards independientes (sin panel) -->
            <div class="vm-dashboard-actions-row">
                <div class="vm-dashboard-actions-grid">
                    ${actionsHtml}
                </div>
            </div>

            <!-- Columna izquierda -->
            <div class="vm-dashboard-panel vm-dashboard-col-left">
                <div class="vm-dashboard-panel-header">Métricas en Tiempo Real</div>
                <div class="vm-dashboard-panel-body">
                    ${metricsHtml}
                </div>
            </div>
            
            <!-- Botones para abrir modales de Almacenamiento y Red -->
            <div class="vm-dashboard-panel vm-dashboard-col-full">
                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 16px;">
                    <button class="modal-trigger-btn" onclick="showStorageModal('${vm.name}')">
                        <div class="modal-trigger-icon">${renderIcon('database', 'icon-xl')}</div>
                        <div style="font-weight: 600; margin-bottom: 4px;">Almacenamiento</div>
                        <div style="font-size: 12px; color: var(--text-secondary);">
                            ${storageCount} elemento${storageCount !== 1 ? 's' : ''} disponible${storageCount !== 1 ? 's' : ''}
                        </div>
                    </button>
                    <button class="modal-trigger-btn" onclick="showNetworkModal('${vm.name}')">
                        <div class="modal-trigger-icon">${renderIcon('globe', 'icon-xl')}</div>
                        <div style="font-weight: 600; margin-bottom: 4px;">Red</div>
                        <div style="font-size: 12px; color: var(--text-secondary);">
                            ${networkCount} elemento${networkCount !== 1 ? 's' : ''} disponible${networkCount !== 1 ? 's' : ''}
                        </div>
                    </button>
                </div>
            </div>
        </div>
    `;

    await refreshVmProcessCredentialStatus(vm.name);
    updateVmProcessCredentialStatusUI(vm.name);
}

function showVMInfoControlModal(vmName) {
    const vms = (appData.vms && appData.vms[currentKVM]) ? appData.vms[currentKVM] : [];
    const vm = vms.find(v => v.name === vmName || v.id === vmName);
    if (!vm) {
        showNotification('VM no encontrada', 'error');
        return;
    }
    const modal = document.getElementById('vmInfoControlModal');
    const modalTitle = document.getElementById('vmInfoControlModalTitle');
    const modalBody = document.getElementById('vmInfoControlModalBody');
    if (!modal || !modalTitle || !modalBody) return;
    modalTitle.textContent = `Información y control - ${vm.name}`;
    modalBody.innerHTML = `
        ${buildVmInfoHtml(vm)}
        <div style="margin-top: 16px; padding-top: 16px; border-top: 1px solid var(--border-color);">
            <div class="detail-section-title" style="margin-bottom: 12px;">Control de VM</div>
            ${buildVmControlHtml(vm)}
        </div>
        <div style="margin-top: 16px; padding-top: 16px; border-top: 1px solid var(--border-color);">
            ${renderSettingsHtml(vm)}
        </div>
    `;
    modal.classList.add('active');
}

function closeVMInfoControlModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('vmInfoControlModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

// Actualizar métricas de VM
async function updateVMMetrics(vmName) {
    const metrics = await loadVMMetrics(vmName);
    const vcpuInfo = await loadVMVcpuInfo(vmName);
    
    const contentArea = document.getElementById('vmContent');
    if (!contentArea) return;
    
    // Buscar la sección de métricas y actualizarla
    const metricsPanel = contentArea.querySelector('.vm-dashboard-col-left .vm-dashboard-panel-body');
    if (metricsPanel) {
        metricsPanel.innerHTML = renderMetrics(metrics, vcpuInfo);
    }
    
    // Actualizar alertas si la VM está seleccionada
    if (currentVM) {
        const vms = (appData.vms && appData.vms[currentKVM]) ? appData.vms[currentKVM] : [];
        const vm = vms.find(v => (v.id || v.name) === currentVM);
        if (vm) {
            await detectVMAlerts(vm);
            renderSidebar(); // Actualizar sidebar para mostrar nuevas alertas
        }
    }
}

// Controlar VM (start, shutdown, destroy, reboot, suspend, resume)
async function controlVM(vmName, action) {
    if (!isAdminRole()) {
        requestApproval('vm_control', { vmName, action });
        return;
    }
    // Confirmación para acciones destructivas
    if (action === 'destroy') {
        if (!confirm(`¿Estás seguro de que deseas FORZAR el apagado de ${vmName}?\n\nEsta acción puede causar pérdida de datos.`)) {
        return;
    }
    } else if (action === 'shutdown') {
        if (!confirm(`¿Deseas apagar ${vmName} de forma segura?`)) {
            return;
        }
    } else if (action === 'reboot') {
        if (!confirm(`¿Deseas reiniciar ${vmName}?`)) {
            return;
        }
    }
    
    try {
        showLoadingOverlay(`Ejecutando ${action}...`);
        
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/control`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ action: action })
        });
        
        const data = await response.json();
        
        if (data.success) {
            showNotification(`VM ${vmName} ${action} ejecutado correctamente`, 'success');
            
            // Limpiar intervalo de métricas si existe
            if (metricsUpdateInterval) {
                clearInterval(metricsUpdateInterval);
                metricsUpdateInterval = null;
            }
            
            // Recargar datos y actualizar vista
            await loadRealData();
            const vms = (appData.vms && appData.vms[currentKVM]) ? appData.vms[currentKVM] : [];
            const updatedVM = vms.find(v => v.id === vmName || v.name === vmName);
            if (updatedVM) {
                await renderVMContent(updatedVM);
                // Actualizar alertas y sidebar
                await detectVMAlerts(updatedVM);
                renderSidebar();
                if (updatedVM.status === 'online') {
                    await updateVMMetrics(updatedVM.name);
                    metricsUpdateInterval = setInterval(() => updateVMMetrics(updatedVM.name), 5000);
                }
            }
        } else {
            showNotification(data.error || `Error al ejecutar ${action}`, 'error');
        }
    } catch (error) {
        console.error(`Error ejecutando ${action}:`, error);
        showNotification(`Error al ejecutar ${action}: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

// Renderizar configuración de VM
function renderSettingsHtml(vm) {
    const isVmOnline = vm.status === 'online';
    const currentVcpus = vm.cpu ? vm.cpu.split(' ')[0] : '1';
    const currentRamMB = vm.ramMB || (vm.ram ? parseInt(vm.ram.replace(/[^0-9]/g, '')) : 1024);

    return `
        <div class="settings-section">
            <div class="detail-section-title">Configuración de la Máquina Virtual</div>

            <div class="settings-item">
                <div class="settings-header">
                    <span class="settings-label">Inicio Automático</span>
                    <label class="switch">
                        <input type="checkbox" id="autostartToggle" ${vm.autostart === 'enable' ? 'checked' : ''}
                            onchange="configureVM('${vm.name}', 'autostart', this.checked)">
                        <span class="slider round"></span>
                    </label>
                </div>
                <p class="settings-description">Controla si la VM se inicia automáticamente con el host KVM.</p>
            </div>

            <div class="settings-item">
                <div class="settings-header">
                    <span class="settings-label">Número de vCPUs</span>
                    <input type="number" id="vcpuInput-${vm.name}" value="${currentVcpus}" min="1" max="32"
                        ${isVmOnline ? 'disabled' : ''} class="settings-input">
                    <button class="control-btn btn-primary" ${isVmOnline ? 'disabled' : ''}
                        onclick="configureVM('${vm.name}', 'setvcpus')">
                        Guardar
                    </button>
                </div>
                <p class="settings-description">Cambia el número de CPUs virtuales asignadas. Requiere que la VM esté apagada.</p>
                ${isVmOnline ? `<p class="settings-warning">${renderIcon('alert-triangle', 'icon-xs')} La VM debe estar apagada para cambiar el número de vCPUs.</p>` : ''}
            </div>

            <div class="settings-item">
                <div class="settings-header">
                    <span class="settings-label">Memoria Asignada (MB)</span>
                    <input type="number" id="memoryInput-${vm.name}" min="64" step="64" 
                           value="${currentRamMB}" class="settings-input" placeholder="Memoria en MB">
                    <button class="control-btn btn-primary" 
                            onclick="configureVM('${vm.name}', 'setmem')">
                        Guardar
                    </button>
                </div>
                <p class="settings-description">Cambia la cantidad de memoria RAM asignada a la VM. Se puede cambiar en caliente.</p>
            </div>
        </div>
    `;
}

// Configurar VM (autostart, setvcpus, setmem)
async function configureVM(vmName, action, enable = null) {
    if (!isAdminRole() && (action === 'setvcpus' || action === 'setmem')) {
        if (action === 'setvcpus') {
            const input = document.getElementById(`vcpuInput-${vmName}`);
            const requested = parseInt(input?.value || '', 10);
            if (!Number.isInteger(requested) || requested < 1) {
                showNotification('Por favor ingresa un número de CPUs válido', 'error');
                return;
            }
            requestApproval('vm_resource', {
                kind: 'vm_resource',
                vmName,
                resource: 'cpu',
                requested: { value: requested, unit: 'vCPU' }
            });
            return;
        }
        if (action === 'setmem') {
            const input = document.getElementById(`memoryInput-${vmName}`);
            const requestedMB = parseInt(input?.value || '', 10);
            if (!Number.isInteger(requestedMB) || requestedMB < 64) {
                showNotification('Por favor ingresa una cantidad de memoria válida', 'error');
                return;
            }
            const requestedGB = Math.round((requestedMB / 1024) * 2) / 2;
            requestApproval('vm_resource', {
                kind: 'vm_resource',
                vmName,
                resource: 'memory',
                requested: { value: requestedGB, unit: 'GB' }
            });
            return;
        }
    }
    try {
        showLoadingOverlay('Configurando VM...');
        
        let body = { action: action };
        
        if (action === 'autostart') {
            body.enable = enable;
        } else if (action === 'setvcpus') {
            const input = document.getElementById(`vcpuInput-${vmName}`);
            if (!input || !input.value) {
                showNotification('Por favor ingresa un número de CPUs válido', 'error');
                hideLoadingOverlay();
        return;
            }
            body.vcpuCount = parseInt(input.value);
        } else if (action === 'setmem') {
            const input = document.getElementById(`memoryInput-${vmName}`);
            if (!input || !input.value) {
                showNotification('Por favor ingresa una cantidad de memoria válida', 'error');
                hideLoadingOverlay();
                return;
            }
            body.memoryMB = parseInt(input.value);
        }
        
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/configure`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body)
        });
        
        const data = await response.json();
        
        if (data.success) {
            showNotification(data.message, 'success');
            // Recargar información de la VM
            await loadRealData();
            const vms = (appData.vms && appData.vms[currentKVM]) ? appData.vms[currentKVM] : [];
            const updatedVM = vms.find(v => v.id === vmName || v.name === vmName);
            if (updatedVM) {
                await renderVMContent(updatedVM);
            }
        } else {
            showNotification(data.error || 'Error al configurar la VM', 'error');
        }
    } catch (error) {
        console.error('Error configurando VM:', error);
        showNotification('Error al configurar la VM: ' + error.message, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

async function configureVMWithValue(vmName, action, value) {
    try {
        showLoadingOverlay('Aplicando cambio...');
        const body = { action };
        if (action === 'setvcpus') {
            const vcpuCount = Math.round(Number(value));
            if (!Number.isFinite(vcpuCount) || vcpuCount < 1) {
                throw new Error('Número de CPUs inválido');
            }
            body.vcpuCount = vcpuCount;
        } else if (action === 'setmem') {
            const memoryMB = Math.round(Number(value));
            if (!Number.isFinite(memoryMB) || memoryMB < 64) {
                throw new Error('Memoria inválida');
            }
            body.memoryMB = memoryMB;
        } else {
            throw new Error('Acción inválida');
        }
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/configure`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body)
        });
        const data = await response.json();
        if (!data.success) {
            throw new Error(data.error || 'Error al configurar la VM');
        }
        showNotification(data.message || 'Configuración aplicada', 'success');
        await loadRealData();
        return data;
    } finally {
        hideLoadingOverlay();
    }
}

async function configureVmResourceRequest(vmName, resource, value, unit = '') {
    const cleanResource = resource === 'ram' ? 'memory' : resource;
    let body = {};
    if (cleanResource === 'vcpu' || cleanResource === 'cpu') {
        const count = parseInt(value, 10);
        if (!Number.isInteger(count) || count < 1) {
            throw new Error('Número de vCPU inválido');
        }
        body = { action: 'setvcpus', vcpuCount: count };
    } else if (cleanResource === 'memory') {
        let memoryMB = 0;
        if (String(unit || '').toLowerCase().includes('mb')) {
            memoryMB = parseInt(value, 10);
        } else {
            const gb = Number(value);
            if (!Number.isFinite(gb)) {
                throw new Error('Memoria inválida');
            }
            memoryMB = Math.round(gb * 1024);
        }
        if (!Number.isInteger(memoryMB) || memoryMB < 64) {
            throw new Error('Memoria inválida');
        }
        const normalizedMB = Math.max(64, Math.round(memoryMB / 64) * 64);
        body = { action: 'setmem', memoryMB: normalizedMB };
    } else {
        throw new Error('Recurso inválido');
    }
    const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/configure`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
    });
    const data = await response.json();
    if (!data.success) {
        throw new Error(data.error || 'Error al configurar la VM');
    }
    await loadRealData();
}

// Mostrar/ocultar loading overlay
function showLoadingOverlay(message, progressPercent = null) {
    const overlay = document.getElementById('loadingOverlay');
    if (!overlay) return;
    const text = overlay.querySelector('.loading-text');
    const fill = overlay.querySelector('.loading-bar-fill');
    if (overlay) {
        if (text && message) text.textContent = message;
        if (fill) {
            const numericProgress = Number(progressPercent);
            if (Number.isFinite(numericProgress)) {
                const clamped = Math.max(0, Math.min(100, Math.round(numericProgress)));
                fill.style.animation = 'none';
                fill.style.transform = 'translateX(0)';
                fill.style.width = `${clamped}%`;
            } else {
                fill.style.width = '';
                fill.style.transform = '';
                fill.style.animation = '';
            }
        }
        overlay.classList.add('active');
    }
}

function hideLoadingOverlay() {
    const overlay = document.getElementById('loadingOverlay');
    if (overlay) {
        const fill = overlay.querySelector('.loading-bar-fill');
        if (fill) {
            fill.style.width = '';
            fill.style.transform = '';
            fill.style.animation = '';
        }
        overlay.classList.remove('active');
    }
}

// Mostrar notificación
function showNotification(message, type = 'info') {
    // Crear elemento de notificación
    const notification = document.createElement('div');
    notification.className = `notification notification-${type}`;
    notification.textContent = message;
    notification.style.cssText = `
        position: fixed;
        top: 20px;
        right: 20px;
        padding: 12px 20px;
        background: ${type === 'success' ? '#27ae60' : type === 'error' ? '#c0392b' : '#3498db'};
        color: white;
        border-radius: 4px;
        box-shadow: 0 4px 12px rgba(0,0,0,0.15);
        z-index: 10002;
        animation: slideIn 0.3s ease;
    `;
    
    document.body.appendChild(notification);
    
    setTimeout(() => {
        notification.style.animation = 'slideOut 0.3s ease';
        setTimeout(() => notification.remove(), 300);
    }, 3000);
}

// Navegación entre capas
function showLayer(layerNumber) {
    currentLayer = layerNumber;
    goToLayer(layerNumber);
}

function goBackToLayer(layerNumber) {
    if (layerNumber === 0) {
        renderLayer0();
    } else if (layerNumber === 1) {
        if (currentKVM) {
            currentVM = null;
            goToLayer(1);
            renderVMsForKVM(currentKVM);
            renderSidebar();
        } else {
            renderLayer0();
        }
    } else {
        goToLayer(layerNumber);
    }
}

function goBackFromVmHeader() {
    if (currentKVM && currentVM) {
        goBackToLayer(1);
        return;
    }
    goBackToLayer(0);
}

// Cargar discos del sistema físico
async function loadSystemDisks() {
    try {
        const response = await fetch(`${API_BASE}/api/system/disks`);
        if (!response.ok) return [];
        const data = await response.json();
        return data.success ? data.disks : [];
    } catch (error) {
        console.error('Error cargando discos del sistema:', error);
        return [];
    }
}

// Renderizar información de discos del sistema físico
function renderSystemDisksInfo(disks) {
    if (!disks || disks.length === 0) {
        return '<div class="card-description">No hay discos disponibles</div>';
    }
    
    // Separar discos en categorías
    const formattedDisks = disks.filter(d => d.formatted && !d.isGhost);
    const unformattedDisks = disks.filter(d => !d.formatted && !d.isGhost);
    const ghostDisks = disks.filter(d => d.isGhost);
    
    return `
        <div class="storage-section">
            ${ghostDisks.length > 0 ? `
                <div class="storage-subsection ghost-section">
                    <div class="subsection-title">
                        ${renderIcon('alert-triangle', 'icon-sm')} Discos Fantasma (Creados pero no formateados ni en uso)
                        <span class="badge badge-danger">${ghostDisks.length}</span>
                    </div>
                    <div class="storage-list">
                        ${ghostDisks.map(disk => `
                            <div class="storage-item ghost-disk">
                                <div class="storage-item-header">
                                    <span class="storage-label">${disk.name}</span>
                                    <span class="badge badge-warning">FANTASMA</span>
                    </div>
                                <div class="storage-item-path">
                                    <code>${disk.path}</code>
                                </div>
                                <div class="storage-item-details">
                                    <span class="detail-badge">Tamaño: ${disk.sizeGB} GB</span>
                                    <span class="detail-badge detail-badge-danger">No formateado</span>
                                    <span class="detail-badge detail-badge-danger">No montado</span>
                    </div>
                </div>
            `).join('')}
        </div>
                </div>
            ` : ''}
            
            <div class="storage-subsection">
                <div class="subsection-title">Discos Formateados y en Uso</div>
                ${formattedDisks.length > 0 ? `
                    <div class="storage-list">
                        ${formattedDisks.map(disk => `
                            <div class="storage-item">
                                <div class="storage-item-header">
                                    <span class="storage-label">${disk.name}</span>
                                    ${disk.mounted ? '<span class="badge badge-success">MONTADO</span>' : '<span class="badge badge-info">FORMATEADO</span>'}
                                </div>
                                <div class="storage-item-path">
                                    <code>${disk.path}</code>
                                </div>
                                <div class="storage-item-details">
                                    <span class="detail-badge">Tamaño: ${disk.sizeGB} GB</span>
                                    <span class="detail-badge detail-badge-success">FS: ${disk.filesystem || 'N/A'}</span>
                                    ${disk.mounted ? `<span class="detail-badge detail-badge-success">Montado en: ${disk.mountpoint || 'N/A'}</span>` : '<span class="detail-badge">No montado</span>'}
                                    ${disk.uuid ? `<span class="detail-badge">UUID: ${disk.uuid.substring(0, 8)}...</span>` : ''}
                                </div>
                            </div>
                        `).join('')}
                    </div>
                ` : '<div class="card-description">No hay discos formateados</div>'}
            </div>
            
            ${unformattedDisks.length > 0 ? `
                <div class="storage-subsection">
                    <div class="subsection-title">
                        Discos No Formateados
                        <span class="badge badge-warning">${unformattedDisks.length}</span>
                    </div>
                    <div class="storage-list">
                        ${unformattedDisks.map(disk => `
                            <div class="storage-item unformatted-disk">
                                <div class="storage-item-header">
                                    <span class="storage-label">${disk.name}</span>
                                    <span class="badge badge-warning">NO FORMATEADO</span>
                                </div>
                                <div class="storage-item-path">
                                    <code>${disk.path}</code>
                                </div>
                                <div class="storage-item-details">
                                    <span class="detail-badge">Tamaño: ${disk.sizeGB} GB</span>
                                    <span class="detail-badge detail-badge-warning">Sin sistema de archivos</span>
                                    ${disk.mounted ? `<span class="detail-badge detail-badge-danger">${renderIcon('alert-triangle', 'icon-xs')} Montado sin formato</span>` : '<span class="detail-badge">No montado</span>'}
                                </div>
                            </div>
                        `).join('')}
                    </div>
                </div>
            ` : ''}
        </div>
    `;
}

// Mostrar información detallada de KVM en popup
async function showKVMInfo(kvmId) {
    if (!guardKvmAccess()) {
        return;
    }
    const kvms = appData.kvms || [];
    const kvm = kvms.find(k => k.id === kvmId);
    
    if (!kvm) {
        console.error(`KVM ${kvmId} no encontrado`);
        return;
    }
    
    const modal = document.getElementById('kvmInfoModal');
    const modalTitle = document.getElementById('modalKVMTitle');
    const modalBody = document.getElementById('modalKVMBody');
    
    if (!modal || !modalTitle || !modalBody) return;
    
    modalTitle.textContent = `Información de ${kvm.name}`;
    
    // Mostrar loading mientras cargamos los discos
    modalBody.innerHTML = '<div class="card-description">Cargando información...</div>';
    modal.classList.add('active');
    
    // Obtener número de VMs para este KVM
    const vms = (appData.vms && appData.vms[kvmId]) ? appData.vms[kvmId] : [];
    
    // Cargar discos del sistema físico
    const systemDisks = await loadSystemDisks();
    const disksHtml = renderSystemDisksInfo(systemDisks);
    
    modalBody.innerHTML = `
        <div class="modal-info-section">
            <div class="modal-info-item">
                <span class="modal-info-label">Nombre:</span>
                <span class="modal-info-value">${kvm.name}</span>
            </div>
            <div class="modal-info-item">
                <span class="modal-info-label">Estado:</span>
                <span class="modal-info-value">
                    <span class="badge ${kvm.status === 'online' ? 'badge-success' : 'badge-warning'}">${kvm.status}</span>
                    </span>
                </div>
            <div class="modal-info-item">
                <span class="modal-info-label">Descripción:</span>
                <span class="modal-info-value">${kvm.description || 'Sin descripción'}</span>
                </div>
            <div class="modal-info-item">
                <span class="modal-info-label">IP:</span>
                <span class="modal-info-value"><code>${kvm.ip || 'N/A'}</code></span>
                </div>
            <div class="modal-info-item">
                <span class="modal-info-label">Hostname:</span>
                <span class="modal-info-value"><code>${kvm.hostname || 'N/A'}</code></span>
                </div>
            <div class="modal-info-item">
                <span class="modal-info-label">Ubicación:</span>
                <span class="modal-info-value">${kvm.location || 'N/A'}</span>
                </div>
            <div class="modal-info-item">
                <span class="modal-info-label">CPU:</span>
                <span class="modal-info-value">${kvm.cpu || 'N/A'}</span>
            </div>
            <div class="modal-info-item">
                <span class="modal-info-label">RAM:</span>
                <span class="modal-info-value">${kvm.ram || 'N/A'}</span>
            </div>
            <div class="modal-info-item">
                <span class="modal-info-label">Disco:</span>
                <span class="modal-info-value">${kvm.disk || 'N/A'}</span>
            </div>
            <div class="modal-info-item">
                <span class="modal-info-label">Hypervisor:</span>
                <span class="modal-info-value"><code>${kvm.hypervisor || 'N/A'}</code></span>
            </div>
            <div class="modal-info-item">
                <span class="modal-info-label">Máquinas Virtuales:</span>
                <span class="modal-info-value">${vms.length} VM(s)</span>
            </div>
        </div>
        
        ${vms.length > 0 ? `
            <div class="modal-info-section" style="margin-top: 24px; padding-top: 24px; border-top: 1px solid var(--border-color);">
                <div class="modal-info-item">
                    <span class="modal-info-label">Lista de VMs:</span>
                    <div style="margin-top: 8px;">
                        ${vms.map(vm => `
                            <div style="padding: 6px 0; border-bottom: 1px solid var(--bg-tertiary);">
                                <strong>${vm.name}</strong> 
                                <span class="badge ${vm.status === 'online' ? 'badge-success' : vm.status === 'offline' ? 'badge-secondary' : 'badge-warning'}" style="margin-left: 8px;">${vm.status}</span>
                                <div style="font-size: 11px; color: var(--text-secondary); margin-top: 4px;">
                                    ${vm.cpu || 'N/A'} • ${vm.ram || 'N/A'} • ${vm.disk || 'N/A'}
                                </div>
                            </div>
                        `).join('')}
                    </div>
                </div>
            </div>
        ` : ''}
        
        <div class="modal-info-section" style="margin-top: 24px; padding-top: 24px; border-top: 1px solid var(--border-color);">
            <div class="detail-section-title" style="margin-bottom: 16px;">Discos del Sistema Físico</div>
            ${disksHtml}
        </div>
    `;
    
    modal.classList.add('active');
}

// Cerrar modal de información de KVM
function closeKVMInfoModal(event) {
    if (event && event.target !== event.currentTarget) {
        return; // No cerrar si se hace clic dentro del modal
    }
    const modal = document.getElementById('kvmInfoModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

// ==================== FUNCIONES WIREGUARD ====================

// Mostrar panel de OpenVPN
function showOpenVPNPanel() {
    if (!hasModuleAccess([DEMO_MODULES.WIREGUARD, DEMO_MODULES.OPENVPN])) {
        showNotification('No tienes acceso al módulo WireGuard/OpenVPN', 'warning');
        navigateToFirstAllowedPanel();
        return;
    }
    // Limpiar intervalos de otras secciones
    if (metricsUpdateInterval) {
        clearInterval(metricsUpdateInterval);
        metricsUpdateInterval = null;
    }
    setAppsBackupLayout(false);
    setAppsLayout(false);
    setWireGuardLayout(true);
    setNasLayout(false);
    
    // Ocultar todos los paneles
    document.querySelectorAll('.content-panel').forEach(panel => {
        panel.classList.add('hidden');
    });
    
    // Mostrar panel de OpenVPN
    const openvpnPanel = document.getElementById('openvpnPanel');
    if (openvpnPanel) {
        openvpnPanel.classList.remove('hidden');
        loadOpenVPNServers();
        
        // Actualizar cada 5 segundos para ver estadísticas en tiempo real
        if (openvpnUpdateInterval) {
            clearInterval(openvpnUpdateInterval);
        }
        openvpnUpdateInterval = setInterval(() => {
            loadOpenVPNServers();
        }, 5000);
    }
}

function wgDemoAppendOutput(message, type = 'info') {
    const output = document.getElementById('wg-demo-output');
    if (!output) return;
    const time = new Date().toLocaleTimeString('es-ES', { hour12: false });
    const prefix = type === 'error' ? 'ERROR' : 'INFO';
    const line = `[${time}] ${prefix}: ${message}`;
    output.textContent = output.textContent ? `${output.textContent}\n${line}` : line;
    output.scrollTop = output.scrollHeight;
}

function wgDemoGetInputValue(id, fallback = '') {
    const el = document.getElementById(id);
    if (!el) return fallback;
    const value = (el.value || '').trim();
    return value || fallback;
}

function wgDemoSetSelectedContainer(name) {
    wgDemoSelectedContainer = name || '';
    const select = document.getElementById('wg-demo-container-select');
    if (select && name) {
        select.value = name;
    }
    const label = document.getElementById('wg-demo-container-label');
    if (label) {
        label.textContent = name ? `Activo: ${name}` : 'Sin contenedor seleccionado';
    }
}

function wgDemoEnsureContainerSelected() {
    const selected = wgDemoSelectedContainer || wgDemoGetInputValue('wg-demo-container-select', '');
    if (!selected) {
        showNotification('Selecciona un contenedor (Listar contenedores)', 'warning');
        wgDemoAppendOutput('No hay contenedor seleccionado. Usa "Listar contenedores".', 'error');
        return null;
    }
    wgDemoSelectedContainer = selected;
    return selected;
}

function wgDemoPayload(extra = {}) {
    return {
        user: WG_DEVOPS_DEMO_CONFIG.user,
        password: WG_DEVOPS_DEMO_CONFIG.password,
        sudoPassword: WG_DEVOPS_DEMO_CONFIG.sudoPassword,
        ip: WG_DEVOPS_DEMO_CONFIG.host,
        ...extra
    };
}

async function wgDemoSaveCredentials() {
    try {
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(WG_DEVOPS_DEMO_CONFIG.vmName)}/ssh-credentials`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(wgDemoPayload())
        });
        const data = await response.json();
        if (data.success) {
            wgDemoAppendOutput('Credenciales demo guardadas.', 'info');
            showNotification('Credenciales demo guardadas', 'success');
        } else {
            throw new Error(data.error || 'No se pudieron guardar credenciales');
        }
    } catch (error) {
        wgDemoAppendOutput(error.message, 'error');
        showNotification(`Error guardando credenciales: ${error.message}`, 'error');
    }
}

async function wgDemoRequest(path, body, successMessage) {
    const response = await fetch(`${API_BASE}${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
    });
    const data = await response.json();
    if (!data.success) {
        throw new Error(data.error || 'Error en la operación');
    }
    if (successMessage) {
        wgDemoAppendOutput(successMessage, 'info');
    }
    return data;
}

async function wgDemoDiscoverRepos() {
    try {
        const data = await wgDemoRequest(
            `/api/vm/${encodeURIComponent(WG_DEVOPS_DEMO_CONFIG.vmName)}/deploy/discover`,
            wgDemoPayload(),
            'Repos detectados correctamente.'
        );
        const repos = data.repos || [];
        wgDemoAppendOutput(`Repos encontrados: ${repos.map(r => r.path).join(', ') || 'ninguno'}`, 'info');
        const repoPath = wgDemoGetInputValue('wg-demo-repo-path', WG_DEVOPS_DEMO_CONFIG.repoPath);
        const composeFile = wgDemoGetInputValue('wg-demo-compose-file', WG_DEVOPS_DEMO_CONFIG.composeFile);
        const match = repos.find(r => r.path === repoPath);
        if (match) {
            await wgDemoSelectRepo(repoPath, composeFile);
        }
    } catch (error) {
        wgDemoAppendOutput(error.message, 'error');
        showNotification(`Error detectando repos: ${error.message}`, 'error');
    }
}

async function wgDemoSelectRepo(pathOverride, composeOverride) {
    try {
        const pathValue = pathOverride || wgDemoGetInputValue('wg-demo-repo-path', WG_DEVOPS_DEMO_CONFIG.repoPath);
        const composeValue = composeOverride || wgDemoGetInputValue('wg-demo-compose-file', WG_DEVOPS_DEMO_CONFIG.composeFile);
        const data = await wgDemoRequest(
            `/api/vm/${encodeURIComponent(WG_DEVOPS_DEMO_CONFIG.vmName)}/deploy/select`,
            { path: pathValue, composeFile: composeValue },
            `Repo seleccionado: ${pathValue}`
        );
        if (data.selection) {
            wgDemoAppendOutput(`Compose: ${data.selection.composeFile || 'default'}`, 'info');
        }
    } catch (error) {
        wgDemoAppendOutput(error.message, 'error');
        showNotification(`Error seleccionando repo: ${error.message}`, 'error');
    }
}

async function wgDemoDeploy() {
    try {
        const pathValue = wgDemoGetInputValue('wg-demo-repo-path', WG_DEVOPS_DEMO_CONFIG.repoPath);
        const composeValue = wgDemoGetInputValue('wg-demo-compose-file', WG_DEVOPS_DEMO_CONFIG.composeFile);
        const data = await wgDemoRequest(
            `/api/vm/${encodeURIComponent(WG_DEVOPS_DEMO_CONFIG.vmName)}/deploy/run`,
            wgDemoPayload({ path: pathValue, composeFile: composeValue }),
            'Despliegue ejecutado.'
        );
        wgDemoAppendOutput(`Salida despliegue: ${data.output || 'OK'}`, 'info');
    } catch (error) {
        wgDemoAppendOutput(error.message, 'error');
        showNotification(`Error en despliegue: ${error.message}`, 'error');
    }
}

async function wgDemoDockerList() {
    try {
        const data = await wgDemoRequest(
            `/api/vm/${encodeURIComponent(WG_DEVOPS_DEMO_CONFIG.vmName)}/docker/list`,
            wgDemoPayload(),
            'Contenedores listados.'
        );
        const containers = (data.containers || []).filter(c => c && c.name);
        const options = containers
            .map(c => c.name)
            .filter(name => name);
        const select = document.getElementById('wg-demo-container-select');
        if (select) {
            select.innerHTML = options.length
                ? options.map(name => `<option value="${name}">${name}</option>`).join('')
                : '<option value="">Sin contenedores</option>';
        }
        const preferred = containers.find(c => (c.name || '').includes('github-minio')) || containers[0];
        if (preferred) {
            wgDemoSetSelectedContainer(preferred.name);
        } else {
            wgDemoSetSelectedContainer('');
        }
        wgDemoAppendOutput(`Contenedores: ${containers.map(c => c.name).join(', ') || 'ninguno'}`, 'info');
    } catch (error) {
        wgDemoAppendOutput(error.message, 'error');
        showNotification(`Error listando contenedores: ${error.message}`, 'error');
    }
}

async function wgDemoDockerLogs() {
    try {
        const container = wgDemoEnsureContainerSelected();
        if (!container) return;
        const data = await wgDemoRequest(
            `/api/vm/${encodeURIComponent(WG_DEVOPS_DEMO_CONFIG.vmName)}/docker/logs`,
            wgDemoPayload({ container: container, tail: 50 }),
            `Logs de ${container}:`
        );
        if (data.logs) {
            wgDemoAppendOutput(data.logs, 'info');
        }
    } catch (error) {
        wgDemoAppendOutput(error.message, 'error');
        showNotification(`Error obteniendo logs: ${error.message}`, 'error');
    }
}

async function wgDemoDockerExec() {
    try {
        const container = wgDemoEnsureContainerSelected();
        if (!container) return;
        const command = wgDemoGetInputValue('wg-demo-exec', 'ls /');
        const data = await wgDemoRequest(
            `/api/vm/${encodeURIComponent(WG_DEVOPS_DEMO_CONFIG.vmName)}/docker/exec`,
            wgDemoPayload({ container: container, command: command }),
            `Exec en ${container}: ${command}`
        );
        wgDemoAppendOutput(data.output || 'OK', 'info');
    } catch (error) {
        wgDemoAppendOutput(error.message, 'error');
        showNotification(`Error exec: ${error.message}`, 'error');
    }
}

async function wgDemoDockerRestart() {
    try {
        const container = wgDemoEnsureContainerSelected();
        if (!container) return;
        await wgDemoRequest(
            `/api/vm/${encodeURIComponent(WG_DEVOPS_DEMO_CONFIG.vmName)}/docker/control`,
            wgDemoPayload({ container: container, action: 'restart' }),
            `Contenedor reiniciado: ${container}`
        );
    } catch (error) {
        wgDemoAppendOutput(error.message, 'error');
        showNotification(`Error reiniciando contenedor: ${error.message}`, 'error');
    }
}

async function wgDemoDockerStop() {
    try {
        const container = wgDemoEnsureContainerSelected();
        if (!container) return;
        await wgDemoRequest(
            `/api/vm/${encodeURIComponent(WG_DEVOPS_DEMO_CONFIG.vmName)}/docker/control`,
            wgDemoPayload({ container: container, action: 'stop' }),
            `Contenedor detenido: ${container}`
        );
    } catch (error) {
        wgDemoAppendOutput(error.message, 'error');
        showNotification(`Error deteniendo contenedor: ${error.message}`, 'error');
    }
}

async function wgDemoDockerStart() {
    try {
        const container = wgDemoEnsureContainerSelected();
        if (!container) return;
        await wgDemoRequest(
            `/api/vm/${encodeURIComponent(WG_DEVOPS_DEMO_CONFIG.vmName)}/docker/control`,
            wgDemoPayload({ container: container, action: 'start' }),
            `Contenedor iniciado: ${container}`
        );
    } catch (error) {
        wgDemoAppendOutput(error.message, 'error');
        showNotification(`Error iniciando contenedor: ${error.message}`, 'error');
    }
}

async function wgDemoProcesses() {
    try {
        const data = await wgDemoRequest(
            `/api/vm/${encodeURIComponent(WG_DEVOPS_DEMO_CONFIG.vmName)}/processes`,
            wgDemoPayload({ limit: 10 }),
            'Procesos listados.'
        );
        const processes = data.processes || [];
        wgDemoAppendOutput(`Procesos: ${processes.map(p => `${p.pid}:${p.command}`).slice(0, 5).join(' | ') || 'ninguno'}`, 'info');
    } catch (error) {
        wgDemoAppendOutput(error.message, 'error');
        showNotification(`Error listando procesos: ${error.message}`, 'error');
    }
}

async function wgDemoCreateProcessInternal(seconds = 300, logSuccess = true) {
    const data = await wgDemoRequest(
        `/api/vm/${encodeURIComponent(WG_DEVOPS_DEMO_CONFIG.vmName)}/process/example`,
        wgDemoPayload({ seconds: seconds }),
        logSuccess ? 'Proceso demo creado.' : null
    );
    wgDemoLastPid = data.pid;
    const pidInput = document.getElementById('wg-demo-pid');
    if (pidInput) {
        pidInput.value = String(data.pid);
    }
    if (logSuccess) {
        wgDemoAppendOutput(`PID demo: ${data.pid}`, 'info');
    }
    return data.pid;
}

async function wgDemoCreateProcess() {
    try {
        await wgDemoCreateProcessInternal(300, true);
    } catch (error) {
        wgDemoAppendOutput(error.message, 'error');
        showNotification(`Error creando proceso: ${error.message}`, 'error');
    }
}

async function wgDemoKillProcess() {
    const doKill = async (pid) => {
        await wgDemoRequest(
            `/api/vm/${encodeURIComponent(WG_DEVOPS_DEMO_CONFIG.vmName)}/process/kill`,
            wgDemoPayload({ pid: pid, signal: 'TERM' }),
            `Proceso terminado: ${pid}`
        );
    };

    try {
        let pidValue = wgDemoGetInputValue('wg-demo-pid', wgDemoLastPid ? String(wgDemoLastPid) : '');
        let pid = parseInt(pidValue, 10);
        if (!pid) {
            wgDemoAppendOutput('PID vacío. Creando proceso demo...', 'info');
            pid = await wgDemoCreateProcessInternal(300, false);
        }
        if (!pid) {
            showNotification('PID inválido', 'warning');
            return;
        }
        await doKill(pid);
    } catch (error) {
        const message = String(error.message || '');
        if (message.includes('No existe el proceso') || message.toLowerCase().includes('no such process')) {
            try {
                wgDemoAppendOutput('PID no existe. Creando uno nuevo...', 'info');
                const newPid = await wgDemoCreateProcessInternal(300, false);
                if (newPid) {
                    await doKill(newPid);
                    return;
                }
            } catch (innerError) {
                wgDemoAppendOutput(innerError.message, 'error');
                showNotification(`Error terminando proceso: ${innerError.message}`, 'error');
                return;
            }
        }
        wgDemoAppendOutput(message, 'error');
        showNotification(`Error terminando proceso: ${message}`, 'error');
    }
}

async function wgDemoServiceStatus() {
    try {
        const service = wgDemoGetInputValue('wg-demo-service', 'ssh');
        const data = await wgDemoRequest(
            `/api/vm/${encodeURIComponent(WG_DEVOPS_DEMO_CONFIG.vmName)}/service/control`,
            wgDemoPayload({ service: service, action: 'status' }),
            `Servicio ${service} status:`
        );
        wgDemoAppendOutput(data.output || 'OK', 'info');
    } catch (error) {
        wgDemoAppendOutput(error.message, 'error');
        showNotification(`Error servicio: ${error.message}`, 'error');
    }
}

function renderWireGuardDevOpsDemo() {
    return `
        <div class="vm-dashboard-panel wg-demo-panel" id="wg-devops-demo-panel">
            <div class="vm-dashboard-panel-header">Demo DevOps (sapflowfront)</div>
            <div class="vm-dashboard-panel-body">
                <div class="wg-demo-meta">
                    Host: <code>${WG_DEVOPS_DEMO_CONFIG.host}</code> · Usuario: <code>${WG_DEVOPS_DEMO_CONFIG.user}</code>
                </div>
                <div class="wg-demo-actions">
                    <button class="control-btn btn-info" onclick="wgDemoSaveCredentials()">Guardar credenciales</button>
                    <button class="control-btn btn-primary" onclick="wgDemoDiscoverRepos()">Detectar proyectos</button>
                    <button class="control-btn btn-secondary" onclick="wgDemoSelectRepo()">Seleccionar repo</button>
                    <button class="control-btn btn-success" onclick="wgDemoDeploy()">Desplegar</button>
                    <button class="control-btn btn-primary" onclick="wgDemoDockerList()">Listar contenedores</button>
                    <button class="control-btn btn-secondary" onclick="wgDemoDockerLogs()">Logs</button>
                    <button class="control-btn btn-secondary" onclick="wgDemoDockerExec()">Exec</button>
                    <button class="control-btn btn-danger" onclick="wgDemoDockerStop()">Detener</button>
                    <button class="control-btn btn-success" onclick="wgDemoDockerStart()">Iniciar</button>
                    <button class="control-btn btn-warning" onclick="wgDemoDockerRestart()">Restart</button>
                    <button class="control-btn btn-primary" onclick="wgDemoProcesses()">Procesos</button>
                    <button class="control-btn btn-secondary" onclick="wgDemoCreateProcess()">Crear proceso demo</button>
                    <button class="control-btn btn-danger" onclick="wgDemoKillProcess()">Terminar proceso</button>
                    <button class="control-btn btn-info" onclick="wgDemoServiceStatus()">Servicio status</button>
                </div>
                <div class="wg-demo-inputs">
                    <label>
                        Repo:
                        <input id="wg-demo-repo-path" type="text" value="${WG_DEVOPS_DEMO_CONFIG.repoPath}">
                    </label>
                    <label>
                        Compose:
                        <input id="wg-demo-compose-file" type="text" value="${WG_DEVOPS_DEMO_CONFIG.composeFile}">
                    </label>
                    <label>
                        Contenedor:
                        <select id="wg-demo-container-select" onchange="wgDemoSetSelectedContainer(this.value)">
                            <option value="">Listar contenedores...</option>
                        </select>
                        <small id="wg-demo-container-label" class="wg-demo-hint">Sin contenedor seleccionado</small>
                    </label>
                    <label>
                        Exec:
                        <input id="wg-demo-exec" type="text" value="ls /">
                    </label>
                    <label>
                        Servicio:
                        <input id="wg-demo-service" type="text" value="ssh">
                    </label>
                    <label>
                        PID demo:
                        <input id="wg-demo-pid" type="text" placeholder="PID">
                    </label>
                </div>
                <pre class="wg-demo-output" id="wg-demo-output"></pre>
            </div>
        </div>
    `;
}

function renderWireGuardServersHtml(servers) {
    const hasServers = servers && servers.length > 0;
    return `
        <div style="margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center;">
            <h3 style="margin: 0; color: var(--text-primary);">Redes WireGuard (${servers ? servers.length : 0})</h3>
            <button class="control-btn btn-success" onclick="showCreateServerModal()" style="display: flex; align-items: center; gap: 6px;">
                ${renderIcon('plus', 'icon-sm')} Crear Nueva Red
            </button>
        </div>
        ${hasServers ? `
            <div class="openvpn-grid">
                ${servers.map(server => renderOpenVPNServerCard(server)).join('')}
            </div>
        ` : `
            <div class="card-description" style="text-align: center; padding: 40px;">
                <div class="empty-state-icon">${renderIcon('shield', 'icon-xxl')}</div>
                <div style="font-size: 18px; margin-bottom: 8px; color: var(--text-primary);">No hay redes WireGuard configuradas</div>
                <div style="font-size: 14px; color: var(--text-secondary); margin-bottom: 20px;">
                    Crea tu primera red para comenzar a gestionar dispositivos
                </div>
                <button class="control-btn btn-success" onclick="showCreateServerModal()">
                    ${renderIcon('plus', 'icon-sm')} Crear Primera Red
                </button>
            </div>
        `}
    `;
}

// Cargar interfaces WireGuard
async function loadOpenVPNServers() {
    const contentArea = document.getElementById('openvpnContent');
    if (!contentArea) return;
    
    try {
        // No mostrar overlay en actualizaciones automáticas para no interrumpir
        const isAutoUpdate = !document.querySelector('.loading-overlay');
        
        if (!isAutoUpdate) {
            showLoadingOverlay('Cargando redes WireGuard...');
        }
        
        const response = await fetch(`${API_BASE}/api/openvpn/servers`);
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        
        const data = await response.json();
        
        if (data.success) {
            renderOpenVPNServers(data.servers);
        } else {
        contentArea.innerHTML = `
                <div class="card-description" style="color: var(--error-color);">
                    Error al cargar servidores: ${data.error || 'Error desconocido'}
                            </div>
            `;
        }
    } catch (error) {
        console.error('Error cargando redes WireGuard:', error);
        contentArea.innerHTML = `
            <div class="card-description" style="color: var(--error-color);">
                Error al conectar con el servidor: ${error.message}
                <br><br>
                <small>Nota: Asegúrate de que WireGuard esté instalado y configurado.</small>
                            </div>
        `;
    } finally {
        const isAutoUpdate = !document.querySelector('.loading-overlay');
        if (!isAutoUpdate) {
            hideLoadingOverlay();
        }
    }
}

// Renderizar redes WireGuard
function renderOpenVPNServers(servers) {
    const contentArea = document.getElementById('openvpnContent');
    if (!contentArea) return;
    const serversHtml = renderWireGuardServersHtml(servers);

    contentArea.innerHTML = `
        <div id="wg-servers-list">
            ${serversHtml}
        </div>
    `;
}

// Determinar si un peer está conectado basado en el handshake y tráfico
function isPeerConnected(peer, ifaceIsUp = false) {
    // Si hay handshake, verificar si es reciente
    if (peer.lastHandshake && peer.lastHandshake !== 'Nunca' && peer.lastHandshake !== 'Never' && peer.lastHandshake !== '' && peer.lastHandshake !== null) {
        // Parsear el handshake (formato: "X seconds ago", "X minutes ago", "X hours ago", etc.)
        // También puede venir en español: "hace X segundos", "hace X minutos", etc.
        const handshake = peer.lastHandshake.toLowerCase();
        
        // Buscar segundos (seconds, segundos, s, seg)
        const secondsMatch = handshake.match(/(\d+)\s*(second|segundo|s|seg)/);
        if (secondsMatch) {
            const seconds = parseInt(secondsMatch[1] || '999');
            return seconds < 60; // Conectado si handshake fue hace menos de 1 minuto
        }
        
        // Buscar minutos (minutes, minutos, min)
        const minutesMatch = handshake.match(/(\d+)\s*(minute|minuto|min)/);
        if (minutesMatch) {
            const minutes = parseInt(minutesMatch[1] || '999');
            return minutes < 1; // Conectado si handshake fue hace menos de 1 minuto
        }
        
        // Si contiene "hour", "day", "week", "hora", "día", "semana" es muy antiguo
        if (handshake.includes('hour') || handshake.includes('day') || handshake.includes('week') ||
            handshake.includes('hora') || handshake.includes('día') || handshake.includes('semana')) {
            return false;
        }
        
        // Si hay handshake pero no podemos determinar el tiempo, asumir desconectado
        return false;
    }

    return false;
}

// Formatear tiempo relativo del handshake
function formatHandshakeTime(handshake) {
    if (!handshake || handshake === 'Nunca' || handshake === 'Never') {
        return '<span style="color: var(--text-secondary);">Nunca</span>';
    }
    
    const handshakeLower = handshake.toLowerCase();
    if (handshakeLower.includes('second')) {
        const seconds = parseInt(handshakeLower.match(/(\d+)\s*second/)?.[1] || '0');
        if (seconds < 60) {
            return `<span class="handshake-status is-ok">${renderStatusDot('ok')} Hace ${seconds}s</span>`;
        }
    } else if (handshakeLower.includes('minute')) {
        const minutes = parseInt(handshakeLower.match(/(\d+)\s*minute/)?.[1] || '0');
        if (minutes < 5) {
            return `<span class="handshake-status is-warn">${renderStatusDot('warn')} Hace ${minutes}min</span>`;
        } else if (minutes < 60) {
            return `<span style="color: var(--text-secondary);">Hace ${minutes}min</span>`;
        }
    }
    
    return `<span style="color: var(--text-secondary);">${handshake}</span>`;
}

// Renderizar tarjeta de interfaz OpenVPN
function renderOpenVPNServerCard(server) {
    const statusClass = server.isUp ? 'badge-success' : 'badge-secondary';
    const statusText = server.isUp ? 'Activo' : 'Inactivo';
    const statusIcon = renderStatusDot(server.isUp ? 'ok' : 'off');
    
    const totalClients = server.clients ? server.clients.length : 0;
    const connectedClients = server.clients ? server.clients.filter(c => c.isConnected).length : 0;
    const totalRx = server.clients ? server.clients.reduce((sum, c) => sum + (c.bytesRx || 0), 0) : 0;
    const totalTx = server.clients ? server.clients.reduce((sum, c) => sum + (c.bytesTx || 0), 0) : 0;
    
    const formatBytes = (bytes) => {
        if (bytes === 0) return '0 B';
        const k = 1024;
        const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return (bytes / Math.pow(k, i)).toFixed(2) + ' ' + sizes[i];
    };
    const expanded = !!wireguardExpandedClients[server.name];
    const visibleClients = expanded ? (server.clients || []) : (server.clients || []).slice(0, 3);
    
        return `
        <div class="openvpn-card">
            <div class="openvpn-card-header">
                <div class="openvpn-card-title">
                    <span class="openvpn-icon">${renderIcon('shield', 'icon-sm')}</span>
                    <span>${server.name}</span>
                </div>
                <div style="display: flex; align-items: center; gap: 8px;">
                    <span class="card-badge ${statusClass}">${statusIcon} ${statusText}</span>
                    <button class="info-btn" onclick="showOpenVPNServerDetails('${server.name}')" title="Ver detalles">${renderIcon('info', 'icon-sm')}</button>
                </div>
            </div>
            
            <div class="openvpn-card-body">
                <div class="openvpn-info-row">
                    <div class="openvpn-info-item">
                        <span class="openvpn-label">Puerto:</span>
                        <span class="openvpn-value">${server.port || 'N/A'}</span>
                    </div>
                    <div class="openvpn-info-item">
                        <span class="openvpn-label">Protocolo:</span>
                        <span class="openvpn-value">${server.protocol || 'N/A'}</span>
                    </div>
                </div>
                
                <div class="openvpn-info-row">
                    <div class="openvpn-info-item">
                        <span class="openvpn-label">Red:</span>
                        <span class="openvpn-value">${server.server || 'N/A'}</span>
                    </div>
                </div>
                
                <div class="openvpn-stats">
                    <div class="openvpn-stat">
                        <span class="openvpn-stat-label">Clientes:</span>
                        <span class="openvpn-stat-value">${totalClients} ${connectedClients > 0 ? `<span style="color: var(--success-color); font-size: 12px;">(${connectedClients} conectado${connectedClients > 1 ? 's' : ''})</span>` : ''}</span>
                    </div>
                    <div class="openvpn-stat">
                        <span class="openvpn-stat-label">RX:</span>
                        <span class="openvpn-stat-value">${formatBytes(totalRx)}</span>
                    </div>
                    <div class="openvpn-stat">
                        <span class="openvpn-stat-label">TX:</span>
                        <span class="openvpn-stat-value">${formatBytes(totalTx)}</span>
                    </div>
                </div>
                
                <div class="openvpn-peers-preview">
                    ${totalClients > 0 ? `
                        <div class="openvpn-peers-count">
                            <strong>${totalClients}</strong> cliente${totalClients > 1 ? 's' : ''} configurado${totalClients > 1 ? 's' : ''}
                        </div>
                        <div class="openvpn-peers-list-preview">
                            ${visibleClients.map(client => {
                                const isConnected = client.isConnected;
                                return `
                                <div class="openvpn-peer-preview" style="border-left: 3px solid ${isConnected ? 'var(--success-color)' : 'var(--text-secondary)'};">
                                    <div style="display: flex; align-items: center; gap: 8px; flex: 1;">
                                        ${renderStatusDot(isConnected ? 'ok' : 'off', 'status-dot-xs')}
                                        <span class="openvpn-peer-key-small">${client.name}</span>
                                        ${isConnected ? renderStatusDot('ok', 'status-dot-xs') : ''}
                                    </div>
                                    <div style="display: flex; gap: 4px;">
                                        <button class="peer-download-btn" onclick="showWireGuardInviteModal('${server.name}', ${JSON.stringify(server).replace(/"/g, '&quot;')}, ${JSON.stringify(client).replace(/"/g, '&quot;')})" title="Generar URL temporal">${renderIcon('link', 'icon-sm')}</button>
                                        <button class="peer-download-btn" onclick="showDownloadPeerConfigModal('${server.name}', ${JSON.stringify(server).replace(/"/g, '&quot;')}, ${JSON.stringify(client).replace(/"/g, '&quot;')})" title="Descargar configuración">${renderIcon('download', 'icon-sm')}</button>
                                        <button class="peer-edit-btn" onclick="showEditClientModal('${server.name}', '${client.name.replace(/'/g, "\\'")}', ${JSON.stringify(client).replace(/"/g, '&quot;')})" title="Editar cliente">${renderIcon('edit', 'icon-sm')}</button>
                                        <button class="peer-remove-btn" onclick="removeOpenVPNClient('${server.name}', '${(client.publicKey || client.name).replace(/'/g, "\\'")}')" title="Eliminar dispositivo">${renderIcon('trash', 'icon-sm')}</button>
                                    </div>
                                </div>
                            `;
                            }).join('')}
                            ${totalClients > 3 ? `
                                <div class="openvpn-peer-more">
                                    <button class="openvpn-peer-toggle-btn" onclick="toggleWireGuardClients('${server.name.replace(/'/g, "\\'")}')">
                                        ${expanded ? 'Mostrar menos' : `+${totalClients - 3} más`}
                                    </button>
                                </div>
                            ` : ''}
                        </div>
                    ` : `
                        <div class="openvpn-no-peers">
                            <span>Sin clientes configurados</span>
                        </div>
                    `}
                </div>
                
                <div class="openvpn-actions">
                    <button class="control-btn btn-primary" onclick="showAddClientModal('${server.name}')" title="Agregar cliente">
                        ${renderIcon('plus', 'icon-sm')} Agregar Cliente
                    </button>
                    ${server.isUp ? `
                        <button class="control-btn btn-warning" onclick="controlOpenVPNServer('${server.name}', 'down')" title="Desactivar red">
                            ${renderIcon('power', 'icon-sm')} Desactivar
                        </button>
                    ` : `
                        <button class="control-btn btn-success" onclick="controlOpenVPNServer('${server.name}', 'up')" title="Activar red">
                            ${renderIcon('play', 'icon-sm')} Activar
                        </button>
                    `}
                    <button class="control-btn btn-info" onclick="showOpenVPNServerDetails('${server.name}')" title="Ver detalles">
                        ${renderIcon('info', 'icon-sm')} Detalles
                    </button>
                    <button class="control-btn btn-danger" onclick="deleteOpenVPNServer('${server.name}')" title="Eliminar red">
                        ${renderIcon('trash', 'icon-sm')} Eliminar
                    </button>
                </div>
                </div>
            </div>
        `;
}

function toggleWireGuardClients(serverName) {
    if (!serverName) return;
    wireguardExpandedClients[serverName] = !wireguardExpandedClients[serverName];
    loadOpenVPNServers();
}

// Controlar red WireGuard (up/down)
async function controlOpenVPNServer(serverName, action) {
    const actionText = action === 'up' ? 'activar' : 'desactivar';
    
    if (!confirm(`¿Deseas ${actionText} el servidor ${serverName}?`)) {
        return;
    }
    
    try {
        showLoadingOverlay(`${actionText.charAt(0).toUpperCase() + actionText.slice(1)} red...`);
        
        const response = await fetch(`${API_BASE}/api/openvpn/server/${encodeURIComponent(serverName)}/control`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ action: action })
        });
        
        const data = await response.json();
        
        if (data.success) {
            showNotification(`Red ${serverName} ${actionText}da correctamente`, 'success');
            await loadOpenVPNServers();
    } else {
            showNotification(`Error al ${actionText} red: ${data.error}`, 'error');
        }
    } catch (error) {
        console.error(`Error ${actionText} red:`, error);
        showNotification(`Error al ${actionText} red: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

// Mostrar detalles de interfaz OpenVPN
async function showOpenVPNServerDetails(serverName) {
    try {
        showLoadingOverlay('Cargando detalles...');
        
        const response = await fetch(`${API_BASE}/api/openvpn/server/${encodeURIComponent(serverName)}`);
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        
        const data = await response.json();
        
        if (data.success) {
            const server = data.server;
            renderOpenVPNDetailsModal(server);
        } else {
            showNotification(`Error: ${data.error}`, 'error');
        }
    } catch (error) {
        console.error('Error cargando detalles:', error);
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

function findVmByName(peerName) {
    if (!peerName) return null;
    const nameLower = String(peerName).toLowerCase();
    const allVms = Object.values(appData.vms || {}).flat();
    return allVms.find(vm => vm.name && vm.name.toLowerCase() === nameLower) || null;
}

// Renderizar modal de detalles de WireGuard
function renderOpenVPNDetailsModal(server) {
    const iface = server;
    const modal = document.getElementById('openvpnDetailsModal');
    if (!modal) {
        // Crear modal si no existe
        const modalHtml = `
            <div class="modal-overlay" id="openvpnDetailsModal" onclick="closeOpenVPNDetailsModal(event)">
                <div class="modal-content modal-large" onclick="event.stopPropagation()">
                    <div class="modal-header">
                        <h3 id="openvpnDetailsModalTitle">Detalles WireGuard</h3>
                        <button class="modal-close" onclick="closeOpenVPNDetailsModal()">&times;</button>
                    </div>
                    <div class="modal-body" id="openvpnDetailsModalBody">
                        <!-- Contenido dinámico -->
                    </div>
                </div>
            </div>
        `;
        document.body.insertAdjacentHTML('beforeend', modalHtml);
    }
    
    const modalBody = document.getElementById('openvpnDetailsModalBody');
    const modalTitle = document.getElementById('openvpnDetailsModalTitle');
    
    if (modalTitle) modalTitle.textContent = `Detalles - ${iface.name}`;
    
    const formatBytes = (bytes) => {
        if (bytes === 0) return '0 B';
        const k = 1024;
        const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return (bytes / Math.pow(k, i)).toFixed(2) + ' ' + sizes[i];
    };
    
    const peersHtml = iface.peers && iface.peers.length > 0 ? iface.peers.map(peer => {
        const isConnected = isPeerConnected(peer, iface.isUp);
        const handshakeFormatted = formatHandshakeTime(peer.lastHandshake);
        const vmMatch = findVmByName(peer.name);
        const vmDetailHtml = vmMatch ? `
            <div class="peer-vm-detail">
                <div class="peer-vm-title">Detalle de VM</div>
                <div class="peer-vm-row">
                    <span><strong>Nombre:</strong> ${vmMatch.name}</span>
                    <span class="badge ${vmMatch.status === 'online' ? 'badge-success' : vmMatch.status === 'offline' ? 'badge-secondary' : 'badge-warning'}">${vmMatch.status}</span>
                </div>
                <div class="peer-vm-row"><strong>IP:</strong> <code>${vmMatch.ip || 'N/A'}</code></div>
                <div class="peer-vm-row"><strong>CPU:</strong> ${vmMatch.cpu || 'N/A'}</div>
                <div class="peer-vm-row"><strong>RAM:</strong> ${vmMatch.ram || 'N/A'}</div>
            </div>
        ` : `<div class="peer-vm-empty">No asociado a VM local</div>`;
        const allowedIpsText = Array.isArray(peer.allowedIPs) ? peer.allowedIPs.join(', ') : (peer.allowedIPs || 'N/A');
        return `
        <div class="openvpn-peer-card" style="border-left: 4px solid ${isConnected ? 'var(--success-color)' : 'var(--text-secondary)'};">
            <div class="openvpn-peer-header">
                <div style="display: flex; align-items: center; gap: 8px; flex: 1;">
                    ${renderStatusDot(isConnected ? 'ok' : 'off')}
                    <span class="openvpn-peer-key">${peer.publicKey.substring(0, 20)}...</span>
                    ${isConnected ? '<span class="card-badge badge-success" style="font-size: 10px; padding: 2px 6px;">Conectado</span>' : '<span class="card-badge badge-secondary" style="font-size: 10px; padding: 2px 6px;">Desconectado</span>'}
                </div>
                <div style="display: flex; gap: 4px;">
                    <button class="peer-download-btn" onclick="showWireGuardInviteModal('${iface.name}', ${JSON.stringify(iface).replace(/"/g, '&quot;')}, ${JSON.stringify(peer).replace(/"/g, '&quot;')})" title="Generar URL temporal">${renderIcon('link', 'icon-sm')}</button>
                    <button class="peer-download-btn" onclick="showDownloadPeerConfigModal('${iface.name}', ${JSON.stringify(iface).replace(/"/g, '&quot;')}, ${JSON.stringify(peer).replace(/"/g, '&quot;')})" title="Descargar configuración del cliente">${renderIcon('download', 'icon-sm')}</button>
                    <button class="peer-edit-btn" onclick="showEditPeerModal('${iface.name}', '${peer.publicKey.replace(/'/g, "\\'")}', ${JSON.stringify(peer).replace(/"/g, '&quot;')})" title="Editar dispositivo">${renderIcon('edit', 'icon-sm')}</button>
                    <button class="peer-remove-btn" onclick="removeOpenVPNClient('${iface.name}', '${peer.publicKey.replace(/'/g, "\\'")}')" title="Eliminar dispositivo">${renderIcon('trash', 'icon-sm')}</button>
                </div>
            </div>
            <div class="openvpn-peer-body">
                <div class="openvpn-peer-info">
                    <div><strong>Endpoint:</strong> ${peer.endpoint || 'N/A'}</div>
                    <div><strong>Allowed IPs:</strong> ${allowedIpsText}</div>
                    <div><strong>Last Handshake:</strong> ${handshakeFormatted}</div>
                    <div><strong>Keepalive:</strong> ${peer.persistentKeepalive ? peer.persistentKeepalive + 's' : 'N/A'}</div>
                </div>
                <div class="openvpn-peer-stats">
                    <div><strong>RX:</strong> ${formatBytes(peer.transferRx || 0)} ${peer.transferRx > 0 ? renderStatusDot('ok', 'status-dot-xs') : ''}</div>
                    <div><strong>TX:</strong> ${formatBytes(peer.transferTx || 0)} ${peer.transferTx > 0 ? renderStatusDot('ok', 'status-dot-xs') : ''}</div>
                </div>
                ${vmDetailHtml}
            </div>
        </div>
    `;
    }).join('') : '<div class="card-description">No hay dispositivos configurados</div>';
    
    if (modalBody) {
        modalBody.innerHTML = `
            <div class="openvpn-details">
                <div class="modal-info-section">
                    <div class="modal-info-item">
                        <span class="modal-info-label">Estado:</span>
                        <span class="modal-info-value">
                            <span class="card-badge ${iface.isUp ? 'badge-success' : 'badge-secondary'}">
                                ${renderStatusDot(iface.isUp ? 'ok' : 'off')} ${iface.isUp ? 'Activa' : 'Inactiva'}
                            </span>
                        </span>
                    </div>
                    <div class="modal-info-item">
                        <span class="modal-info-label">IP Address:</span>
                        <span class="modal-info-value">${iface.ipAddress || 'N/A'}</span>
                    </div>
                    <div class="modal-info-item">
                        <span class="modal-info-label">Puerto:</span>
                        <span class="modal-info-value">${iface.listenPort || 'N/A'}</span>
                    </div>
                    <div class="modal-info-item">
                        <span class="modal-info-label">Public Key:</span>
                        <span class="modal-info-value openvpn-key-full">${iface.publicKey || 'N/A'}</span>
                    </div>
                    ${iface.fwmark ? `
                    <div class="modal-info-item">
                        <span class="modal-info-label">Fwmark:</span>
                        <span class="modal-info-value">${iface.fwmark}</span>
                    </div>
                    ` : ''}
                </div>
                
                <div class="openvpn-peers-section">
                    <h4>Peers (${iface.peers ? iface.peers.length : 0})</h4>
                    <div class="openvpn-peers-list">
                        ${peersHtml}
                    </div>
                </div>
            </div>
        `;
    }
    
    document.getElementById('openvpnDetailsModal').classList.add('active');
}

// Cerrar modal de detalles OpenVPN
function closeOpenVPNDetailsModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('openvpnDetailsModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

// Mostrar configuración de WireGuard
async function showOpenVPNConfig(serverName) {
    try {
        showLoadingOverlay('Cargando configuración...');
        
        const response = await fetch(`${API_BASE}/api/openvpn/server/${encodeURIComponent(serverName)}/config`);
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        
        const data = await response.json();
        
        if (data.success) {
            const modal = document.getElementById('openvpnConfigModal');
            if (!modal) {
                const modalHtml = `
                    <div class="modal-overlay" id="openvpnConfigModal" onclick="closeOpenVPNConfigModal(event)">
                        <div class="modal-content modal-large" onclick="event.stopPropagation()">
                            <div class="modal-header">
                                <h3 id="openvpnConfigModalTitle">Configuración WireGuard</h3>
                                <button class="modal-close" onclick="closeOpenVPNConfigModal()">&times;</button>
                            </div>
                            <div class="modal-body" id="openvpnConfigModalBody">
                                <!-- Contenido dinámico -->
                                </div>
                        </div>
                    </div>
                `;
                document.body.insertAdjacentHTML('beforeend', modalHtml);
            }
            
            const modalBody = document.getElementById('openvpnConfigModalBody');
            const modalTitle = document.getElementById('openvpnConfigModalTitle');
            
            if (modalTitle) modalTitle.textContent = `Configuración - ${serverName}`;
            if (modalBody) {
                modalBody.innerHTML = `
                    <pre class="openvpn-config-code">${data.config || 'No hay configuración disponible'}</pre>
                `;
            }
            
            document.getElementById('openvpnConfigModal').classList.add('active');
        } else {
            showNotification(`Error: ${data.error}`, 'error');
        }
    } catch (error) {
        console.error('Error cargando configuración:', error);
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

// Cerrar modal de configuración OpenVPN
function closeOpenVPNConfigModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('openvpnConfigModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

// Mostrar modal para crear nueva red WireGuard
function showCreateServerModal() {
    const modal = document.getElementById('createInterfaceModal');
    if (!modal) {
        const modalHtml = `
            <div class="modal-overlay" id="createInterfaceModal" onclick="closeCreateInterfaceModal(event)">
                <div class="modal-content modal-large" onclick="event.stopPropagation()">
                    <div class="modal-header">
                        <h3>Crear Nueva Red WireGuard</h3>
                        <button class="modal-close" onclick="closeCreateInterfaceModal()">&times;</button>
                    </div>
                    <div class="modal-body" id="createInterfaceModalBody">
                        <form id="createInterfaceForm" onsubmit="createOpenVPNServer(event)">
                            <div class="form-group">
                                <label>Nombre de la Red:</label>
                                <input type="text" id="interfaceName" name="interfaceName" required 
                                       placeholder="wg0, wg-home, vpn-office, server-vpn" pattern="[-a-zA-Z0-9_]+" 
                                       title="Solo letras, números, guiones y guiones bajos">
                                <small style="color: var(--text-secondary);">Ejemplos: wg0, wg-home, vpn-office, server-vpn</small>
                            </div>
                            <div class="form-group">
                                <label>Red del Servidor:</label>
                                <input type="text" id="interfaceAddress" name="interfaceAddress" required 
                                       placeholder="10.8.0.0/24 o 10.8.0.0 255.255.255.0" 
                                       pattern="^([0-9]{1,3}\.){3}[0-9]{1,3}(\s+([0-9]{1,3}\.){3}[0-9]{1,3}|\/[0-9]{1,2})?$">
                                <small style="color: var(--text-secondary);">Ejemplos: 10.8.0.0/24 (recomendado), 10.8.0.0 255.255.255.0, o solo 10.8.0.0 (usará /24 por defecto)</small>
                            </div>
                            <div class="form-group">
                                <label>Puerto (opcional):</label>
                                <input type="number" id="interfaceListenPort" name="interfaceListenPort" 
                                       placeholder="51820" min="1024" max="65535" value="51820">
                                <small style="color: var(--text-secondary);">Puerto estándar: 51820 (UDP). Puedes usar otro puerto si lo necesitas.</small>
                            </div>
                            <div class="form-group">
                                <label>DNS (opcional):</label>
                                <input type="text" id="interfaceDNS" name="interfaceDNS" 
                                       placeholder="8.8.8.8, 1.1.1.1, 8.8.8.8 8.8.4.4">
                                <small style="color: var(--text-secondary);">Ejemplos: 8.8.8.8 (Google), 1.1.1.1 (Cloudflare), 8.8.8.8 8.8.4.4 (múltiples DNS)</small>
                            </div>
                            <div class="form-group">
                                <label>Claves WireGuard (opcional):</label>
                                <div style="display: flex; gap: 8px; align-items: center;">
                                    <input type="text" id="interfacePrivateKey" name="interfacePrivateKey" 
                                           placeholder="Las claves se generan automáticamente" readonly style="flex: 1; background-color: var(--bg-secondary);">
                                    <button type="button" class="control-btn btn-info" onclick="generateKeysForInterface()">
                                        ${renderIcon('key', 'icon-sm')} Verificar
                                    </button>
                                </div>
                                <small style="color: var(--text-secondary);">Las claves se generan automáticamente al crear la red. No es necesario completar este campo.</small>
                            </div>
                            <div class="form-actions">
                                <button type="button" class="control-btn btn-secondary" onclick="closeCreateInterfaceModal()">
                                    Cancelar
                                </button>
                                <button type="submit" class="control-btn btn-success">
                                    ${renderIcon('plus', 'icon-sm')} Crear Red
                                </button>
                            </div>
                        </form>
                    </div>
                </div>
            </div>
        `;
        document.body.insertAdjacentHTML('beforeend', modalHtml);
    }
    
    // Generar claves automáticamente al abrir
    generateKeysForInterface();
    
    document.getElementById('createInterfaceModal').classList.add('active');
}

// Cerrar modal de crear interfaz
function closeCreateInterfaceModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('createInterfaceModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

// Generar claves para la interfaz
async function generateKeysForInterface() {
    try {
        showLoadingOverlay('Verificando easy-rsa...');
        const response = await fetch(`${API_BASE}/api/openvpn/generate-keys`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
        });
        const data = await response.json();
        
        if (data.success) {
            if (data.warning) {
                // Mostrar advertencia informativa en lugar de error
                const message = data.message || 'Información';
                const info = data.info || '';
                showNotification(`${message}\n\n${info}`, 'warning');
            } else if (data.message) {
                // Mostrar mensaje informativo
                showNotification(data.message, 'success');
            }
            // No hay privateKey para establecer automáticamente
            // El usuario debe generar certificados manualmente o usar certificados existentes
        } else {
            let errorMsg = data.error || 'Error desconocido';
            if (errorMsg.includes('WireGuard no está instalado')) {
                errorMsg += '\n\nEjecuta: sudo apt install wireguard wireguard-tools';
            }
            showNotification(`Error: ${errorMsg}`, 'error');
        }
    } catch (error) {
        console.error('Error generando claves:', error);
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

// Crear red WireGuard
async function createOpenVPNServer(event) {
    event.preventDefault();
    
    const form = event.target;
    const formData = new FormData(form);
    
    const interfaceName = formData.get('interfaceName');
    const address = formData.get('interfaceAddress');
    const listenPort = formData.get('interfaceListenPort');
    const dns = formData.get('interfaceDNS');
    const privateKey = formData.get('interfacePrivateKey');
    
    if (!interfaceName || !address) {
        showNotification('Por favor completa el nombre del servidor y la dirección IP', 'error');
        return;
    }
    
    try {
        showLoadingOverlay('Creando red WireGuard...');
        
        const config = {
            address: address,
            listenPort: listenPort || 51820,
            privateKey: privateKey || null,
            dns: dns || null
        };
        
        const response = await fetch(`${API_BASE}/api/openvpn/create-server`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                serverName: interfaceName,
                config: config
            })
        });
        
        const data = await response.json();
        
        if (data.success) {
            showNotification(`Red ${interfaceName} creada correctamente`, 'success');
            closeCreateInterfaceModal();
            await loadOpenVPNServers();
        } else {
            let errorMsg = data.error || 'Error desconocido';
            // Mejorar mensajes de error comunes
            if (errorMsg.includes('WireGuard no está instalado')) {
                errorMsg += '\n\nEjecuta: sudo apt install wireguard wireguard-tools';
            } else if (errorMsg.includes('sudo') || errorMsg.includes('contraseña') || errorMsg.includes('password')) {
                errorMsg += '\n\nConfigura permisos sudo sin contraseña para WireGuard.';
            }
            showNotification(`Error: ${errorMsg}`, 'error');
        }
    } catch (error) {
        console.error('Error creando interfaz:', error);
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

// Mostrar modal para agregar peer
function showAddClientModal(serverName) {
    const modal = document.getElementById('addPeerModal');
    if (!modal) {
        const modalHtml = `
            <div class="modal-overlay" id="addPeerModal" onclick="closeAddPeerModal(event)">
                <div class="modal-content modal-large" onclick="event.stopPropagation()">
                    <div class="modal-header">
                        <h3 id="addPeerModalTitle">Agregar Dispositivo</h3>
                        <button class="modal-close" onclick="closeAddPeerModal()">&times;</button>
                        </div>
                    <div class="modal-body" id="addPeerModalBody">
                        <div class="wireguard-instructions">
                            <div class="detail-section-title">Cómo agregar tu dispositivo</div>
                            <ol>
                                <li>Escribe un nombre para identificar el dispositivo.</li>
                                <li>Haz clic en “Agregar dispositivo”.</li>
                                <li>Descarga la configuración generada.</li>
                                <li>Impórtala en tu app WireGuard y activa el túnel.</li>
                                <li>Verifica el handshake en la lista de dispositivos.</li>
                            </ol>
                        </div>
                        <form id="addPeerForm" onsubmit="addOpenVPNClientSubmit(event)">
                            <input type="hidden" id="peerInterfaceName" name="interfaceName">
                            <div class="form-group">
                                <label>Nombre del dispositivo:</label>
                                <input type="text" id="peerName" name="peerName" required 
                                       placeholder="Ejemplo: laptop-juan, iphone-maria">
                                <small style="color: var(--text-secondary);">Solo el nombre. El resto se genera automáticamente.</small>
                            </div>
                            <div class="form-actions">
                                <button type="button" class="control-btn btn-secondary" onclick="closeAddPeerModal()">
                                    Cancelar
                                </button>
                                <button type="submit" class="control-btn btn-success">
                                    ${renderIcon('plus', 'icon-sm')} Agregar Dispositivo
                                </button>
                            </div>
                        </form>
                    </div>
                </div>
            </div>
        `;
        document.body.insertAdjacentHTML('beforeend', modalHtml);
    }
    
    document.getElementById('addPeerModalTitle').textContent = `Agregar Dispositivo a ${serverName}`;
    document.getElementById('peerInterfaceName').value = serverName;
    document.getElementById('addPeerForm').reset();
    
    document.getElementById('addPeerModal').classList.add('active');
}

// Cerrar modal de agregar peer
function closeAddPeerModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('addPeerModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

// Mostrar modal para editar peer
function showEditClientModal(serverName, oldClientName, clientData) {
    const modal = document.getElementById('editPeerModal');
    if (!modal) {
        const modalHtml = `
            <div class="modal-overlay" id="editPeerModal" onclick="closeEditPeerModal(event)">
                <div class="modal-content modal-large" onclick="event.stopPropagation()">
                    <div class="modal-header">
                        <h3 id="editPeerModalTitle">Editar Dispositivo</h3>
                        <button class="modal-close" onclick="closeEditPeerModal()">&times;</button>
                    </div>
                    <div class="modal-body" id="editPeerModalBody">
                        <form id="editPeerForm" onsubmit="updateOpenVPNClientSubmit(event)">
                            <input type="hidden" id="editPeerInterfaceName" name="interfaceName">
                            <input type="hidden" id="editPeerOldPublicKey" name="oldPublicKey">
                            <div class="form-group">
                                <label>Clave Pública del Dispositivo:</label>
                                <textarea id="editPeerPublicKey" name="publicKey" required 
                                          placeholder="Ejemplo: aBc123XyZ789Def456Ghi012Jkl345Mno678Pqr901Stu234Vwx567Yza890Bcd123=" 
                                          rows="4" style="font-family: monospace; font-size: 12px;"></textarea>
                                <small style="color: var(--text-secondary);">Formato: 44 caracteres base64. Ejemplo: aBc123XyZ789Def456Ghi012Jkl345Mno678Pqr901Stu234Vwx567Yza890Bcd123=</small>
                            </div>
                            <div class="form-group">
                                <label>IPs Permitidas (CIDR):</label>
                                <input type="text" id="editPeerAllowedIPs" name="allowedIPs" 
                                       placeholder="0.0.0.0/0, 10.0.0.2/32, 192.168.1.0/24, 10.0.0.0/8" 
                                       value="0.0.0.0/0">
                                <small style="color: var(--text-secondary);">Ejemplos: 0.0.0.0/0 (todo el tráfico), 10.0.0.2/32 (solo esta IP), 192.168.1.0/24 (red local), 10.0.0.0/8 (red privada completa)</small>
                            </div>
                            <div class="form-group">
                                <label>Endpoint (opcional):</label>
                                <input type="text" id="editPeerEndpoint" name="endpoint" 
                                       placeholder="vpn.example.com:51820, 192.168.1.100:51820, 203.0.113.1:443">
                                <small style="color: var(--text-secondary);">Ejemplos: vpn.example.com:51820 (dominio), 192.168.1.100:51820 (IP local), 203.0.113.1:443 (IP pública con puerto HTTPS)</small>
                            </div>
                            <div class="form-group">
                                <label>Keepalive (opcional):</label>
                                <input type="number" id="editPeerKeepalive" name="persistentKeepalive" 
                                       placeholder="25, 30, 60, 120" min="0" max="65535">
                                <small style="color: var(--text-secondary);">Ejemplos: 25 (estándar), 30 (recomendado), 60 (redes estables), 120 (redes muy estables). Segundos entre keepalives</small>
                            </div>
                            <div class="form-actions">
                                <button type="button" class="control-btn btn-secondary" onclick="closeEditPeerModal()">
                                    Cancelar
                                </button>
                                <button type="submit" class="control-btn btn-success">
                                    ${renderIcon('save', 'icon-sm')} Guardar Cambios
                                </button>
                            </div>
                        </form>
                    </div>
                </div>
            </div>
        `;
        document.body.insertAdjacentHTML('beforeend', modalHtml);
    }
    
    // Pre-llenar formulario con datos del peer
    document.getElementById('editPeerModalTitle').textContent = `Editar Dispositivo en ${serverName}`;
    document.getElementById('editPeerInterfaceName').value = serverName;
    const peerData = clientData || {};
    const peerKey = peerData.publicKey || '';
    document.getElementById('editPeerOldPublicKey').value = peerKey;
    document.getElementById('editPeerPublicKey').value = peerKey;
    document.getElementById('editPeerAllowedIPs').value = peerData.allowedIPs ? peerData.allowedIPs.join(', ') : '0.0.0.0/0';
    document.getElementById('editPeerEndpoint').value = peerData.endpoint || '';
    document.getElementById('editPeerKeepalive').value = peerData.persistentKeepalive || '';
    
    document.getElementById('editPeerModal').classList.add('active');
}

// Cerrar modal de editar peer
function closeEditPeerModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('editPeerModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

// Actualizar dispositivo WireGuard
async function updateOpenVPNClientSubmit(event) {
    event.preventDefault();
    
    const form = event.target;
    const formData = new FormData(form);
    
    const serverName = formData.get('interfaceName');
    const oldPublicKey = (formData.get('oldPublicKey') || '').trim();
    const publicKey = (formData.get('publicKey') || '').trim();
    const allowedIPs = formData.get('allowedIPs') || null;
    const endpoint = formData.get('endpoint') || null;
    const persistentKeepalive = formData.get('persistentKeepalive') || null;
    const peerName = (formData.get('peerName') || '').trim();
    
    if (!oldPublicKey) {
        showNotification('No se pudo identificar el dispositivo original', 'error');
        return;
    }
    if (!publicKey) {
        showNotification('La clave pública es requerida', 'error');
        return;
    }
    
    try {
        showLoadingOverlay('Actualizando cliente...');
        
        const peerConfig = {
            oldPublicKey: oldPublicKey,
            publicKey: publicKey,
            allowedIPs: allowedIPs,
            endpoint: endpoint,
            persistentKeepalive: persistentKeepalive
        };
        if (peerName) {
            peerConfig.name = peerName;
        }
        
        const response = await fetch(`${API_BASE}/api/openvpn/server/${encodeURIComponent(serverName)}/update-client`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(peerConfig)
        });
        
        const data = await response.json();
        
        if (data.success) {
            showNotification(`Dispositivo actualizado en ${serverName} correctamente`, 'success');
            closeEditPeerModal();
            await loadOpenVPNServers();
        } else {
            showNotification(`Error: ${data.error}`, 'error');
        }
    } catch (error) {
        console.error('Error actualizando dispositivo:', error);
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

// Agregar dispositivo WireGuard
async function addOpenVPNClientSubmit(event) {
    event.preventDefault();
    
    const form = event.target;
    const formData = new FormData(form);
    
    const serverName = formData.get('interfaceName');
    const peerName = (formData.get('peerName') || '').trim();
    
    if (!peerName) {
        showNotification('El nombre del dispositivo es requerido', 'error');
        return;
    }
    
    try {
        showLoadingOverlay('Agregando cliente...');
        
        const peerConfig = { name: peerName };
        
        const response = await fetch(`${API_BASE}/api/openvpn/server/${encodeURIComponent(serverName)}/add-client`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(peerConfig)
        });
        
        const data = await response.json();
        
        if (data.success) {
            showNotification(`Dispositivo agregado a ${serverName} correctamente`, 'success');
            closeAddPeerModal();
            await loadOpenVPNServers();
        } else {
            showNotification(`Error: ${data.error}`, 'error');
        }
    } catch (error) {
        console.error('Error agregando dispositivo:', error);
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

// Eliminar dispositivo de red WireGuard
async function removeOpenVPNClient(serverName, publicKey) {
    if (!confirm(`¿Deseas eliminar el dispositivo del servidor ${serverName}?`)) {
        return;
    }
    
    try {
        showLoadingOverlay('Eliminando cliente...');
        
        const response = await fetch(`${API_BASE}/api/openvpn/server/${encodeURIComponent(serverName)}/remove-client`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ publicKey: publicKey })
        });
        
        const data = await response.json();
        
        if (data.success) {
            showNotification(`Dispositivo eliminado correctamente`, 'success');
            await loadOpenVPNServers();
        } else {
            showNotification(`Error: ${data.error}`, 'error');
        }
    } catch (error) {
        console.error('Error eliminando dispositivo:', error);
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

// Eliminar red WireGuard
async function deleteOpenVPNServer(serverName) {
    if (!confirm(`¿Deseas eliminar la red ${serverName}? Esta acción no se puede deshacer.`)) {
        return;
    }
    
    try {
        showLoadingOverlay('Eliminando red...');
        
        const response = await fetch(`${API_BASE}/api/openvpn/server/${encodeURIComponent(serverName)}/delete`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
        });
        
        const data = await response.json();
        
        if (data.success) {
            showNotification(`Red ${serverName} eliminada correctamente`, 'success');
            await loadOpenVPNServers();
            } else {
            showNotification(`Error: ${data.error}`, 'error');
        }
    } catch (error) {
        console.error('Error eliminando servidor:', error);
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

// Mostrar modal para generar URL temporal de onboarding WireGuard
function showWireGuardInviteModal(interfaceName, ifaceData, peerData) {
    const modal = document.getElementById('wireguardInviteModal');
    if (!modal) {
        const modalHtml = `
            <div class="modal-overlay" id="wireguardInviteModal" onclick="closeWireGuardInviteModal(event)">
                <div class="modal-content modal-large" onclick="event.stopPropagation()">
                    <div class="modal-header">
                        <h3 id="wireguardInviteModalTitle">URL temporal WireGuard</h3>
                        <button class="modal-close" onclick="closeWireGuardInviteModal()">&times;</button>
                    </div>
                    <div class="modal-body">
                        <form id="wireguardInviteForm" onsubmit="createWireGuardInviteSubmit(event)">
                            <input type="hidden" id="wgInviteInterfaceName" name="interfaceName">
                            <input type="hidden" id="wgInvitePeerPublicKey" name="peerPublicKey">
                            <div class="form-group">
                                <label>Dispositivo:</label>
                                <input type="text" id="wgInvitePeerLabel" readonly>
                            </div>
                            <div class="form-group">
                                <label>Endpoint del servidor:</label>
                                <input type="text" id="wgInviteServerEndpoint" name="serverEndpoint" placeholder="vpn.fitschile.cl:51820">
                                <small style="color: var(--text-secondary);">Se usa dentro del archivo .conf para conexión del cliente.</small>
                            </div>
                            <div class="form-group">
                                <label>AllowedIPs del cliente:</label>
                                <input type="text" id="wgInviteAllowedIPs" name="allowedIPs" value="">
                            </div>
                            <div class="form-row" style="display:grid;grid-template-columns:1fr 1fr;gap:12px;">
                                <div class="form-group">
                                    <label>Expira en (horas):</label>
                                    <input type="number" id="wgInviteTtlHours" name="ttlHours" min="1" max="168" value="24">
                                </div>
                                <div class="form-group">
                                    <label>Descargas máximas:</label>
                                    <input type="number" id="wgInviteMaxDownloads" name="maxDownloads" min="1" max="10" value="1">
                                </div>
                            </div>
                            <div class="form-actions">
                                <button type="button" class="control-btn btn-secondary" onclick="closeWireGuardInviteModal()">Cancelar</button>
                                <button type="submit" class="control-btn btn-success">${renderIcon('link', 'icon-sm')} Generar URL</button>
                            </div>
                        </form>
                        <div id="wireguardInviteResult" style="margin-top:16px;"></div>
                    </div>
                </div>
            </div>
        `;
        document.body.insertAdjacentHTML('beforeend', modalHtml);
    }

    const peerName = peerData?.name || (peerData?.publicKey ? peerData.publicKey.slice(0, 12) : 'peer');
    const defaultListenPortRaw = Number(ifaceData?.listenPort || ifaceData?.port || 0);
    const defaultListenPort = defaultListenPortRaw > 0 ? defaultListenPortRaw : 51821;
    const browserHost = String(window?.location?.hostname || '').trim();
    const fallbackEndpoint = browserHost ? `${browserHost}:${defaultListenPort}` : '';
    let endpointValue = String(ifaceData?.serverEndpoint || fallbackEndpoint || '').trim();
    if (endpointValue) {
        const endpointMatch = endpointValue.match(/^(.+):(\d+)$/);
        if (endpointMatch) {
            endpointValue = `${endpointMatch[1]}:${defaultListenPort}`;
        } else if (defaultListenPort) {
            endpointValue = `${endpointValue}:${defaultListenPort}`;
        }
    }
    const peerPublicKey = peerData?.publicKey || '';
    const allowed = String(ifaceData?.networkCidr || ifaceData?.server || '10.8.0.0/24').trim() || '10.8.0.0/24';

    document.getElementById('wireguardInviteModalTitle').textContent = `URL temporal - ${interfaceName}`;
    document.getElementById('wgInviteInterfaceName').value = interfaceName;
    document.getElementById('wgInvitePeerPublicKey').value = peerPublicKey;
    document.getElementById('wgInvitePeerLabel').value = peerName;
    document.getElementById('wgInviteServerEndpoint').value = endpointValue;
    document.getElementById('wgInviteAllowedIPs').value = allowed;
    document.getElementById('wgInviteTtlHours').value = 24;
    document.getElementById('wgInviteMaxDownloads').value = 1;
    document.getElementById('wireguardInviteResult').innerHTML = '';
    document.getElementById('wireguardInviteModal').classList.add('active');
}

function closeWireGuardInviteModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('wireguardInviteModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

async function createWireGuardInviteSubmit(event) {
    event.preventDefault();
    const form = event.target;
    const formData = new FormData(form);
    const interfaceName = String(formData.get('interfaceName') || '').trim();
    const peerPublicKey = String(formData.get('peerPublicKey') || '').trim();
    const serverEndpoint = String(formData.get('serverEndpoint') || '').trim();
    const allowedIPs = String(formData.get('allowedIPs') || '').trim() || '0.0.0.0/0';
    const ttlHours = parseInt(formData.get('ttlHours'), 10) || 24;
    const maxDownloads = parseInt(formData.get('maxDownloads'), 10) || 1;
    if (!interfaceName || !peerPublicKey) {
        showNotification('Debe seleccionar un peer válido', 'error');
        return;
    }
    try {
        showLoadingOverlay('Generando URL temporal...');
        const response = await fetch(`${API_BASE}/api/wireguard/interface/${encodeURIComponent(interfaceName)}/invite`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                peerPublicKey,
                serverEndpoint,
                allowedIPs,
                ttlHours,
                maxDownloads
            })
        });
        const data = await response.json();
        if (!data.success || !data.invite || !data.invite.inviteUrl) {
            throw new Error(data.error || 'No se pudo generar la URL temporal');
        }
        const esc = (value) => String(value || '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
        const expiresAt = data.invite.expiresAt ? new Date(data.invite.expiresAt).toLocaleString() : 'N/A';
        const resultHtml = `
            <div style="padding:12px;border:1px solid rgba(15,23,42,.12);border-radius:10px;background:rgba(37,99,235,.04);">
                <div style="font-weight:600;margin-bottom:10px;">URL temporal generada</div>
                <label style="display:block;font-size:12px;color:var(--text-secondary);margin-bottom:4px;">Enlace para el usuario</label>
                <div style="display:flex;gap:8px;align-items:center;">
                    <input id="wgInviteUrlValue" type="text" readonly value="${esc(data.invite.inviteUrl)}" style="flex:1;">
                    <button class="control-btn btn-secondary btn-small" type="button" onclick="appsCopyFromInput('wgInviteUrlValue')">Copiar</button>
                    <a class="control-btn btn-primary btn-small" href="${esc(data.invite.inviteUrl)}" target="_blank" rel="noopener">Abrir</a>
                </div>
                <div style="margin-top:8px;font-size:12px;color:var(--text-secondary);">
                    Expira: <strong>${esc(expiresAt)}</strong> · Descargas disponibles: <strong>${esc(data.invite.remainingDownloads)}</strong>
                </div>
            </div>
        `;
        const resultEl = document.getElementById('wireguardInviteResult');
        if (resultEl) {
            resultEl.innerHTML = resultHtml;
        }
        showNotification('URL temporal creada correctamente', 'success');
    } catch (error) {
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

// Mostrar modal para descargar configuración del cliente
function showDownloadPeerConfigModal(interfaceName, ifaceData, peerData) {
    const modal = document.getElementById('downloadPeerConfigModal');
    if (!modal) {
        const modalHtml = `
            <div class="modal-overlay" id="downloadPeerConfigModal" onclick="closeDownloadPeerConfigModal(event)">
                <div class="modal-content modal-large" onclick="event.stopPropagation()">
                    <div class="modal-header">
                        <h3 id="downloadPeerConfigModalTitle">Configuración del Cliente</h3>
                        <button class="modal-close" onclick="closeDownloadPeerConfigModal()">&times;</button>
                    </div>
                    <div class="modal-body" id="downloadPeerConfigModalBody">
                        <div style="margin-bottom: 16px; padding: 12px; background: #e8f4f8; border-radius: 4px; border-left: 4px solid var(--info-color);">
                            <strong>${renderIcon('list', 'icon-sm')} Instrucciones:</strong>
                            <ol style="margin: 8px 0 0 20px; font-size: 13px; color: var(--text-secondary);">
                                <li>Genera una clave privada en tu dispositivo cliente: <code style="background: rgba(0,0,0,0.1); padding: 2px 4px; border-radius: 2px;">wg genkey</code></li>
                                <li>Obtén la clave pública: <code style="background: rgba(0,0,0,0.1); padding: 2px 4px; border-radius: 2px;">wg pubkey</code></li>
                                <li>Ingresa tu clave privada abajo (opcional, si ya la tienes)</li>
                                <li>Descarga el archivo .conf y guárdalo en tu dispositivo</li>
                                <li>En Linux: <code style="background: rgba(0,0,0,0.1); padding: 2px 4px; border-radius: 2px;">sudo wg-quick up /ruta/al/archivo.conf</code></li>
                                <li>En Windows/Mac: Importa el archivo en la app WireGuard</li>
                            </ol>
                        </div>
                        <form id="downloadPeerConfigForm" onsubmit="downloadPeerConfigSubmit(event)">
                            <input type="hidden" id="downloadPeerInterfaceName" name="interfaceName">
                            <input type="hidden" id="downloadPeerPublicKey" name="peerPublicKey">
                            <div class="form-group">
                                <label>Clave Privada del Cliente (opcional):</label>
                                <textarea id="downloadPeerPrivateKey" name="clientPrivateKey" 
                                          placeholder="Deja en blanco para usar la configuración del servidor. Si tienes tu propia clave privada, pégala aquí." 
                                          rows="3" style="font-family: monospace; font-size: 12px;"></textarea>
                                <small style="color: var(--text-secondary);">Si dejas esto en blanco, se usará la configuración del servidor. Normalmente el cliente genera su propia clave privada.</small>
                            </div>
                            <div class="form-group">
                                <label>Endpoint del Servidor (IP o dominio):</label>
                                <input type="text" id="downloadPeerServerEndpoint" name="serverEndpoint" 
                                       placeholder="ejemplo.com:51820, 192.168.1.100:51820, 203.0.113.1:51820"
                                       value="${ifaceData.serverEndpoint || ''}">
                                <small style="color: var(--text-secondary);">IP pública o dominio del servidor con el puerto. Si está vacío, se detectará automáticamente usando el host actual.</small>
                            </div>
                            <div class="form-group">
                                <label>IPs Permitidas (qué puede alcanzar el cliente):</label>
                                <input type="text" id="downloadPeerAllowedIPs" name="allowedIPs" 
                                       placeholder="0.0.0.0/0, 10.0.0.0/8, 192.168.1.0/24"
                                       value="0.0.0.0/0">
                                <small style="color: var(--text-secondary);">Ejemplos: 0.0.0.0/0 (todo el tráfico), 10.0.0.0/8 (red privada), 192.168.1.0/24 (red local específica)</small>
                            </div>
                            <div class="form-actions">
                                <button type="button" class="control-btn btn-secondary" onclick="closeDownloadPeerConfigModal()">
                                    Cancelar
                                </button>
                                <button type="submit" class="control-btn btn-success">
                                    ${renderIcon('download', 'icon-sm')} Descargar .conf
                                </button>
                            </div>
                        </form>
                    </div>
                </div>
            </div>
        `;
        document.body.insertAdjacentHTML('beforeend', modalHtml);
    }
    
    // Pre-llenar formulario
    document.getElementById('downloadPeerConfigModalTitle').textContent = `Configuración del Cliente - ${interfaceName}`;
    document.getElementById('downloadPeerInterfaceName').value = interfaceName;
    document.getElementById('downloadPeerPublicKey').value = peerData.publicKey || '';
    document.getElementById('downloadPeerServerEndpoint').value = ifaceData.serverEndpoint || '';
    
    // Determinar la IP del cliente desde AllowedIPs
    let clientIP = '10.0.0.2/32';
    if (peerData.allowedIPs && peerData.allowedIPs.length > 0) {
        // Buscar una IP que parezca ser la IP del cliente (típicamente /32)
        const clientIPMatch = peerData.allowedIPs.find(ip => ip.includes('/32'));
        if (clientIPMatch) {
            clientIP = clientIPMatch;
        } else {
            clientIP = peerData.allowedIPs[0];
        }
    }
    document.getElementById('downloadPeerAllowedIPs').value = ifaceData.networkCidr || '0.0.0.0/0';
    
    document.getElementById('downloadPeerConfigModal').classList.add('active');
}

// Cerrar modal de descargar configuración
function closeDownloadPeerConfigModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('downloadPeerConfigModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

// Descargar configuración del cliente
async function downloadPeerConfigSubmit(event) {
    event.preventDefault();
    
    const form = event.target;
    const formData = new FormData(form);
    
    const interfaceName = formData.get('interfaceName');
    const peerPublicKey = formData.get('peerPublicKey');
    const clientPrivateKey = formData.get('clientPrivateKey') || null;
    const serverEndpoint = formData.get('serverEndpoint') || null;
    const allowedIPs = formData.get('allowedIPs') || '0.0.0.0/0';
    
    try {
        showLoadingOverlay('Generando configuración...');
        
        const configData = {
            peerPublicKey: peerPublicKey,
            clientPrivateKey: clientPrivateKey,
            serverEndpoint: serverEndpoint,
            allowedIPs: allowedIPs
        };
        
        const response = await fetch(`${API_BASE}/api/openvpn/server/${encodeURIComponent(interfaceName)}/client-config`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(configData)
        });
        
        const data = await response.json();
        
        if (data.success && data.config) {
            // Crear blob y descargar
            const blob = new Blob([data.config], { type: 'text/plain' });
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `${interfaceName}-client.conf`;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            window.URL.revokeObjectURL(url);
            
            showNotification('Configuración descargada correctamente', 'success');
            closeDownloadPeerConfigModal();
        } else {
            showNotification(`Error: ${data.error || 'Error desconocido'}`, 'error');
        }
    } catch (error) {
        console.error('Error descargando configuración:', error);
        showNotification(`Error: ${error.message}`, 'error');
    } finally {
        hideLoadingOverlay();
    }
}

// Cerrar modal con ESC
document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
        closeKVMInfoModal();
        closeStorageModal();
        closeNetworkModal();
        closeVMInfoControlModal();
        closeVMProcessModal();
        closeDeployModal();
        closeDevOpsModal();
        closeDockerLogsModal();
        closeVMAlertsModal();
        closeOpenVPNDetailsModal();
        closeOpenVPNConfigModal();
        closeCreateInterfaceModal();
        closeAddPeerModal();
        closeEditPeerModal();
        closeWireGuardInviteModal();
        closeDownloadPeerConfigModal();
        closeCreateVmResultModal();
    }
});

async function loadCompatibleNasVolumesForVm() {
    const response = await fetch(`${API_BASE}/api/nas/volumes`);
    if (!response.ok) {
        throw new Error(`No se pudieron cargar volúmenes NAS (${response.status})`);
    }
    const data = await response.json();
    if (!data.success) {
        throw new Error(data.error || 'No se pudieron cargar volúmenes NAS');
    }
    const volumes = Array.isArray(data.volumes) ? data.volumes : [];
    return volumes.filter(item => {
        const hostPath = String(item?.hostPath || '').trim();
        return hostPath && !hostPath.startsWith('/var/lib/docker/');
    });
}

async function loadVmNasAssignments(vmName) {
    const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/nas-volume`);
    if (!response.ok) {
        throw new Error(`No se pudo obtener asignación NAS (${response.status})`);
    }
    const data = await response.json();
    if (!data.success) {
        throw new Error(data.error || 'No se pudo obtener asignación NAS');
    }
    const assignments = Array.isArray(data.assignments)
        ? data.assignments
        : (data.assignment ? [data.assignment] : []);
    return {
        assignment: data.assignment || assignments[0] || null,
        assignments
    };
}

function renderVmNasAssignmentSection(vmName, compatibleVolumes, assignmentData) {
    const assignments = Array.isArray(assignmentData?.assignments) ? assignmentData.assignments : [];
    const assignedVolumeNames = new Set(assignments.map(item => String(item?.volumeName || '').trim()).filter(Boolean));
    const options = compatibleVolumes.map(item => {
        const name = String(item?.name || '').trim();
        const hostPath = String(item?.hostPath || '').trim();
        const isAssigned = assignedVolumeNames.has(name);
        return `<option value="${appsEscapeHtml(name)}">${appsEscapeHtml(name)}${hostPath ? ` (${appsEscapeHtml(hostPath)})` : ''}${isAssigned ? ' · ya asignado' : ''}</option>`;
    }).join('');
    const assignmentsRows = assignments.length
        ? assignments.map(item => {
            const volumeName = String(item?.volumeName || '').trim();
            const mountHint = String(item?.mountHint || '').trim();
            const mountStatus = String(item?.mountStatus || '').trim().toLowerCase();
            const mountError = String(item?.mountError || '').trim();
            const mountWarning = String(item?.mountWarning || '').trim();
            const mountCheckedAt = String(item?.mountCheckedAt || '').trim();
            const mountStatusLabel = mountStatus === 'mounted'
                ? 'Montado'
                : (mountStatus === 'error' ? 'Error' : (mountStatus === 'pending' ? 'Pendiente' : 'Sin validar'));
            const mountStatusClass = mountStatus === 'mounted'
                ? 'status-online'
                : (mountStatus === 'error' ? 'status-offline' : 'status-warning');
            return `
                <tr>
                    <td>${appsEscapeHtml(volumeName)}</td>
                    <td>${mountHint ? `<code>${appsEscapeHtml(mountHint)}</code>` : '-'}</td>
                    <td><span class="status-indicator ${mountStatusClass}">${appsEscapeHtml(mountStatusLabel)}</span></td>
                    <td>${mountCheckedAt ? `<code>${appsEscapeHtml(sftpEtlFormatDateTime(mountCheckedAt))}</code>` : '-'}</td>
                    <td>
                        <div class="sftp-etl-actions">
                            <button type="button" class="control-btn btn-secondary" onclick="mountVmNasVolume('${appsEscapeHtml(vmName)}','${appsEscapeHtml(volumeName)}')">Montar</button>
                        </div>
                        ${mountError ? `<div class="card-description" style="color: var(--danger-color); margin-top: 6px;">${appsEscapeHtml(mountError)}</div>` : ''}
                        ${mountWarning ? `<div class="card-description" style="color: var(--warning-color); margin-top: 6px;">${appsEscapeHtml(mountWarning)}</div>` : ''}
                    </td>
                </tr>
            `;
        }).join('')
        : `
            <tr>
                <td colspan="5" class="text-muted">Sin volúmenes NAS asignados</td>
            </tr>
        `;
    return `
        <div class="storage-subsection" style="margin-top: 16px;">
            <div class="subsection-title">Volúmenes NAS asignados a esta VM</div>
            <div class="create-vm-form-grid" style="grid-template-columns: 1fr auto;">
                <div class="form-group" style="margin: 0;">
                    <label for="vmNasVolumeSelect">Volumen NAS</label>
                    <select id="vmNasVolumeSelect">
                        <option value="">Seleccionar volumen...</option>
                        ${options}
                    </select>
                </div>
                <div class="form-group" style="margin: 0; align-self: end;">
                    <button type="button" class="control-btn btn-primary" onclick="saveVmNasAssignment('${appsEscapeHtml(vmName)}')">Agregar NAS</button>
                </div>
            </div>
            <div class="sftp-etl-actions" style="margin-top:10px;">
                <button type="button" class="control-btn btn-secondary" onclick="mountVmNasVolume('${appsEscapeHtml(vmName)}')">Montar todos en VM</button>
            </div>
            <div class="storage-table-wrapper" style="margin-top: 10px;">
                <table class="storage-table">
                    <thead>
                        <tr>
                            <th>Volumen</th>
                            <th>Ruta en VM</th>
                            <th>Estado</th>
                            <th>Última validación</th>
                            <th>Acción</th>
                        </tr>
                    </thead>
                    <tbody>${assignmentsRows}</tbody>
                </table>
            </div>
        </div>
    `;
}

async function saveVmNasAssignment(vmName) {
    if (!isAdminRole()) {
        showNotification('Solo admin puede asignar volúmenes NAS', 'warning');
        return;
    }
    const select = document.getElementById('vmNasVolumeSelect');
    const volumeName = String(select?.value || '').trim();
    if (!volumeName) {
        showNotification('Selecciona un volumen NAS', 'warning');
        return;
    }
    try {
        showLoadingOverlay(`Asignando ${volumeName} a ${vmName}...`);
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/nas-volume`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ volumeName })
        });
        const data = await response.json();
        if (!response.ok || !data.success) {
            throw new Error(data.error || `No se pudo asignar volumen (${response.status})`);
        }
        const vmList = (appData.vms && appData.vms[currentKVM]) ? appData.vms[currentKVM] : [];
        const vm = vmList.find(item => item && item.name === vmName);
        const assignments = Array.isArray(data.assignments)
            ? data.assignments
            : (data.assignment ? [data.assignment] : []);
        const firstAssignment = assignments[0] || data.assignment || null;
        if (vm) {
            vm.nasVolumes = assignments.map(item => item?.volumeName).filter(Boolean);
            vm.nasAssignments = assignments;
            vm.nasVolume = firstAssignment?.volumeName || volumeName;
            vm.nasDiskDir = firstAssignment?.diskDir || vm.nasDiskDir || '';
            vm.nasMountStatus = firstAssignment?.mountStatus || '';
            vm.nasMountError = firstAssignment?.mountError || '';
            vm.nasMountCheckedAt = firstAssignment?.mountCheckedAt || '';
        }
        const mountStatus = String(data.assignment?.mountStatus || '').trim().toLowerCase();
        const mountError = String(data.assignment?.mountError || '').trim();
        if (mountStatus && mountStatus !== 'mounted') {
            showNotification(
                mountError || `Volumen asignado, pero montaje pendiente en ${vmName}`,
                'warning'
            );
        } else {
            showNotification(`Volumen NAS ${volumeName} asignado a ${vmName}`, 'success');
        }
        await showStorageModal(vmName);
        renderLayer1(currentKVM);
    } catch (error) {
        showNotification(error.message || 'No se pudo asignar volumen NAS', 'error');
    } finally {
        hideLoadingOverlay();
    }
}

async function mountVmNasVolume(vmName, selectedVolumeName = '') {
    if (!isAdminRole()) {
        showNotification('Solo admin puede montar volúmenes NAS', 'warning');
        return;
    }
    try {
        selectedVolumeName = String(selectedVolumeName || '').trim();
        const label = selectedVolumeName
            ? `Montando ${selectedVolumeName} en ${vmName}...`
            : `Montando todos los volúmenes NAS en ${vmName}...`;
        showLoadingOverlay(label);
        const response = await fetch(`${API_BASE}/api/vm/${encodeURIComponent(vmName)}/nas-volume/mount`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(selectedVolumeName ? { volumeName: selectedVolumeName } : {})
        });
        const data = await response.json();
        if (!response.ok || !data.success) {
            throw new Error(data.error || 'No se pudo montar el volumen NAS en la VM');
        }
        if (data.mounted) {
            showNotification(
                selectedVolumeName
                    ? `Volumen ${selectedVolumeName} montado en ${vmName}`
                    : `Volúmenes NAS montados en ${vmName}`,
                'success'
            );
        } else {
            showNotification(data.warning || 'No se logró confirmar el montaje NAS', 'warning');
        }
        await showStorageModal(vmName);
        renderLayer1(currentKVM);
    } catch (error) {
        showNotification(error.message || 'No se pudo montar el volumen NAS', 'error');
    } finally {
        hideLoadingOverlay();
    }
}

// Mostrar modal de almacenamiento
async function showStorageModal(vmName) {
    if (!currentVMStorageData) {
        showNotification('No hay datos de almacenamiento disponibles', 'error');
        return;
    }
    
    const modal = document.getElementById('storageModal');
    const modalTitle = document.getElementById('storageModalTitle');
    const modalBody = document.getElementById('storageModalBody');
    
    if (!modal || !modalTitle || !modalBody) return;
    
    modalTitle.textContent = `Almacenamiento - ${vmName}`;
    
    modal.classList.add('active');
    const { disks, pools, volumes } = currentVMStorageData;
    const storageHtml = renderStorageInfo(disks, pools, volumes);
    modalBody.innerHTML = storageHtml;
    try {
        const [compatibleVolumes, assignmentData] = await Promise.all([
            loadCompatibleNasVolumesForVm(),
            loadVmNasAssignments(vmName)
        ]);
        if (!compatibleVolumes.length) {
            modalBody.innerHTML += `
                <div class="storage-subsection" style="margin-top: 16px;">
                    <div class="subsection-title">Asignación de Volumen NAS (VM existente)</div>
                    <div class="card-description">No hay volúmenes NAS compatibles disponibles.</div>
                </div>
            `;
            return;
        }
        modalBody.innerHTML += renderVmNasAssignmentSection(vmName, compatibleVolumes, assignmentData);
    } catch (error) {
        modalBody.innerHTML += `
            <div class="storage-subsection" style="margin-top: 16px;">
                <div class="subsection-title">Asignación de Volumen NAS (VM existente)</div>
                <div class="card-description" style="color: var(--danger-color);">${appsEscapeHtml(error.message || 'No se pudo cargar asignación NAS')}</div>
            </div>
        `;
    }
}

// Cerrar modal de almacenamiento
function closeStorageModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('storageModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

// Mostrar modal de red
function showNetworkModal(vmName) {
    if (!currentVMNetworkData) {
        showNotification('No hay datos de red disponibles', 'error');
        return;
    }
    
    const modal = document.getElementById('networkModal');
    const modalTitle = document.getElementById('networkModalTitle');
    const modalBody = document.getElementById('networkModalBody');
    
    if (!modal || !modalTitle || !modalBody) return;
    
    modalTitle.textContent = `Red - ${vmName}`;
    
    const { interfaces, ips, networks, wireguard, vmName: storedVmName } = currentVMNetworkData;
    const networkHtml = renderNetworkInfo(interfaces, ips, networks, wireguard, storedVmName || vmName);
    
    modalBody.innerHTML = networkHtml;
    modal.classList.add('active');
}

// Cerrar modal de red
function closeNetworkModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('networkModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

// ==================== MODULO KVM/VM ====================

function showKvmPanel() {
    if (!guardKvmAccess()) {
        return;
    }
    if (metricsUpdateInterval) {
        clearInterval(metricsUpdateInterval);
        metricsUpdateInterval = null;
    }
    if (openvpnUpdateInterval) {
        clearInterval(openvpnUpdateInterval);
        openvpnUpdateInterval = null;
    }
    setAppsBackupLayout(false);
    setAppsLayout(false);
    setWireGuardLayout(false);
    setNasLayout(false);
    renderLayer0();
}

// ==================== MODULO APPS ====================

function showAppsPanel() {
    if (!hasModuleAccess([DEMO_MODULES.APPS])) {
        showNotification('No tienes acceso al módulo Apps(Admin)', 'warning');
        navigateToFirstAllowedPanel();
        return;
    }
    if (metricsUpdateInterval) {
        clearInterval(metricsUpdateInterval);
        metricsUpdateInterval = null;
    }
    if (openvpnUpdateInterval) {
        clearInterval(openvpnUpdateInterval);
        openvpnUpdateInterval = null;
    }
    setAppsBackupLayout(false);
    setAppsLayout(true);
    setWireGuardLayout(false);
    setNasLayout(false);
    document.querySelectorAll('.content-panel').forEach(panel => {
        panel.classList.add('hidden');
    });
    const appsPanel = document.getElementById('appsPanel');
    if (appsPanel) {
        appsPanel.classList.remove('hidden');
        loadAppsData();
    }
}

function showAppsBackupPanel() {
    if (!hasModuleAccess([DEMO_MODULES.APPS_BACKUP])) {
        showNotification('No tienes acceso al módulo Apps(Desarrollador)', 'warning');
        navigateToFirstAllowedPanel();
        return;
    }
    if (metricsUpdateInterval) {
        clearInterval(metricsUpdateInterval);
        metricsUpdateInterval = null;
    }
    if (openvpnUpdateInterval) {
        clearInterval(openvpnUpdateInterval);
        openvpnUpdateInterval = null;
    }
    setAppsBackupLayout(true);
    setAppsLayout(false);
    setWireGuardLayout(false);
    setNasLayout(false);
    document.querySelectorAll('.content-panel').forEach(panel => {
        panel.classList.add('hidden');
    });
    const panel = document.getElementById('appsBackupPanel');
    if (panel) {
        panel.classList.remove('hidden');
        loadAppsBackupData();
    }
}

function showSftpEtlPanel() {
    if (!hasModuleAccess([DEMO_MODULES.APPS_BACKUP])) {
        showNotification('No tienes acceso al módulo Volúmenes NAS', 'warning');
        navigateToFirstAllowedPanel();
        return;
    }
    if (metricsUpdateInterval) {
        clearInterval(metricsUpdateInterval);
        metricsUpdateInterval = null;
    }
    if (openvpnUpdateInterval) {
        clearInterval(openvpnUpdateInterval);
        openvpnUpdateInterval = null;
    }
    setAppsBackupLayout(false);
    setAppsLayout(false);
    setWireGuardLayout(false);
    setNasLayout(true);
    document.querySelectorAll('.content-panel').forEach(panel => {
        panel.classList.add('hidden');
    });
    const panel = document.getElementById('sftpEtlPanel');
    if (panel) {
        panel.classList.remove('hidden');
        loadSftpEtlData();
    }
}

function sftpEtlFormatDateTime(value) {
    if (!value) return 'N/A';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return 'N/A';
    return date.toLocaleString('es-CL');
}

function sftpEtlFormatBytes(value) {
    const bytes = Number(value);
    if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
    const power = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    const scaled = bytes / (1024 ** power);
    return `${scaled.toFixed(power === 0 ? 0 : 2)} ${units[power]}`;
}

function sftpEtlFormatPercent(value) {
    const numeric = Number(value);
    if (!Number.isFinite(numeric)) return 'N/A';
    return `${numeric.toFixed(1)}%`;
}

function sftpEtlCurrentStatus() {
    return sftpEtlState && sftpEtlState.status ? sftpEtlState.status : { volumes: [] };
}

function renderSftpEtlPanel() {
    const content = document.getElementById('sftpEtlContent');
    if (!content) return;
    const status = sftpEtlCurrentStatus() || { volumes: [] };
    const volumes = Array.isArray(status.volumes) ? status.volumes : [];
    const volumesHtml = volumes.length
        ? volumes.map(item => {
            const usage = item.usage || {};
            const nameEscaped = String(item.name || '').replace(/'/g, "\\'");
            const objectiveSizeGB = Number(item.requestedSizeGB) || 0;
            const configuredRealSizeGB = Number(item.realSizeGB) || objectiveSizeGB || 0;
            const configuredRealSizeBytes = configuredRealSizeGB > 0
                ? configuredRealSizeGB * 1024 * 1024 * 1024
                : (Number(usage.totalBytes) || 0);
            const realSizeLabel = configuredRealSizeBytes > 0
                ? sftpEtlFormatBytes(configuredRealSizeBytes)
                : 'N/A';
            return `
                <tr class="nas-volume-row" onclick="openNasVolumeDetailsModal('${nameEscaped}')">
                    <td><code>${appsEscapeHtml(item.name || '')}</code></td>
                    <td>${appsEscapeHtml(item.hostPath || item.mountPoint || 'N/A')}</td>
                    <td>${appsEscapeHtml(sftpEtlFormatBytes(usage.usedBytes || 0))}</td>
                    <td>${appsEscapeHtml(sftpEtlFormatBytes(usage.availBytes || 0))}</td>
                    <td>${appsEscapeHtml(sftpEtlFormatPercent(usage.usePercent || 0))}</td>
                    <td>${appsEscapeHtml(String(objectiveSizeGB || 0))} GB</td>
                    <td>${appsEscapeHtml(realSizeLabel)}</td>
                </tr>
            `;
        }).join('')
        : '<tr><td colspan="7">No hay volúmenes NAS creados</td></tr>';

    content.innerHTML = `
        <div class="sftp-etl-grid">
            <div class="card sftp-etl-card">
                <div class="card-header">
                    <div class="card-title">Crear volumen NAS</div>
                </div>
                <div class="card-description">Crea volúmenes Docker para almacenamiento compartido y selecciónalos al crear VMs.</div>
                <div class="create-vm-form-grid" style="margin-top:10px;">
                    <div class="form-group">
                        <label for="nasVolumeName">Nombre</label>
                        <input id="nasVolumeName" type="text" placeholder="nas-proyectos-a">
                    </div>
                    <div class="form-group">
                        <label for="nasVolumeSize">Tamaño objetivo (GB)</label>
                        <input id="nasVolumeSize" type="number" min="1" step="10" value="1500">
                    </div>
                    <div class="form-group">
                        <label for="nasVolumeRealSize">Tamaño real (GB)</label>
                        <input id="nasVolumeRealSize" type="number" min="1" step="10" value="1500">
                    </div>
                </div>
                <div class="sftp-etl-actions">
                    <button class="control-btn btn-primary" type="button" onclick="sftpEtlCreateNasVolume()">Crear volumen</button>
                </div>
            </div>
            <div class="card sftp-etl-card">
                <div class="card-header">
                    <div class="card-title">Volúmenes NAS disponibles</div>
                </div>
                <table class="sftp-table">
                    <thead>
                        <tr>
                            <th>Volumen</th>
                            <th>Ruta</th>
                            <th>Usado</th>
                            <th>Libre</th>
                            <th>%</th>
                            <th>Tamaño objetivo</th>
                            <th>Tamaño real</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${volumesHtml}
                    </tbody>
                </table>
            </div>
        </div>
    `;
}

async function loadSftpEtlData() {
    const content = document.getElementById('sftpEtlContent');
    if (content) {
        content.innerHTML = '<div class="card-description">Cargando volúmenes NAS...</div>';
    }
    try {
        const response = await fetch(`${API_BASE}/api/nas/volumes`);
        const data = await response.json();
        if (!data.success) {
            throw new Error(data.error || 'No se pudieron cargar volúmenes NAS');
        }
        sftpEtlState = {
            status: { volumes: Array.isArray(data.volumes) ? data.volumes : [] },
            lastUpdated: Date.now(),
            error: ''
        };
        renderSftpEtlPanel();
    } catch (error) {
        sftpEtlState = {
            status: null,
            lastUpdated: Date.now(),
            error: String(error?.message || 'No se pudieron cargar volúmenes NAS')
        };
        if (content) {
            content.innerHTML = `<div class="card-description">${appsEscapeHtml(sftpEtlState.error)}</div>`;
        }
        showNotification(sftpEtlState.error, 'error');
    }
}

function sftpEtlFormatShortDateTime(value) {
    if (!value) return 'N/A';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return 'N/A';
    return date.toLocaleString('es-CL', { hour12: false });
}

function appsEscapeJsString(value) {
    return String(value || '')
        .replace(/\\/g, '\\\\')
        .replace(/'/g, "\\'")
        .replace(/\r/g, '')
        .replace(/\n/g, '\\n');
}

function renderNasBar(label, value, total, colorClass = '') {
    const numericValue = Number(value) || 0;
    const numericTotal = Number(total) || 0;
    const percent = numericTotal > 0 ? Math.max(0, Math.min(100, (numericValue / numericTotal) * 100)) : 0;
    return `
        <div class="nas-chart-row">
            <div class="nas-chart-label">${appsEscapeHtml(label)}</div>
            <div class="nas-chart-bar-wrap">
                <div class="nas-chart-bar ${colorClass}" style="width:${percent.toFixed(1)}%"></div>
            </div>
            <div class="nas-chart-value">${appsEscapeHtml(sftpEtlFormatBytes(numericValue))}</div>
        </div>
    `;
}

function renderNasBrowserRows(volumeName, entries = []) {
    if (!Array.isArray(entries) || !entries.length) {
        return '<tr><td colspan="5">Carpeta vacía</td></tr>';
    }
    const safeVolume = appsEscapeJsString(volumeName);
    return entries.map(entry => {
        const isDir = String(entry?.type || '') === 'dir';
        const entryPath = appsEscapeJsString(String(entry?.path || ''));
        const entryName = appsEscapeJsString(String(entry?.name || ''));
        const kind = isDir ? 'Carpeta' : 'Archivo';
        const icon = isDir ? renderIcon('folder', 'icon-sm') : renderIcon('list', 'icon-sm');
        const openButton = isDir
            ? `<button class="control-btn btn-secondary btn-sm" type="button" onclick="sftpEtlNavigateNasVolume('${safeVolume}', '${entryPath}')">Abrir</button>`
            : '';
        const deleteButton = `
            <button class="control-btn btn-danger btn-sm" type="button"
                onclick="sftpEtlDeleteNasEntry('${safeVolume}', '${entryPath}', '${isDir ? 'dir' : 'file'}', '${entryName}')">
                Eliminar
            </button>
        `;
        const actions = `
            <div class="nas-row-actions">
                ${openButton}
                ${deleteButton}
            </div>
        `;
        return `
            <tr>
                <td>${icon}</td>
                <td title="${appsEscapeHtml(entry?.name || '')}">${appsEscapeHtml(entry?.name || '')}</td>
                <td>${appsEscapeHtml(kind)}</td>
                <td>${appsEscapeHtml(sftpEtlFormatBytes(entry?.sizeBytes || 0))}</td>
                <td>${actions}</td>
            </tr>
        `;
    }).join('');
}

function renderNasBrowserBreadcrumbs(volumeName, breadcrumbs = []) {
    const safeVolume = appsEscapeJsString(volumeName);
    const items = Array.isArray(breadcrumbs) && breadcrumbs.length
        ? breadcrumbs
        : [{ name: 'root', path: '' }];
    return items.map(item => {
        const pathValue = appsEscapeJsString(String(item?.path || ''));
        return `<button class="nas-breadcrumb" type="button" onclick="sftpEtlNavigateNasVolume('${safeVolume}', '${pathValue}')">${appsEscapeHtml(item?.name || 'root')}</button>`;
    }).join('<span class="nas-breadcrumb-sep">/</span>');
}

async function sftpEtlNavigateNasVolume(volumeName, browsePath = '') {
    const safeVolumeName = String(volumeName || '').trim();
    if (!safeVolumeName) return;
    const safePath = String(browsePath || '').trim();
    const browserBody = document.getElementById('nasVolumeBrowserBody');
    const browserPath = document.getElementById('nasVolumeBrowserPath');
    const browserCrumbs = document.getElementById('nasVolumeBrowserCrumbs');
    const upButton = document.getElementById('nasVolumeBrowserUpButton');
    if (browserBody) {
        browserBody.innerHTML = '<div class="card-description">Cargando contenido...</div>';
    }
    try {
        const response = await fetch(`${API_BASE}/api/nas/volumes/${encodeURIComponent(safeVolumeName)}/browse?path=${encodeURIComponent(safePath)}`);
        const data = await response.json();
        if (!response.ok || !data.success) {
            throw new Error(data.error || 'No se pudo navegar el volumen');
        }
        const browser = data.browser || {};
        const currentPath = String(browser.currentPath || '').trim();
        const parentPath = String(browser.parentPath || '').trim();
        nasVolumeBrowserState = { volumeName: safeVolumeName, currentPath, parentPath };
        if (browserPath) {
            browserPath.innerHTML = `Ruta actual: <code>/${appsEscapeHtml(currentPath)}</code>`;
        }
        if (browserCrumbs) {
            browserCrumbs.innerHTML = renderNasBrowserBreadcrumbs(safeVolumeName, browser.breadcrumbs || []);
        }
        if (upButton) {
            upButton.disabled = !currentPath;
        }
        const rowsHtml = renderNasBrowserRows(safeVolumeName, browser.entries || []);
        const truncatedNote = browser.truncated
            ? '<div class="card-description">Mostrando primeros 600 elementos.</div>'
            : '';
        if (browserBody) {
            browserBody.innerHTML = `
                <table class="sftp-table nas-browser-table">
                    <thead>
                        <tr>
                            <th></th>
                            <th>Nombre</th>
                            <th>Tipo</th>
                            <th>Tamaño</th>
                            <th>Acción</th>
                        </tr>
                    </thead>
                    <tbody>${rowsHtml}</tbody>
                </table>
                ${truncatedNote}
            `;
        }
    } catch (error) {
        if (browserBody) {
            browserBody.innerHTML = `<div class="card-description">${appsEscapeHtml(error.message || 'No se pudo cargar el contenido')}</div>`;
        }
        showNotification(error.message || 'No se pudo cargar el contenido del volumen', 'error');
    }
}

function sftpEtlReloadCurrentNasVolume() {
    if (!nasVolumeBrowserState.volumeName) return;
    sftpEtlNavigateNasVolume(nasVolumeBrowserState.volumeName, nasVolumeBrowserState.currentPath || '');
}

function sftpEtlNavigateNasVolumeUp() {
    const current = String(nasVolumeBrowserState.currentPath || '').trim();
    if (!nasVolumeBrowserState.volumeName) return;
    const parentPath = String(nasVolumeBrowserState.parentPath || '').trim();
    if (!current && !parentPath) return;
    sftpEtlNavigateNasVolume(nasVolumeBrowserState.volumeName, parentPath);
}

function arrayBufferToBase64(buffer) {
    let binary = '';
    const bytes = new Uint8Array(buffer);
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
        const chunk = bytes.subarray(i, i + chunkSize);
        binary += String.fromCharCode.apply(null, chunk);
    }
    return btoa(binary);
}

function sftpEtlPickNasVolumeFile() {
    const input = document.getElementById('nasVolumeUploadInput');
    if (!input) return;
    input.value = '';
    input.click();
}

async function sftpEtlHandleNasVolumeUpload(event) {
    const input = event?.target;
    const file = input?.files?.[0];
    if (!file || !nasVolumeBrowserState.volumeName) return;
    if (file.size > NAS_UPLOAD_MAX_BYTES) {
        showNotification(`Archivo excede ${Math.floor(NAS_UPLOAD_MAX_BYTES / (1024 * 1024))} MB`, 'warning');
        return;
    }
    try {
        showLoadingOverlay(`Subiendo ${file.name}...`);
        const fileBuffer = await file.arrayBuffer();
        const contentBase64 = arrayBufferToBase64(fileBuffer);
        const response = await fetch(`${API_BASE}/api/nas/volumes/${encodeURIComponent(nasVolumeBrowserState.volumeName)}/upload`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                path: nasVolumeBrowserState.currentPath || '',
                fileName: file.name,
                contentBase64
            })
        });
        const data = await response.json();
        if (!response.ok || !data.success) {
            throw new Error(data.error || 'No se pudo subir el archivo');
        }
        showNotification(`Archivo subido: ${file.name}`, 'success');
        const refreshVolume = String(nasVolumeBrowserState.volumeName || '').trim();
        const refreshPath = String(nasVolumeBrowserState.currentPath || '').trim();
        await openNasVolumeDetailsModal(refreshVolume, refreshPath);
        await loadSftpEtlData();
    } catch (error) {
        showNotification(error.message || 'No se pudo subir el archivo', 'error');
    } finally {
        hideLoadingOverlay();
    }
}

async function sftpEtlCreateNasFolder() {
    if (!nasVolumeBrowserState.volumeName) return;
    const input = document.getElementById('nasVolumeCreateFolderInput');
    const folderName = String(input?.value || '').trim();
    if (!folderName) {
        showNotification('Debes indicar el nombre de la carpeta', 'warning');
        return;
    }
    try {
        showLoadingOverlay(`Creando carpeta ${folderName}...`);
        const response = await fetch(`${API_BASE}/api/nas/volumes/${encodeURIComponent(nasVolumeBrowserState.volumeName)}/mkdir`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                path: nasVolumeBrowserState.currentPath || '',
                folderName
            })
        });
        const data = await response.json();
        if (!response.ok || !data.success) {
            throw new Error(data.error || 'No se pudo crear la carpeta');
        }
        if (input) input.value = '';
        showNotification(`Carpeta creada: ${folderName}`, 'success');
        const refreshVolume = String(nasVolumeBrowserState.volumeName || '').trim();
        const refreshPath = String(nasVolumeBrowserState.currentPath || '').trim();
        await openNasVolumeDetailsModal(refreshVolume, refreshPath);
        await loadSftpEtlData();
    } catch (error) {
        showNotification(error.message || 'No se pudo crear la carpeta', 'error');
    } finally {
        hideLoadingOverlay();
    }
}

async function sftpEtlDeleteNasEntry(volumeName, entryPath, entryType = 'file', entryName = '') {
    const safeVolumeName = String(volumeName || '').trim();
    const safePath = String(entryPath || '').trim();
    if (!safeVolumeName || !safePath) return;
    const typeLabel = String(entryType || '').trim() === 'dir' ? 'carpeta' : 'archivo';
    const displayName = String(entryName || '').trim() || safePath;
    const ok = window.confirm(`¿Eliminar ${typeLabel} "${displayName}"?\nEsta acción no se puede deshacer.`);
    if (!ok) return;
    try {
        showLoadingOverlay(`Eliminando ${typeLabel}...`);
        const response = await fetch(`${API_BASE}/api/nas/volumes/${encodeURIComponent(safeVolumeName)}/delete`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ targetPath: safePath })
        });
        const data = await response.json();
        if (!response.ok || !data.success) {
            throw new Error(data.error || 'No se pudo eliminar');
        }
        showNotification(`${typeLabel} eliminado: ${displayName}`, 'success');
        const refreshVolume = String(nasVolumeBrowserState.volumeName || '').trim();
        const refreshPath = String(nasVolumeBrowserState.currentPath || '').trim();
        await openNasVolumeDetailsModal(refreshVolume, refreshPath);
        await loadSftpEtlData();
    } catch (error) {
        showNotification(error.message || 'No se pudo eliminar', 'error');
    } finally {
        hideLoadingOverlay();
    }
}

async function openNasVolumeDetailsModal(volumeName, initialPath = '') {
    const modalId = 'nasVolumeDetailsModal';
    const existing = document.getElementById(modalId);
    if (existing) existing.remove();
    const baseHtml = `
        <div class="modal-overlay" id="${modalId}" onclick="closeNasVolumeDetailsModal(event)">
            <div class="modal-content modal-large" onclick="event.stopPropagation()">
                <div class="modal-header">
                    <h3>Volumen NAS: ${appsEscapeHtml(volumeName)}</h3>
                    <button class="modal-close" onclick="closeNasVolumeDetailsModal()">&times;</button>
                </div>
                <div class="modal-body" id="nasVolumeDetailsBody">
                    <div class="card-description">Cargando detalle...</div>
                </div>
            </div>
        </div>
    `;
    document.body.insertAdjacentHTML('beforeend', baseHtml);
    const modal = document.getElementById(modalId);
    if (modal) modal.classList.add('active');

    try {
        const response = await fetch(`${API_BASE}/api/nas/volumes/${encodeURIComponent(volumeName)}`);
        const data = await response.json();
        if (!response.ok || !data.success) {
            throw new Error(data.error || 'No se pudo obtener detalle del volumen');
        }
        const details = data.details || {};
        const volume = details.volume || {};
        const usage = volume.usage || {};
        const branches = details.branches || {};
        const uploads = details.uploads || {};
        const recent = Array.isArray(details.recentFiles) ? details.recentFiles : [];
        const legacy = details.legacy || null;
        const totalBytes = Number(usage.totalBytes) || (Number(usage.usedBytes) + Number(usage.availBytes)) || 0;
        const branchTotal = Number(branches.totalBytes) || (Number(branches.canBytes) + Number(branches.casBytes)) || 0;
        const recentHtml = recent.length
            ? recent.slice(0, 12).map(file => `
                <tr>
                    <td title="${appsEscapeHtml(file.path || '')}">${appsEscapeHtml(file.name || '')}</td>
                    <td>${appsEscapeHtml(String(file.user || '').toUpperCase())}</td>
                    <td>${appsEscapeHtml(sftpEtlFormatShortDateTime(file.modifiedAt))}</td>
                    <td>${appsEscapeHtml(sftpEtlFormatBytes(file.sizeBytes || 0))}</td>
                </tr>
            `).join('')
            : '<tr><td colspan="4">Sin archivos recientes</td></tr>';

        const body = document.getElementById('nasVolumeDetailsBody');
        if (!body) return;
        const safeVolumeNameJs = appsEscapeJsString(volumeName);
        body.innerHTML = `
            <div class="sftp-etl-grid">
                <div class="card sftp-etl-card">
                    <div class="card-header"><div class="card-title">Uso de volumen</div></div>
                    <div class="card-stats">
                        <span>Ruta: <code>${appsEscapeHtml(volume.hostPath || volume.mountPoint || 'N/A')}</code></span>
                        <span>Total: <code>${appsEscapeHtml(sftpEtlFormatBytes(totalBytes))}</code></span>
                        <span>Usado: <code>${appsEscapeHtml(sftpEtlFormatBytes(usage.usedBytes || 0))}</code></span>
                        <span>Libre: <code>${appsEscapeHtml(sftpEtlFormatBytes(usage.availBytes || 0))}</code></span>
                    </div>
                    <div class="nas-chart">
                        ${renderNasBar('Usado', usage.usedBytes || 0, totalBytes, 'is-used')}
                        ${renderNasBar('Libre', usage.availBytes || 0, totalBytes, 'is-free')}
                    </div>
                </div>
                <div class="card sftp-etl-card">
                    <div class="card-header"><div class="card-title">Actividad</div></div>
                    <div class="card-stats">
                        <span>Subidos 24h: <code>${appsEscapeHtml(String((uploads.last24h || {}).total || 0))}</code></span>
                        <span>Subidos 7d: <code>${appsEscapeHtml(String((uploads.last7d || {}).total || 0))}</code></span>
                        ${legacy ? `<span>Último backup: <code>${appsEscapeHtml(sftpEtlFormatDateTime(legacy.backup?.lastBackupAt || ''))}</code></span>` : ''}
                        ${legacy ? `<span>Próximo backup: <code>${appsEscapeHtml(sftpEtlFormatDateTime(legacy.backup?.nextBackupAt || ''))}</code></span>` : ''}
                        ${legacy ? `<span>Resultado backup: <code>${appsEscapeHtml(String(legacy.backup?.result || 'N/A').toUpperCase())}</code></span>` : ''}
                        ${legacy ? `<span>Contenedor: <code>${appsEscapeHtml(legacy.container?.status || 'N/A')}</code></span>` : ''}
                    </div>
                </div>
                <div class="card sftp-etl-card">
                    <div class="card-header"><div class="card-title">Últimos archivos</div></div>
                    <table class="sftp-table">
                        <thead>
                            <tr><th>Archivo</th><th>Usuario</th><th>Hora</th><th>Tamaño</th></tr>
                        </thead>
                        <tbody>${recentHtml}</tbody>
                    </table>
                </div>
                <div class="card sftp-etl-card nas-browser-card">
                    <div class="card-header">
                        <div class="card-title">Explorador de archivos</div>
                    </div>
                    <div class="sftp-etl-actions nas-browser-actions">
                        <button class="control-btn btn-secondary" type="button" onclick="sftpEtlNavigateNasVolume('${safeVolumeNameJs}', '')">Raíz</button>
                        <button class="control-btn btn-secondary" id="nasVolumeBrowserUpButton" type="button" onclick="sftpEtlNavigateNasVolumeUp()">Atrás</button>
                        <button class="control-btn btn-primary" type="button" onclick="sftpEtlPickNasVolumeFile()">Subir archivo</button>
                        <button class="control-btn btn-secondary" type="button" onclick="sftpEtlReloadCurrentNasVolume()">Actualizar</button>
                    </div>
                    <div class="nas-folder-create">
                        <input id="nasVolumeCreateFolderInput" type="text" placeholder="Nueva carpeta">
                        <button class="control-btn btn-primary" type="button" onclick="sftpEtlCreateNasFolder()">Crear carpeta</button>
                    </div>
                    <input id="nasVolumeUploadInput" type="file" style="display:none" onchange="sftpEtlHandleNasVolumeUpload(event)">
                    <div class="nas-browser-path" id="nasVolumeBrowserPath">Ruta actual: <code>/</code></div>
                    <div class="nas-browser-breadcrumbs" id="nasVolumeBrowserCrumbs"></div>
                    <div id="nasVolumeBrowserBody">
                        <div class="card-description">Cargando contenido...</div>
                    </div>
                </div>
            </div>
        `;
        await sftpEtlNavigateNasVolume(volumeName, initialPath || '');
    } catch (error) {
        const body = document.getElementById('nasVolumeDetailsBody');
        if (body) {
            body.innerHTML = `<div class="card-description">${appsEscapeHtml(error.message || 'No se pudo cargar el detalle')}</div>`;
        }
        showNotification(error.message || 'No se pudo cargar el detalle del volumen', 'error');
    }
}

function closeNasVolumeDetailsModal(event) {
    if (event && event.target !== event.currentTarget) return;
    const modal = document.getElementById('nasVolumeDetailsModal');
    nasVolumeBrowserState = { volumeName: '', currentPath: '', parentPath: '' };
    if (modal) modal.remove();
}

async function sftpEtlCreateNasVolume() {
    const nameInput = document.getElementById('nasVolumeName');
    const sizeInput = document.getElementById('nasVolumeSize');
    const realSizeInput = document.getElementById('nasVolumeRealSize');
    const name = String(nameInput?.value || '').trim();
    const sizeGB = parseInt(sizeInput?.value || '0', 10) || 0;
    const realSizeGB = parseInt(realSizeInput?.value || '0', 10) || 0;
    if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,126}$/.test(name)) {
        showNotification('Nombre de volumen NAS inválido', 'warning');
        return;
    }
    if (!Number.isFinite(sizeGB) || sizeGB <= 0) {
        showNotification('Debe indicar un tamaño objetivo mayor a 0 GB', 'warning');
        return;
    }
    if (!Number.isFinite(realSizeGB) || realSizeGB <= 0) {
        showNotification('Debe indicar un tamaño real mayor a 0 GB', 'warning');
        return;
    }
    if (sizeGB > realSizeGB) {
        showNotification('El tamaño objetivo no puede ser mayor al tamaño real', 'warning');
        return;
    }
    if (sftpEtlBackupBusy) return;
    sftpEtlBackupBusy = true;
    try {
        const response = await fetch(`${API_BASE}/api/nas/volumes`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name, objectiveSizeGB: sizeGB, realSizeGB })
        });
        const data = await response.json();
        if (!data.success) {
            throw new Error(data.error || 'No se pudo crear el volumen NAS');
        }
        showNotification(`Volumen NAS ${name} creado`, 'success');
        if (nameInput) nameInput.value = '';
        if (sizeInput) sizeInput.value = '1500';
        if (realSizeInput) realSizeInput.value = '1500';
    } catch (error) {
        showNotification(error.message || 'Error creando volumen NAS', 'error');
    } finally {
        sftpEtlBackupBusy = false;
        await loadSftpEtlData();
    }
}

async function sftpEtlControlContainer(action) {
    const appId = sftpEtlContainerAppId();
    try {
        const response = await fetch(`${API_BASE}/api/apps/docker/control`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ appId, action })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudo controlar el contenedor');
        showNotification(`Contenedor ${action} ejecutado`, 'success');
        await loadSftpEtlData();
    } catch (error) {
        showNotification(error.message, 'error');
    }
}

async function sftpEtlOpenLogs() {
    const appId = sftpEtlContainerAppId();
    try {
        const response = await fetch(`${API_BASE}/api/apps/docker/logs`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ appId, tail: 120 })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudieron cargar logs');
        showAppsLogsModal('Logs - sftp-etl', data.logs || '');
    } catch (error) {
        showNotification(error.message, 'error');
    }
}

function showDomainsPanel() {
    if (!hasModuleAccess([DEMO_MODULES.DOMAINS])) {
        showNotification('No tienes acceso al módulo Dominios', 'warning');
        navigateToFirstAllowedPanel();
        return;
    }
    if (metricsUpdateInterval) {
        clearInterval(metricsUpdateInterval);
        metricsUpdateInterval = null;
    }
    if (openvpnUpdateInterval) {
        clearInterval(openvpnUpdateInterval);
        openvpnUpdateInterval = null;
    }
    setAppsBackupLayout(false);
    setAppsLayout(false);
    setWireGuardLayout(false);
    setNasLayout(false);
    document.querySelectorAll('.content-panel').forEach(panel => {
        panel.classList.add('hidden');
    });
    const panel = document.getElementById('domainsPanel');
    if (panel) {
        panel.classList.remove('hidden');
        loadDomainsData();
    }
}

async function fetchDomainsState() {
    const response = await fetch(`${API_BASE}/api/domains`);
    const data = await response.json();
    if (data.success) {
        domainsState = data.state || { domains: [] };
    }
}

function updateDomainsFilter(value) {
    domainsFilter = String(value || '');
    renderDomainsPanel();
}

function isExcludedDomain(domain) {
    return String(domain || '').toLowerCase().includes('.ddns.');
}

function getFilteredDomains() {
    const filter = domainsFilter.trim().toLowerCase();
    const domains = Array.isArray(domainsState.domains) ? domainsState.domains : [];
    const visible = domains.filter(entry => !isExcludedDomain(entry.domain));
    const filtered = filter
        ? visible.filter(entry => {
            const domain = String(entry.domain || '').toLowerCase();
            const routes = Array.isArray(entry.routes) ? entry.routes : [];
            const target = `${entry.targetHost || ''}:${entry.targetPort || ''}`.toLowerCase();
            const routeTargets = routes
                .map(route => `${route?.targetHost || ''}:${route?.targetPort || ''}`.toLowerCase())
                .join(' ');
            return domain.includes(filter) || target.includes(filter) || routeTargets.includes(filter);
        })
        : visible;
    return filtered.sort((a, b) => String(a.domain || '').localeCompare(String(b.domain || '')));
}

function renderDomainsPanel() {
    const content = document.getElementById('domainsContent');
    if (!content) return;
    const domains = getFilteredDomains();
    const cardsHtml = domains.length ? domains.map(entry => {
        const target = `${entry.targetHost}:${entry.targetPort}`;
        const pathLabel = entry.targetPath ? `Path: ${entry.targetPath}` : 'Sin path';
        const routes = Array.isArray(entry.routes) ? entry.routes : [];
        const routesLabel = routes.length ? `Rutas: ${routes.length}` : 'Sin rutas';
        const directivesLabel = entry.caddyDirectives ? 'Directivas Caddy' : 'Sin directivas';
        const statusIcon = renderStatusDot(entry.enabled ? 'ok' : 'off', 'status-dot-sm');
        const statusLabel = entry.enabled ? 'Activo' : 'Pausado';
        return `
            <div class="domains-card ${entry.enabled ? '' : 'is-disabled'}">
                <div class="domains-card-main">
                    <div class="domains-title">${appsEscapeHtml(entry.domain || '')}</div>
                    <div class="domains-meta">
                        <span class="domains-icon icon-tooltip" data-label="Destino: ${appsEscapeHtml(target)}">${renderIcon('target', 'icon-sm')}</span>
                        <span class="domains-icon icon-tooltip" data-label="${appsEscapeHtml(pathLabel)}">${renderIcon('route', 'icon-sm')}</span>
                        ${routes.length ? `<span class="domains-icon icon-tooltip" data-label="${appsEscapeHtml(routesLabel)}">${renderIcon('route-branch', 'icon-sm')}</span>` : ''}
                        ${entry.caddyDirectives ? `<span class="domains-icon icon-tooltip" data-label="${appsEscapeHtml(directivesLabel)}">${renderIcon('settings', 'icon-sm')}</span>` : ''}
                        <span class="domains-icon icon-tooltip" data-label="${statusLabel}">${statusIcon}</span>
                    </div>
                </div>
                <div class="domains-actions">
                    <button class="control-btn btn-secondary btn-small apps-backup-icon-btn icon-tooltip" type="button" data-label="Editar" title="Editar" aria-label="Editar" onclick="openDomainModal('${entry.id}')">${renderIcon('edit', 'icon-sm')}</button>
                    <button class="control-btn btn-danger btn-small apps-backup-icon-btn icon-tooltip" type="button" data-label="Eliminar" title="Eliminar" aria-label="Eliminar" onclick="deleteDomain('${entry.id}')">${renderIcon('trash', 'icon-sm')}</button>
                    <button class="control-btn btn-secondary btn-small apps-backup-icon-btn icon-tooltip" type="button" data-label="${entry.enabled ? 'Desactivar' : 'Activar'}" title="${entry.enabled ? 'Desactivar' : 'Activar'}" aria-label="${entry.enabled ? 'Desactivar' : 'Activar'}" onclick="toggleDomainEnabled('${entry.id}')">${entry.enabled ? renderIcon('pause', 'icon-sm') : renderIcon('play', 'icon-sm')}</button>
                </div>
            </div>
        `;
    }).join('') : '<div class="card-description">Sin dominios configurados</div>';

    content.innerHTML = `
        <div class="domains-toolbar">
            <input type="text" placeholder="Buscar..." value="${appsEscapeHtml(domainsFilter)}" oninput="updateDomainsFilter(this.value)">
            <button class="control-btn btn-primary apps-backup-icon-btn icon-tooltip" type="button" data-label="Nuevo dominio" title="Nuevo dominio" aria-label="Nuevo dominio" onclick="openDomainModal()">${renderIcon('plus', 'icon-sm')}</button>
            <button class="control-btn btn-secondary apps-backup-icon-btn icon-tooltip" type="button" data-label="Aplicar cambios" title="Aplicar cambios" aria-label="Aplicar cambios" onclick="applyDomains()">${renderIcon('refresh', 'icon-sm')}</button>
        </div>
        <div class="domains-grid">
            ${cardsHtml}
        </div>
    `;
}

function renderDomainRoutes(routes = []) {
    const container = document.getElementById('domainRoutesList');
    if (!container) return;
    container.innerHTML = '';
    const safeRoutes = Array.isArray(routes)
        ? routes.filter(route => route && (route.path || route.targetHost || route.targetPort))
        : [];
    if (!safeRoutes.length) {
        container.innerHTML = '<div class="domains-routes-empty">Sin rutas adicionales</div>';
        return;
    }
    safeRoutes.forEach(route => addDomainRouteRow(route));
}

function addDomainRouteRow(route = {}) {
    const container = document.getElementById('domainRoutesList');
    if (!container) return;
    const placeholder = container.querySelector('.domains-routes-empty');
    if (placeholder) {
        placeholder.remove();
    }
    const rowHtml = `
        <div class="domain-route-row">
            <input type="text" data-field="path" placeholder="/api/*" value="${appsEscapeHtml(route.path || '')}">
            <input type="text" data-field="host" placeholder="10.0.0.10" value="${appsEscapeHtml(route.targetHost || '')}">
            <input type="number" data-field="port" placeholder="3000" value="${appsEscapeHtml(route.targetPort || '')}">
            <button class="control-btn btn-danger btn-small apps-backup-icon-btn" type="button" onclick="removeDomainRouteRow(this)">${renderIcon('trash', 'icon-sm')}</button>
        </div>
    `;
    container.insertAdjacentHTML('beforeend', rowHtml);
}

function removeDomainRouteRow(button) {
    const row = button?.closest('.domain-route-row');
    if (row) {
        row.remove();
    }
    const container = document.getElementById('domainRoutesList');
    if (container && !container.querySelector('.domain-route-row')) {
        container.innerHTML = '<div class="domains-routes-empty">Sin rutas adicionales</div>';
    }
}

function getDomainRoutesFromForm() {
    const rows = Array.from(document.querySelectorAll('.domain-route-row'));
    const routes = [];
    rows.forEach(row => {
        const path = row.querySelector('[data-field="path"]')?.value.trim() || '';
        const host = row.querySelector('[data-field="host"]')?.value.trim() || '';
        const port = row.querySelector('[data-field="port"]')?.value.trim() || '';
        const hasAny = path || host || port;
        if (!hasAny) return;
        routes.push({ path, targetHost: host, targetPort: port });
    });
    return routes;
}

function openDomainModal(domainId = '') {
    const modalId = 'domainModal';
    let modal = document.getElementById(modalId);
    if (!modal) {
        const modalHtml = `
            <div class="modal-overlay" id="${modalId}" onclick="closeDomainModal(event)">
                <div class="modal-content modal-large" onclick="event.stopPropagation()">
                    <div class="modal-header">
                        <h3 id="domainModalTitle">Dominio</h3>
                        <button class="modal-close" onclick="closeDomainModal()">&times;</button>
                    </div>
                    <div class="modal-body">
                        <form id="domainForm" onsubmit="saveDomain(event)">
                            <input type="hidden" id="domainId">
                            <div class="domains-form">
                                <label>Dominio
                                    <input type="text" id="domainName" placeholder="midominio.com">
                                </label>
                                <label>Host destino
                                    <input type="text" id="domainTargetHost" placeholder="10.0.0.10">
                                </label>
                                <label>Puerto destino
                                    <input type="number" id="domainTargetPort" placeholder="80">
                                </label>
                                <label>Path destino (opcional)
                                    <input type="text" id="domainTargetPath" placeholder="/api">
                                </label>
                                <div class="domains-advanced">
                                    <div class="domains-advanced-header">
                                        <span>Rutas adicionales (opcional)</span>
                                        <button class="control-btn btn-secondary btn-small apps-backup-icon-btn" type="button" onclick="addDomainRouteRow()">${renderIcon('plus', 'icon-sm')} Ruta</button>
                                    </div>
                                    <div class="domains-route-head">
                                        <span>Ruta</span>
                                        <span>Host</span>
                                        <span>Puerto</span>
                                        <span></span>
                                    </div>
                                    <div id="domainRoutesList" class="domains-routes-list"></div>
                                    <div class="domains-help">Ejemplo: /api/* → 10.90.0.190:3000</div>
                                </div>
                                <label>Directivas Caddy (opcional)
                                    <textarea id="domainCaddyDirectives" rows="3" placeholder="encode gzip zstd&#10;log"></textarea>
                                </label>
                                <label class="domains-checkbox">
                                    <input type="checkbox" id="domainEnabled">
                                    <span>Activo</span>
                                </label>
                                <label>Notas
                                    <textarea id="domainNotes" rows="3" placeholder="Notas internas"></textarea>
                                </label>
                            </div>
                            <div class="form-actions">
                                <button class="control-btn btn-primary" type="submit">Guardar</button>
                                <button class="control-btn btn-secondary" type="button" onclick="closeDomainModal()">Cancelar</button>
                            </div>
                        </form>
                    </div>
                </div>
            </div>
        `;
        document.body.insertAdjacentHTML('beforeend', modalHtml);
        modal = document.getElementById(modalId);
    }
    const entry = domainId ? (domainsState.domains || []).find(item => item.id === domainId) : null;
    document.getElementById('domainId').value = entry?.id || '';
    document.getElementById('domainName').value = entry?.domain || '';
    document.getElementById('domainTargetHost').value = entry?.targetHost || '';
    document.getElementById('domainTargetPort').value = entry?.targetPort || '';
    document.getElementById('domainTargetPath').value = entry?.targetPath || '';
    document.getElementById('domainCaddyDirectives').value = entry?.caddyDirectives || '';
    document.getElementById('domainEnabled').checked = entry ? !!entry.enabled : true;
    document.getElementById('domainNotes').value = entry?.notes || '';
    renderDomainRoutes(entry?.routes || []);
    const title = document.getElementById('domainModalTitle');
    if (title) {
        title.textContent = entry ? `Editar ${entry.domain}` : 'Nuevo dominio';
    }
    modal.classList.add('active');
}

function closeDomainModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('domainModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

async function saveDomainRequest(payload, options = {}) {
    const response = await fetch(`${API_BASE}/api/domains`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
    });
    const data = await response.json();
    if (!data.success) throw new Error(data.error || 'No se pudo guardar');
    domainsState = data.state || domainsState;
    renderDomainsPanel();
    if (options.closeModal) {
        closeDomainModal();
    }
    return data;
}

async function deleteDomainRequest(domainId, options = {}) {
    if (!options.skipConfirm && !confirm('¿Eliminar este dominio?')) {
        return null;
    }
    const response = await fetch(`${API_BASE}/api/domains/delete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: domainId })
    });
    const data = await response.json();
    if (!data.success) throw new Error(data.error || 'No se pudo eliminar');
    domainsState = data.state || domainsState;
    renderDomainsPanel();
    return data;
}

async function toggleDomainEnabledRequest(domainId, enabledOverride) {
    const entry = (domainsState.domains || []).find(item => item.id === domainId);
    if (!entry) return null;
    const nextEnabled = typeof enabledOverride === 'boolean' ? enabledOverride : !entry.enabled;
    const response = await fetch(`${API_BASE}/api/domains`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...entry, enabled: nextEnabled })
    });
    const data = await response.json();
    if (!data.success) throw new Error(data.error || 'No se pudo actualizar');
    domainsState = data.state || domainsState;
    renderDomainsPanel();
    return data;
}

async function applyDomainsRequest() {
    const response = await fetch(`${API_BASE}/api/domains/apply`, {
        method: 'POST'
    });
    const data = await response.json();
    if (!data.success) throw new Error(data.error || 'Error aplicando cambios');
    return data;
}

async function executeApprovedDomainChange(request) {
    const context = request?.context || {};
    const action = context.action || '';
    if (action === 'create' || action === 'edit') {
        const payload = context.payload;
        if (!payload) {
            throw new Error('Payload de dominio incompleto');
        }
        await saveDomainRequest(payload, { closeModal: false });
        showNotification('Dominio guardado', 'success');
        return;
    }
    if (action === 'delete') {
        if (!context.domainId) throw new Error('Dominio inválido');
        await deleteDomainRequest(context.domainId, { skipConfirm: true });
        showNotification('Dominio eliminado', 'success');
        return;
    }
    if (action === 'toggle') {
        if (!context.domainId) throw new Error('Dominio inválido');
        await toggleDomainEnabledRequest(context.domainId, context.enabled);
        return;
    }
    if (action === 'apply') {
        await applyDomainsRequest();
        showNotification('Cambios aplicados', 'success');
    }
}

async function saveDomain(event) {
    event.preventDefault();
    const payload = {
        id: document.getElementById('domainId').value.trim(),
        domain: document.getElementById('domainName').value.trim(),
        targetHost: document.getElementById('domainTargetHost').value.trim(),
        targetPort: document.getElementById('domainTargetPort').value.trim(),
        targetPath: document.getElementById('domainTargetPath').value.trim(),
        routes: getDomainRoutesFromForm(),
        caddyDirectives: document.getElementById('domainCaddyDirectives').value.trim(),
        enabled: document.getElementById('domainEnabled').checked,
        notes: document.getElementById('domainNotes').value.trim()
    };
    if (!isAdminRole()) {
        requestApproval('domain_change', {
            action: payload.id ? 'edit' : 'create',
            domain: payload.domain,
            domainId: payload.id,
            payload
        });
        closeDomainModal();
        return;
    }
    try {
        await saveDomainRequest(payload, { closeModal: true });
        showNotification('Dominio guardado', 'success');
    } catch (error) {
        showNotification(error.message, 'error');
    }
}

async function deleteDomain(domainId) {
    if (!isAdminRole()) {
        const entry = (domainsState.domains || []).find(item => item.id === domainId);
        requestApproval('domain_change', {
            action: 'delete',
            domainId,
            domain: entry?.domain || ''
        });
        return;
    }
    try {
        await deleteDomainRequest(domainId);
        showNotification('Dominio eliminado', 'success');
    } catch (error) {
        showNotification(error.message, 'error');
    }
}

async function toggleDomainEnabled(domainId) {
    if (!isAdminRole()) {
        const entry = (domainsState.domains || []).find(item => item.id === domainId);
        requestApproval('domain_change', {
            action: 'toggle',
            domainId,
            domain: entry?.domain || '',
            enabled: entry ? !entry.enabled : undefined
        });
        return;
    }
    try {
        await toggleDomainEnabledRequest(domainId);
    } catch (error) {
        showNotification(error.message, 'error');
    }
}

async function applyDomains() {
    if (!isAdminRole()) {
        requestApproval('domain_change', { action: 'apply' });
        return;
    }
    try {
        await applyDomainsRequest();
        showNotification('Cambios aplicados', 'success');
    } catch (error) {
        showNotification(error.message, 'error');
    }
}

async function loadDomainsData() {
    try {
        showLoadingOverlay('Cargando dominios...');
        await fetchDomainsState();
        renderDomainsPanel();
    } catch (error) {
        const content = document.getElementById('domainsContent');
        if (content) {
            content.innerHTML = `<div class="card-description" style="color: var(--error-color);">Error cargando dominios: ${error.message}</div>`;
        }
    } finally {
        hideLoadingOverlay();
    }
}

async function fetchAppsBackupState() {
    const response = await fetch(`${API_BASE}/api/apps-backup/state`);
    const data = await response.json();
    if (data.success) {
        appsBackupState = data.state || { apps: {}, deployments: {}, history: [] };
    }
}

function appsBackupNormalizeRepoUrl(value) {
    const raw = String(value || '').trim();
    if (!raw) return '';
    if (raw.startsWith('git@')) {
        const match = raw.match(/^git@([^:]+):(.+?)(\.git)?$/);
        if (!match) return raw;
        return `https://${match[1]}/${match[2]}`;
    }
    return raw.replace(/\.git$/, '');
}

function appsBackupNormalizeRepoKey(value) {
    const raw = String(value || '').trim();
    if (!raw) return '';
    let normalized = raw;
    if (normalized.startsWith('git@')) {
        const match = normalized.match(/^git@([^:]+):(.+?)(\.git)?$/);
        if (match) {
            normalized = `${match[1]}/${match[2]}`;
        }
    }
    normalized = normalized.replace(/^https?:\/\//, '');
    normalized = normalized.replace(/\.git$/, '');
    return normalized.toLowerCase();
}

function appsBackupRepoNameFromUrl(repoUrl) {
    const normalized = appsBackupNormalizeRepoUrl(repoUrl);
    if (!normalized) return '';
    const parts = normalized.split('/').filter(Boolean);
    return (parts[parts.length - 1] || '').toLowerCase();
}

function appsBackupGetDemoAlertCounts(app) {
    const tags = Array.isArray(app?.tags) ? app.tags : [];
    const isSample = tags.includes('sample') || String(app?.id || '').startsWith('sample-');
    if (!isSample) {
        return { danger: 0, warning: 0 };
    }
    const seed = String(app?.id || app?.name || '')
        .split('')
        .reduce((sum, ch) => sum + ch.charCodeAt(0), 0);
    const danger = seed % 7 === 0 ? 1 : 0;
    const warning = seed % 3 === 0 ? 1 : 0;
    return { danger, warning };
}

function appsBackupComputeDiagnostics(app, deployments, detected) {
    const deploymentKeys = Object.keys(deployments || {});
    const hasDeployments = deploymentKeys.length > 0;
    const hasContainers = detected.length > 0;
    const associatedVmNames = new Set([
        ...deploymentKeys,
        ...detected.map(entry => entry.hostId || entry.host || '')
    ].filter(Boolean));
    let dangerCount = 0;
    let warningCount = 0;
    associatedVmNames.forEach(vmName => {
        const alerts = vmAlerts[vmName] || [];
        dangerCount += alerts.filter(alert => alert.type === 'danger').length;
        warningCount += alerts.filter(alert => alert.type === 'warning').length;
    });
    const demo = appsBackupGetDemoAlertCounts(app);
    if (demo.danger) dangerCount += demo.danger;
    if (demo.warning) warningCount += demo.warning;
    let priority = 0;
    if (dangerCount > 0) {
        priority = 3;
    } else if (warningCount > 0 || !hasContainers || !hasDeployments) {
        priority = 2;
    }
    return {
        priority,
        hasContainers,
        hasDeployments,
        dangerCount,
        warningCount,
        demoDangerCount: demo.danger,
        demoWarningCount: demo.warning,
        deploymentCount: deploymentKeys.length,
        containerCount: detected.length
    };
}

function appsBackupFindAppIdByRepoUrl(repoUrl) {
    const target = appsBackupNormalizeRepoKey(repoUrl);
    if (!target) return '';
    const apps = Object.values(appsState.apps || {});
    const match = apps.find(app => appsBackupNormalizeRepoKey(app.repoUrl) === target);
    return match?.id || '';
}

function appsBackupGetDeployUiState(appId) {
    if (!appsBackupDeployUiState[appId]) {
        appsBackupDeployUiState[appId] = {
            selectedVm: 'random',
            selectedTarget: '',
            selectedRef: '',
            loadingRefs: false,
            busyAction: '',
            refsError: '',
            refsLoadedAt: '',
            deployErrorCode: '',
            deployErrorHint: ''
        };
    }
    return appsBackupDeployUiState[appId];
}

function appsBackupSetDeployUiState(appId, patch = {}, rerender = false) {
    const current = appsBackupGetDeployUiState(appId);
    appsBackupDeployUiState[appId] = { ...current, ...patch };
    if (rerender) {
        const modal = document.getElementById('appsBackupDeployModal');
        if (modal && modal.classList.contains('active') && modal.dataset.appId === appId) {
            appsBackupRenderDeployModal(appId);
        }
    }
}

function appsBackupBuildDeployTargets(app) {
    const detected = appsBackupGetDetectedContainers(app);
    const targets = detected
        .filter(entry => /^std-/i.test(String(entry?.container || '').trim()))
        .map(entry => {
        const container = String(entry?.container || '').trim();
        const ports = appsBackupExtractPublishedPorts(entry?.ports || '');
        const port = ports.length ? ports[0] : '';
        const isDev = /-dev$/i.test(container);
        const profile = isDev ? 'dev' : 'prod';
        const modeLabel = `runtime/${profile}`;
        const hostLabel = entry?.hostId || entry?.host || '';
        const extra = [hostLabel, port ? `:${port}` : '', modeLabel].filter(Boolean).join(' · ');
        return {
            value: container || `${modeLabel}-${port || 'na'}`,
            container,
            port,
            profile,
            label: container ? `${container}${extra ? ` (${extra})` : ''}` : `Objetivo (${modeLabel})`
        };
        });
    if (!targets.length) {
        targets.push({
            value: '__runtime-prod',
            container: '',
            port: '',
            profile: 'prod',
            label: 'Runtime estándar (prod)'
        });
        targets.push({
            value: '__runtime-dev',
            container: '',
            port: '',
            profile: 'dev',
            label: 'Runtime estándar (dev)'
        });
    }
    return targets;
}

function appsBackupResolveSelectedDeployTarget(app, selectedValue = '') {
    const targets = appsBackupBuildDeployTargets(app);
    const selected = targets.find(item => item.value === selectedValue);
    if (selected) return selected;
    return targets.find(item => item.container && /^std-.*-prod$/i.test(item.container))
        || targets.find(item => item.container && /^std-.*-dev$/i.test(item.container))
        || targets[0];
}

function appsBackupGetDeployErrorHint(code, fallbackMessage = '') {
    const cleanCode = String(code || '').trim().toLowerCase();
    if (cleanCode === 'workdir_ambiguous') {
        return 'Se detectaron múltiples package.json. Define type/workdir en apps-runtime.json para ese repo (sin Dockerfile en el repo).';
    }
    if (cleanCode === 'runtime_not_resolved') {
        return 'No se pudo autodetectar node/python/static. Registra type (y workdir si aplica) en apps-runtime.json.';
    }
    if (cleanCode === 'port_allocation_failed') {
        return 'No hay puertos libres en el rango de reintento. Libera puertos o ajusta el puerto base.';
    }
    return fallbackMessage ? String(fallbackMessage) : 'No se pudo completar el deploy.';
}

function appsBackupParseContainerStatus(status) {
    const raw = String(status || '');
    const isRunning = /\bUp\b/i.test(raw);
    const isExited = /\bExited\b/i.test(raw);
    const isRestarting = /\bRestarting\b/i.test(raw);
    return { isRunning, isExited, isRestarting };
}

function appsBackupExtractPublishedPorts(portsText) {
    const text = String(portsText || '');
    if (!text) return [];
    const matches = text.match(/(\d{1,5})->\d{1,5}\/tcp/g) || [];
    const ports = matches
        .map(item => parseInt(item.split('->')[0], 10))
        .filter(port => Number.isInteger(port) && port > 0 && port <= 65535);
    return Array.from(new Set(ports));
}

function appsBackupBuildContainerTestUrls(entry) {
    const ports = appsBackupExtractPublishedPorts(entry?.ports || '');
    if (!ports.length) return { direct: [], proxy: [], proxyUnavailableReason: '' };
    const host = String(entry?.host || '').trim();
    const currentHost = String(window.location.hostname || '').trim();
    const hostCandidates = host
        ? [host]
        : (currentHost ? [currentHost] : []);
    const direct = [];
    hostCandidates.forEach(targetHost => {
        ports.forEach(port => {
            direct.push(`http://${targetHost}:${port}`);
        });
    });
    const proxyCfg = APPS_BACKUP_PROXY_DEFAULT;
    const proxyHost = String(proxyCfg.host || '').trim();
    const proxyScheme = proxyCfg.scheme === 'https' ? 'https' : 'http';
    const allowedProxyPorts = Array.isArray(proxyCfg.allowedPorts)
        ? proxyCfg.allowedPorts.map(value => parseInt(value, 10)).filter(port => Number.isInteger(port) && port > 0 && port <= 65535)
        : [];
    const proxy = [];
    if (proxyHost) {
        ports.forEach(port => {
            if (allowedProxyPorts.length && !allowedProxyPorts.includes(port)) {
                return;
            }
            const targetPort = proxyCfg.portMode === 'fixed'
                ? parseInt(String(proxyCfg.fixedPort || '').trim(), 10)
                : port;
            if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
                return;
            }
            proxy.push(`${proxyScheme}://${proxyHost}:${targetPort}`);
        });
    }
    return {
        direct: Array.from(new Set(direct)),
        proxy: Array.from(new Set(proxy)),
        proxyUnavailableReason: (proxyHost && !proxy.length && allowedProxyPorts.length)
            ? `Proxy externo disponible solo para puerto ${allowedProxyPorts.join(', ')}`
            : ''
    };
}

function appsBackupUpdateFilter(value) {
    appsBackupFilter = String(value || '');
    renderAppsBackupPanel();
}

function appsBackupGetAppsList() {
    const apps = Object.values(appsBackupState.apps || {});
    const filter = appsBackupFilter.trim().toLowerCase();
    const filtered = filter
        ? apps.filter(app => {
            const name = String(app.name || '').toLowerCase();
            const repo = String(app.repoUrl || '').toLowerCase();
            const tags = Array.isArray(app.tags) ? app.tags.join(' ').toLowerCase() : '';
            return name.includes(filter) || repo.includes(filter) || tags.includes(filter);
        })
        : apps;
    return filtered.sort((a, b) => String(a.name || '').localeCompare(String(b.name || '')));
}

function findKvmByVmName(vmName) {
    const vmsByKvm = appData.vms || {};
    for (const [kvmId, vms] of Object.entries(vmsByKvm)) {
        if ((vms || []).some(vm => (vm.name || vm.id) === vmName)) {
            return kvmId;
        }
    }
    return null;
}

function appsBackupOpenDevOps(vmName) {
    const kvmId = findKvmByVmName(vmName);
    if (!kvmId) {
        showNotification('VM no encontrada', 'warning');
        return;
    }
    currentKVM = kvmId;
    showDevOpsModal(vmName);
}

function appsBackupOpenDevAccess(appId) {
    const backupApp = appId ? appsBackupState.apps?.[appId] : null;
    if (!backupApp) {
        showNotification('App respaldo no encontrada', 'error');
        return;
    }
    const repoUrl = String(backupApp.repoUrl || '').trim();
    if (!repoUrl) {
        showNotification('Repo no disponible para acceso VS Code', 'warning');
        return;
    }
    const mode = isAdminRole() ? 'admin' : 'viewer';
    fetch(`${API_BASE}/api/apps-backup/ensure-app`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ backupAppId: appId })
    })
        .then(response => response.json())
        .then(data => {
            if (!data.success) {
                throw new Error(data.error || 'No se pudo preparar el acceso');
            }
            const virtualAppId = data.appId || data.app?.id;
            if (!virtualAppId) {
                throw new Error('App virtual no disponible');
            }
            if (data.app) {
                if (!appsState.apps) appsState.apps = {};
                appsState.apps[virtualAppId] = { ...(appsState.apps[virtualAppId] || {}), ...data.app };
            }
            showAppsDevAccessModal(virtualAppId, { mode });
        })
        .catch(error => {
            showNotification(error.message || 'Error preparando acceso', 'error');
        });
}

function appsBackupToggleMenu(appId) {
    const isOpen = !!appsBackupMenuOpen[appId];
    appsBackupMenuOpen = {};
    if (!isOpen) {
        appsBackupMenuOpen[appId] = true;
    }
    renderAppsBackupPanel();
}

function appsBackupCloseMenu() {
    if (Object.keys(appsBackupMenuOpen).length === 0) {
        return;
    }
    appsBackupMenuOpen = {};
    renderAppsBackupPanel();
}

function appsBackupMenuAction(action, appId) {
    appsBackupMenuOpen = {};
    renderAppsBackupPanel();
    if (action === 'deploy') {
        appsBackupOpenDeployModal(appId);
        return;
    }
    if (action === 'dev') {
        appsBackupOpenDevAccess(appId);
        return;
    }
    if (action === 'edit') {
        showAppsBackupAppModal(appId);
        return;
    }
    if (action === 'delete') {
        appsBackupDeleteApp(appId);
    }
}

function appsBackupOpenVmInfo(vmName) {
    const kvmId = findKvmByVmName(vmName);
    if (!kvmId) {
        showNotification('VM no encontrada', 'warning');
        return;
    }
    currentKVM = kvmId;
    showVMInfoControlModal(vmName);
}

function appsBackupRenderEnvButton(appId, vmName, value, current, label, iconName, extraClass = '') {
    const isActive = value === current || (!value && !current);
    const classes = ['apps-backup-env-btn', extraClass, isActive ? 'is-active' : ''].filter(Boolean).join(' ');
    return `
        <button class="${classes} icon-tooltip" type="button" data-label="${appsEscapeHtml(label)}" title="${appsEscapeHtml(label)}"
            aria-label="${appsEscapeHtml(label)}" onclick="appsBackupSetDeployment('${appId}', '${vmName}', '${value || ''}')">
            ${renderIcon(iconName, 'icon-sm')}
        </button>
    `;
}

function appsBackupBuildDeployRows(appId, deployments, machines) {
    const deploymentKeys = Object.keys(deployments || {});
    const machineNames = new Set([
        ...machines.map(item => item.name),
        ...deploymentKeys
    ].filter(Boolean));
    if (!machineNames.size) {
        return '<div class="card-description">No hay máquinas disponibles</div>';
    }
    return Array.from(machineNames).map(name => {
        const machine = machines.find(item => item.name === name) || { name };
        const vmName = machine.name;
        const safeVmName = String(vmName || '').replace(/'/g, "\\'");
        const env = deployments[vmName]?.env || '';
        const canManage = !!findKvmByVmName(vmName);
        const envButtons = `
            <div class="apps-backup-env">
                ${appsBackupRenderEnvButton(appId, safeVmName, '', env, 'No desplegado', 'ban', 'is-none')}
                ${appsBackupRenderEnvButton(appId, safeVmName, 'test', env, 'Test', 'rocket', 'is-test')}
                ${appsBackupRenderEnvButton(appId, safeVmName, 'prod', env, 'Prod', 'star', 'is-prod')}
            </div>
        `;
        const actions = `
            <div class="apps-backup-deploy-actions">
                <button class="control-btn btn-secondary btn-small apps-backup-icon-btn icon-tooltip" type="button"
                    data-label="Info VM" title="Info VM" aria-label="Info VM" ${canManage ? '' : 'disabled'}
                    onclick="appsBackupOpenVmInfo('${safeVmName}')">${renderIcon('info', 'icon-sm')}</button>
                <button class="control-btn btn-secondary btn-small apps-backup-icon-btn icon-tooltip" type="button"
                    data-label="Gestionar VM" title="Gestionar VM" aria-label="Gestionar VM" ${canManage ? '' : 'disabled'}
                    onclick="appsBackupOpenDevOps('${safeVmName}')">${renderIcon('monitor', 'icon-sm')}</button>
            </div>
        `;
        return `
            <div class="apps-backup-deploy-row">
                <div class="apps-backup-deploy-vm">
                    ${appsEscapeHtml(vmName)}
                    ${machine.host ? `<span class="apps-backup-deploy-host">${appsEscapeHtml(machine.host)}</span>` : ''}
                </div>
                ${envButtons}
                ${actions}
            </div>
        `;
    }).join('');
}

function appsBackupBuildDeployControls(app) {
    if (!app) return '';
    const uiState = appsBackupGetDeployUiState(app.id);
    const deploySourceId = appsBackupFindAppIdByRepoUrl(app.repoUrl);
    const repoUrl = appsBackupNormalizeRepoUrl(app.repoUrl);
    const deployNote = deploySourceId
        ? ''
        : '<div class="card-description">Sin app vinculada, se usa deploy por repo directo.</div>';
    if (!(deploySourceId || repoUrl)) {
        return `
            <div class="apps-backup-deploy-test">
                <div class="card-description">No hay repo disponible para desplegar.</div>
            </div>
        `;
    }

    const vmChoices = Array.from(new Set(['random', ...(appsState.testPool || [])]));
    if (uiState.selectedVm && !vmChoices.includes(uiState.selectedVm)) {
        vmChoices.push(uiState.selectedVm);
    }
    const vmOptions = vmChoices
        .map(vm => `<option value="${vm}" ${vm === uiState.selectedVm ? 'selected' : ''}>${vm === 'random' ? 'Random (pool)' : vm}</option>`)
        .join('');

    const refsState = appsBackupRepoRefsCache[app.id] || {};
    const branches = Array.isArray(refsState.branches) ? refsState.branches : [];
    const tags = Array.isArray(refsState.tags) ? refsState.tags : [];
    const commits = Array.isArray(refsState.commits) ? refsState.commits : [];
    const currentRef = refsState?.current?.branch && refsState.current.branch !== 'HEAD'
        ? refsState.current.branch
        : (refsState?.current?.sha || '');
    const refOptions = [
        '<option value="">Rama actual del repo</option>',
        ...branches.map(item => `<option value="${appsEscapeHtml(item.name)}" ${uiState.selectedRef === item.name ? 'selected' : ''}>branch: ${appsEscapeHtml(item.name)} (${appsEscapeHtml(item.sha || '')})</option>`),
        ...tags.map(item => `<option value="${appsEscapeHtml(item.name)}" ${uiState.selectedRef === item.name ? 'selected' : ''}>tag: ${appsEscapeHtml(item.name)} (${appsEscapeHtml(item.sha || '')})</option>`),
        ...commits.slice(0, 20).map(item => `<option value="${appsEscapeHtml(item.sha)}" ${uiState.selectedRef === item.sha ? 'selected' : ''}>commit: ${appsEscapeHtml(item.sha)} (${appsEscapeHtml(item.subject || '')})</option>`)
    ].join('');
    const hasRefs = branches.length > 0 || tags.length > 0 || commits.length > 0;
    const refsStatus = uiState.loadingRefs
        ? 'Cargando refs...'
        : (uiState.refsError
            ? `Error refs: ${uiState.refsError}`
            : (hasRefs ? `Refs listas${currentRef ? ` · actual: ${currentRef}` : ''}` : 'Sin refs detectadas aún'));
    const canMutate = isAdminRole() && !uiState.loadingRefs && !uiState.busyAction;
    const canRollback = canMutate && !!uiState.selectedRef;
    const canDeploy = canMutate;
    const detectedContainers = appsBackupGetDetectedContainers(app);
    const containerCount = detectedContainers.length;
    const deployTargets = appsBackupBuildDeployTargets(app);
    const activeTarget = appsBackupResolveSelectedDeployTarget(app, uiState.selectedTarget || '');
    const targetOptions = deployTargets
        .map(item => `<option value="${appsEscapeHtml(item.value)}" ${item.value === activeTarget.value ? 'selected' : ''}>${appsEscapeHtml(item.label)}</option>`)
        .join('');
    const commitsHtml = commits.length
        ? commits.slice(0, 12).map(item => `
            <button class="control-btn btn-secondary btn-small" type="button"
                onclick="appsBackupQuickRollback('${app.id}', '${appsEscapeHtml(item.sha)}')"
                title="${appsEscapeHtml(item.subject || '')}" ${canMutate ? '' : 'disabled'}>
                ${appsEscapeHtml(item.sha)} · ${appsEscapeHtml(item.subject || '')}
            </button>
        `).join('')
        : '<span class="card-description">Sin commits recientes.</span>';

    return `
        <div class="apps-backup-deploy-test">
            <div class="apps-backup-deploy-status-row">
                <span class="apps-backup-status-chip">${appsEscapeHtml(refsStatus)}</span>
                <span class="apps-backup-status-chip">Contenedores detectados: ${containerCount}</span>
            </div>
            <div class="card-description">
                Este deploy usa contenedores estándar. El repo no necesita Dockerfile/compose.
            </div>
            <div class="card-description">
                Se mostrarán ambos enlaces: <strong>Directo</strong> (host real) y <strong>Proxy</strong> (enrutado por ${appsEscapeHtml(APPS_BACKUP_PROXY_DEFAULT.host)}). El proxy externo está habilitado solo para puerto 3000.
            </div>
            <div class="apps-backup-deploy-test-row">
                <select id="apps-backup-deploy-${app.id}" onchange="appsBackupOnVmSelectionChange('${app.id}', '${appsEscapeHtml(repoUrl)}')">
                    ${vmOptions}
                </select>
                <select id="apps-backup-target-${app.id}" onchange="appsBackupOnTargetSelectionChange('${app.id}')">
                    ${targetOptions}
                </select>
                <select id="apps-backup-ref-${app.id}" onchange="appsBackupOnRefSelectionChange('${app.id}')">
                    ${refOptions}
                </select>
                <button class="control-btn btn-secondary btn-small" type="button"
                    onclick="appsBackupLoadRepoRefs('${app.id}', '${appsEscapeHtml(repoUrl)}')" ${uiState.loadingRefs ? 'disabled' : ''}>
                    ${uiState.loadingRefs ? 'Actualizando...' : 'Actualizar refs'}
                </button>
                <button class="control-btn btn-primary btn-small" type="button"
                    onclick="appsBackupDeployTest('${app.id}', '${deploySourceId}', '${appsEscapeHtml(repoUrl)}')" ${canDeploy ? '' : 'disabled'}>
                    ${uiState.busyAction === 'deploy' ? 'Desplegando...' : 'Deploy'}
                </button>
                <button class="control-btn btn-warning btn-small" type="button"
                    onclick="appsBackupRollbackSelected('${app.id}', '${appsEscapeHtml(repoUrl)}')" ${canRollback ? '' : 'disabled'}>
                    ${uiState.busyAction === 'rollback' ? 'Aplicando...' : 'Rollback'}
                </button>
            </div>
            <div class="card-description">
                Objetivo seleccionado: <strong>${appsEscapeHtml(activeTarget.container || activeTarget.label)}</strong> (perfil ${appsEscapeHtml(activeTarget.profile)}).
            </div>
            ${uiState.deployErrorHint ? `<div class="card-description" style="color: var(--warning-color);">${appsEscapeHtml(uiState.deployErrorHint)}</div>` : ''}
            <div class="apps-backup-commit-list">${commitsHtml}</div>
            ${deployNote}
        </div>
    `;
}

function appsBackupGetDetectedContainers(app) {
    const appKey = appsBackupNormalizeRepoKey(app?.repoUrl || '');
    const repoName = appsBackupRepoNameFromUrl(app?.repoUrl || '');
    const matches = (appsBackupContainers || []).filter(entry => {
        const entryKey = appsBackupNormalizeRepoKey(entry.repoUrl || '');
        const containerName = String(entry.container || '').toLowerCase();
        const byRepoUrl = appKey && entryKey && appKey === entryKey;
        const byContainerName = repoName && containerName.includes(repoName);
        return byRepoUrl || byContainerName;
    });
    return matches.sort((a, b) => {
        const aName = String(a.container || '').toLowerCase();
        const bName = String(b.container || '').toLowerCase();
        const aStd = aName.startsWith('std-') ? 1 : 0;
        const bStd = bName.startsWith('std-') ? 1 : 0;
        if (aStd !== bStd) return bStd - aStd;
        const aUp = /\bUp\b/i.test(String(a.status || '')) ? 1 : 0;
        const bUp = /\bUp\b/i.test(String(b.status || '')) ? 1 : 0;
        if (aUp !== bUp) return bUp - aUp;
        return aName.localeCompare(bName);
    });
}

function appsBackupBuildContainersPanel(app) {
    const containers = appsBackupGetDetectedContainers(app);
    const uiState = appsBackupGetDeployUiState(app.id);
    if (!containers.length) {
        return '<div class="card-description">No hay contenedores detectados para este repo.</div>';
    }
    const canMutate = isAdminRole() && !uiState.busyAction;
    const rows = containers.map(item => {
        const status = appsBackupParseContainerStatus(item.status);
        const testUrls = appsBackupBuildContainerTestUrls(item);
        const directUrls = Array.isArray(testUrls.direct) ? testUrls.direct : [];
        const proxyUrls = Array.isArray(testUrls.proxy) ? testUrls.proxy : [];
        const proxyUnavailableReason = String(testUrls.proxyUnavailableReason || '');
        const testUrlsHtml = (directUrls.length || proxyUrls.length)
            ? `
                <div class="apps-backup-test-urls">
                    ${directUrls.map(url => `<a href="${appsEscapeHtml(url)}" target="_blank" rel="noopener" class="is-direct">Directo: ${appsEscapeHtml(url)}</a>`).join('')}
                    ${proxyUrls.map(url => `<a href="${appsEscapeHtml(url)}" target="_blank" rel="noopener" class="is-proxy">Proxy: ${appsEscapeHtml(url)}</a>`).join('')}
                    ${proxyUnavailableReason ? `<span class="apps-backup-test-url-empty">${appsEscapeHtml(proxyUnavailableReason)}</span>` : ''}
                </div>
            `
            : '<span class="apps-backup-test-url-empty">Sin puerto publicado para URL de prueba.</span>';
        const isBusyContainer = uiState.busyAction === `container:${item.id}`;
        const disableAll = !canMutate || isBusyContainer;
        return `
        <div class="apps-backup-container-row ${status.isRunning ? 'is-running' : ''}">
            <div class="apps-backup-container-info">
                <strong>${appsEscapeHtml(item.container || item.id)}</strong>
                <span>${appsEscapeHtml(item.hostId || item.host || '')}</span>
                <span>${appsEscapeHtml(item.status || '')}</span>
                ${testUrlsHtml}
            </div>
            <div class="apps-backup-container-actions">
                <button class="control-btn btn-secondary btn-small" type="button"
                    onclick="appsBackupContainerControl('${item.id}', 'start')" ${(!status.isRunning && !disableAll) ? '' : 'disabled'}>Start</button>
                <button class="control-btn btn-secondary btn-small" type="button"
                    onclick="appsBackupContainerControl('${item.id}', 'stop')" ${(status.isRunning && !disableAll) ? '' : 'disabled'}>Stop</button>
                <button class="control-btn btn-secondary btn-small" type="button"
                    onclick="appsBackupContainerControl('${item.id}', 'restart')" ${(status.isRunning && !disableAll) ? '' : 'disabled'}>Restart</button>
                <button class="control-btn btn-secondary btn-small" type="button"
                    onclick="appsBackupContainerLogs('${item.id}')" ${isBusyContainer ? 'disabled' : ''}>Logs</button>
            </div>
        </div>
    `;
    }).join('');
    return `<div class="apps-backup-container-grid">${rows}</div>`;
}

function appsBackupRenderDeployModal(appId) {
    const app = appId ? appsBackupState.apps?.[appId] : null;
    if (!app) {
        showNotification('App respaldo no encontrada', 'error');
        return;
    }
    const modalId = 'appsBackupDeployModal';
    let modal = document.getElementById(modalId);
    if (!modal) {
        const modalHtml = `
            <div class="modal-overlay" id="${modalId}" onclick="closeAppsBackupDeployModal(event)">
                <div class="modal-content modal-large" onclick="event.stopPropagation()">
                    <div class="modal-header">
                        <h3 id="appsBackupDeployTitle">Despliegues</h3>
                        <button class="modal-close" onclick="closeAppsBackupDeployModal()">&times;</button>
                    </div>
                    <div class="modal-body" id="appsBackupDeployBody"></div>
                </div>
            </div>
        `;
        document.body.insertAdjacentHTML('beforeend', modalHtml);
        modal = document.getElementById(modalId);
    }
    modal.dataset.appId = appId;
    const title = document.getElementById('appsBackupDeployTitle');
    if (title) {
        title.textContent = `Despliegues - ${app.name || app.id}`;
    }
    const body = document.getElementById('appsBackupDeployBody');
    if (body) {
        const deployments = (appsBackupState.deployments || {})[appId] || {};
        const machines = appsBackupMachines || [];
        const rows = appsBackupBuildDeployRows(appId, deployments, machines);
        body.innerHTML = `
            <div class="apps-backup-deploy-modal">
                ${appsBackupBuildDeployControls(app)}
                <div class="apps-backup-deployments">
                    <div class="detail-section-title">Contenedores detectados</div>
                    ${appsBackupBuildContainersPanel(app)}
                </div>
                <div class="apps-backup-deployments">
                    <div class="apps-backup-deployments-grid">
                        ${rows}
                    </div>
                </div>
            </div>
        `;
    }
}

function appsBackupOpenDeployModal(appId) {
    const uiState = appsBackupGetDeployUiState(appId);
    if (!uiState.selectedVm) {
        appsBackupSetDeployUiState(appId, { selectedVm: 'random' }, false);
    }
    appsBackupRenderDeployModal(appId);
    const modal = document.getElementById('appsBackupDeployModal');
    if (modal) {
        modal.classList.add('active');
    }
    if (!appsBackupRepoRefsCache[appId]) {
        appsBackupLoadRepoRefs(appId).catch(() => {});
    }
}

function closeAppsBackupDeployModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('appsBackupDeployModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

function appsBackupOnVmSelectionChange(appId, repoUrl = '') {
    const vmSelect = document.getElementById(`apps-backup-deploy-${appId}`);
    const vmName = vmSelect ? vmSelect.value : 'random';
    appsBackupSetDeployUiState(appId, { selectedVm: vmName }, false);
    appsBackupLoadRepoRefs(appId, repoUrl).catch(() => {});
}

function appsBackupOnRefSelectionChange(appId) {
    const refSelect = document.getElementById(`apps-backup-ref-${appId}`);
    const ref = refSelect ? refSelect.value.trim() : '';
    appsBackupSetDeployUiState(appId, { selectedRef: ref }, true);
}

function appsBackupOnTargetSelectionChange(appId) {
    const targetSelect = document.getElementById(`apps-backup-target-${appId}`);
    const target = targetSelect ? targetSelect.value : '';
    appsBackupSetDeployUiState(appId, { selectedTarget: target }, true);
}

async function appsBackupLoadRepoRefs(appId, repoUrl = '') {
    const uiState = appsBackupGetDeployUiState(appId);
    const vmSelect = document.getElementById(`apps-backup-deploy-${appId}`);
    const vmName = vmSelect ? vmSelect.value : (uiState.selectedVm || '');
    const fallbackRepo = repoUrl || (appsBackupState.apps?.[appId]?.repoUrl || '');
    const normalizedRepo = appsBackupNormalizeRepoUrl(fallbackRepo);
    if (!normalizedRepo) {
        showNotification('Repo no disponible', 'warning');
        return;
    }
    appsBackupSetDeployUiState(appId, {
        loadingRefs: true,
        refsError: '',
        selectedVm: vmName || 'random'
    }, true);
    try {
        const payload = { repoUrl: normalizedRepo };
        if (vmName && vmName !== 'random') payload.vmName = vmName;
        const response = await fetch(`${API_BASE}/api/apps-backup/repo-refs`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudieron cargar refs');
        const refs = data.result?.refs || {};
        const refsValues = new Set([
            ...((refs.branches || []).map(item => item.name)),
            ...((refs.tags || []).map(item => item.name)),
            ...((refs.commits || []).map(item => item.sha))
        ].filter(Boolean));
        const current = refs?.current || {};
        const preferredCurrentRef = current.branch && current.branch !== 'HEAD'
            ? current.branch
            : (current.sha || '');
        const selectedRef = refsValues.has(uiState.selectedRef)
            ? uiState.selectedRef
            : (refsValues.has(preferredCurrentRef) ? preferredCurrentRef : '');
        appsBackupRepoRefsCache[appId] = {
            vmName: data.result?.vmName || (vmName !== 'random' ? vmName : ''),
            ...refs
        };
        appsBackupSetDeployUiState(appId, {
            loadingRefs: false,
            selectedRef: selectedRef || ''
        }, true);
        showNotification('Refs actualizadas', 'success');
    } catch (error) {
        appsBackupSetDeployUiState(appId, {
            loadingRefs: false,
            refsError: error.message || 'Error'
        }, true);
        showNotification(error.message, 'error');
    }
}

async function appsBackupContainerControl(appId, action) {
    if (!isAdminRole()) {
        showNotification('Solo admin puede gestionar contenedores', 'warning');
        return;
    }
    const modal = document.getElementById('appsBackupDeployModal');
    const modalAppId = modal && modal.dataset.appId ? modal.dataset.appId : '';
    if (!modalAppId) {
        showNotification('App no seleccionada', 'warning');
        return;
    }
    appsBackupSetDeployUiState(modalAppId, { busyAction: `container:${appId}` }, true);
    try {
        const response = await fetch(`${API_BASE}/api/apps/docker/control`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ appId, action })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || `Error en ${action}`);
        showNotification(`Contenedor ${action}: OK`, 'success');
        await fetchAppsBackupMachines();
        if (modal && modal.dataset.appId) {
            appsBackupRenderDeployModal(modal.dataset.appId);
        }
    } catch (error) {
        showNotification(error.message, 'error');
    } finally {
        if (modalAppId) {
            appsBackupSetDeployUiState(modalAppId, { busyAction: '' }, true);
        }
    }
}

async function appsBackupContainerLogs(appId) {
    try {
        const response = await fetch(`${API_BASE}/api/apps/docker/logs`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ appId, tail: 120 })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'Error obteniendo logs');
        const app = appsBackupContainers.find(item => item.id === appId);
        showAppsLogsModal(`Logs - ${app?.container || appId}`, data.logs || '');
    } catch (error) {
        showNotification(error.message, 'error');
    }
}

async function fetchAppsBackupMachines() {
    appsBackupContainers = [];
    try {
        const response = await fetch(`${API_BASE}/api/apps/containers`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({})
        });
        const data = await response.json();
        if (Array.isArray(data.apps)) {
            appsBackupContainers = data.apps || [];
        }
    } catch (error) {
        console.warn('No se pudieron cargar contenedores:', error);
    }

    let vms = [];
    try {
        const response = await fetch(`${API_BASE}/api/vms`);
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        const data = await response.json();
        if (data.success) {
            appData.vms = {};
            appData.vms[data.kvmId] = data.vms || [];
            vms = data.vms || [];
        }
    } catch (error) {
        console.warn('No se pudieron cargar VMs:', error);
    }

    const map = new Map();
    appsBackupContainers.forEach(entry => {
        const name = entry.hostId || entry.host || '';
        if (!name) return;
        map.set(name, { name, host: entry.host || '', source: 'apps' });
    });
    vms.forEach(vm => {
        const name = vm.name || vm.id || '';
        if (!name) return;
        if (!map.has(name)) {
            map.set(name, { name, host: vm.ip || '', source: 'vms' });
        }
    });
    appsBackupMachines = Array.from(map.values());
}

async function loadAppsBackupVmAlerts() {
    const vms = Object.values(appData.vms || {}).flat();
    await Promise.all(vms.map(async vm => {
        try {
            await detectVMAlerts(vm);
        } catch (error) {
            // ignore
        }
    }));
}

function renderAppsBackupPanel() {
    const content = document.getElementById('appsBackupContent');
    if (!content) return;
    const apps = appsBackupGetAppsList();
    const deploymentsByApp = appsBackupState.deployments || {};
    const cardItems = apps.map(app => {
        const deployments = deploymentsByApp[app.id] || {};
        const repoUrl = appsBackupNormalizeRepoUrl(app.repoUrl);
        const deploySourceId = appsBackupFindAppIdByRepoUrl(app.repoUrl);
        const detected = appsBackupContainers.filter(entry => {
            const appKey = appsBackupNormalizeRepoKey(app.repoUrl);
            const entryKey = appsBackupNormalizeRepoKey(entry.repoUrl || '');
            return appKey && entryKey && appKey === entryKey;
        });
        const detectedSummary = detected.length
            ? detected.map(entry => `${entry.hostId || entry.host || 'host'}${entry.container ? ` · ${entry.container}` : ''}`).join(', ')
            : 'Sin contenedores detectados';
        const diagnostics = appsBackupComputeDiagnostics(app, deployments, detected);

        const infoParts = [];
        if (repoUrl) infoParts.push(`Repo: ${repoUrl}`);
        if (app.description) infoParts.push(`Desc: ${app.description}`);
        if (Array.isArray(app.tags) && app.tags.length) infoParts.push(`Tags: ${app.tags.join(', ')}`);
        const infoLabel = infoParts.join(' | ');
        const alertIcons = [];
        if (!diagnostics.hasContainers) {
            alertIcons.push(`<span class="apps-backup-icon icon-tooltip is-warning" data-label="Sin contenedores detectados">${renderIcon('box', 'icon-sm')}</span>`);
        }
        if (!diagnostics.hasDeployments) {
            alertIcons.push(`<span class="apps-backup-icon icon-tooltip is-warning" data-label="Sin despliegues registrados">${renderIcon('ban', 'icon-sm')}</span>`);
        }
        if (diagnostics.demoDangerCount > 0) {
            alertIcons.push(`<span class="apps-backup-icon icon-tooltip is-danger" data-label="Demo: alerta crítica">${renderIcon('alert-triangle', 'icon-sm')}</span>`);
        }
        if (diagnostics.demoWarningCount > 0) {
            alertIcons.push(`<span class="apps-backup-icon icon-tooltip is-warning" data-label="Demo: advertencia">${renderIcon('alert-triangle', 'icon-sm')}</span>`);
        }
        if (diagnostics.dangerCount > diagnostics.demoDangerCount) {
            alertIcons.push(`<span class="apps-backup-icon icon-tooltip is-danger" data-label="${diagnostics.dangerCount} alerta(s) crítica(s) en VMs asociadas">${renderIcon('alert-triangle', 'icon-sm')}</span>`);
        }
        if (diagnostics.warningCount > diagnostics.demoWarningCount) {
            alertIcons.push(`<span class="apps-backup-icon icon-tooltip is-warning" data-label="${diagnostics.warningCount} advertencia(s) en VMs asociadas">${renderIcon('alert-triangle', 'icon-sm')}</span>`);
        }
        const metaIcons = `
            ${repoUrl ? `<a class="apps-backup-icon icon-tooltip" data-label="Abrir repo" href="${repoUrl}" target="_blank" rel="noopener">${renderIcon('link', 'icon-sm')}</a>` : ''}
            ${infoLabel ? `<span class="apps-backup-icon icon-tooltip" data-label="${appsEscapeHtml(infoLabel)}">${renderIcon('info', 'icon-sm')}</span>` : ''}
            <span class="apps-backup-icon icon-tooltip" data-label="${appsEscapeHtml(detectedSummary)}">${renderIcon('search', 'icon-sm')}</span>
            ${alertIcons.join('')}
        `;
        const cardClass = diagnostics.dangerCount > 0
            ? 'is-danger'
            : ((diagnostics.warningCount > 0 || !diagnostics.hasContainers || !diagnostics.hasDeployments) ? 'is-warning' : '');
        const canDevAccess = !!repoUrl;
        const devAccessLabel = canDevAccess
            ? (deploySourceId ? 'Acceso VS Code' : 'Acceso VS Code (repo directo)')
            : 'Acceso VS Code (repo no disponible)';
        const menuOpen = !!appsBackupMenuOpen[app.id];
        const html = `
            <div class="apps-backup-card ${cardClass}">
                <div class="apps-backup-card-header">
                    <div class="apps-backup-header-main">
                        <div class="apps-backup-title" title="${appsEscapeHtml(app.name || 'Sin nombre')}" aria-label="${appsEscapeHtml(app.name || 'Sin nombre')}">${appsEscapeHtml(app.name || 'Sin nombre')}</div>
                        <div class="apps-backup-meta">
                            ${metaIcons}
                        </div>
                    </div>
                    <div class="apps-backup-actions">
                        <button class="control-btn btn-secondary btn-small apps-backup-icon-btn icon-tooltip apps-backup-config-btn" type="button" data-label="Configuración" title="Configuración" aria-label="Configuración" onclick="appsBackupToggleMenu('${app.id}')">${renderIcon('settings', 'icon-sm')}</button>
                        <div class="apps-backup-menu ${menuOpen ? 'active' : ''}">
                            <button class="apps-backup-menu-item" type="button" onclick="appsBackupMenuAction('deploy', '${app.id}')">Despliegues</button>
                            <button class="apps-backup-menu-item icon-only icon-tooltip" type="button" data-label="${appsEscapeHtml(devAccessLabel)}" title="${appsEscapeHtml(devAccessLabel)}" aria-label="${appsEscapeHtml(devAccessLabel)}" ${canDevAccess ? '' : 'disabled'} onclick="appsBackupMenuAction('dev', '${app.id}')">${renderIcon('vscode', 'icon-sm')}</button>
                            <button class="apps-backup-menu-item" type="button" onclick="appsBackupMenuAction('edit', '${app.id}')">Editar</button>
                            <button class="apps-backup-menu-item is-danger" type="button" onclick="appsBackupMenuAction('delete', '${app.id}')">Eliminar</button>
                        </div>
                    </div>
                </div>
            </div>
        `;
        return { app, diagnostics, html };
    });
    cardItems.sort((a, b) => {
        if (a.diagnostics.priority !== b.diagnostics.priority) {
            return b.diagnostics.priority - a.diagnostics.priority;
        }
        return String(a.app.name || '').localeCompare(String(b.app.name || ''));
    });
    const cardsHtml = cardItems.length ? cardItems.map(item => item.html).join('') : '<div class="card-description">No hay apps registradas</div>';
    const addCardHtml = `
        <div class="apps-backup-card apps-backup-add">
            <button class="apps-backup-add-btn" type="button" onclick="showAppsBackupAppModal()">
                ${renderIcon('plus', 'icon-lg')}
                <span>Registrar nueva app</span>
            </button>
        </div>
    `;

    content.innerHTML = `
        <div class="apps-backup-toolbar">
            <input type="text" placeholder="Buscar..." value="${appsEscapeHtml(appsBackupFilter)}" oninput="appsBackupUpdateFilter(this.value)">
        </div>
        <div class="apps-backup-grid">
            ${cardsHtml}
            ${addCardHtml}
        </div>
    `;
}

function showAppsBackupAppModal(appId = '') {
    const modalId = 'appsBackupModal';
    let modal = document.getElementById(modalId);
    if (!modal) {
        const modalHtml = `
            <div class="modal-overlay" id="${modalId}" onclick="closeAppsBackupModal(event)">
                <div class="modal-content modal-large" onclick="event.stopPropagation()">
                    <div class="modal-header">
                        <h3 id="appsBackupModalTitle">App respaldo</h3>
                        <button class="modal-close" onclick="closeAppsBackupModal()">&times;</button>
                    </div>
                    <div class="modal-body">
                        <form id="appsBackupForm" onsubmit="appsBackupSaveApp(event)">
                            <input type="hidden" id="appsBackupAppId">
                            <div class="apps-backup-form">
                                <label>Nombre
                                    <input type="text" id="appsBackupAppName" placeholder="Nombre de la app">
                                </label>
                                <label>Repo GitHub
                                    <input type="text" id="appsBackupAppRepo" placeholder="https://github.com/usuario/repo">
                                </label>
                                <label>Descripción
                                    <textarea id="appsBackupAppDescription" rows="3" placeholder="Descripción corta"></textarea>
                                </label>
                                <label>Tags (separados por coma)
                                    <input type="text" id="appsBackupAppTags" placeholder="frontend, api, legacy">
                                </label>
                            </div>
                            <div class="form-actions">
                                <button class="control-btn btn-primary" type="submit">Guardar</button>
                                <button class="control-btn btn-secondary" type="button" onclick="closeAppsBackupModal()">Cancelar</button>
                            </div>
                        </form>
                    </div>
                </div>
            </div>
        `;
        document.body.insertAdjacentHTML('beforeend', modalHtml);
        modal = document.getElementById(modalId);
    }
    const app = appId ? appsBackupState.apps[appId] : null;
    const title = document.getElementById('appsBackupModalTitle');
    if (title) {
        title.textContent = app ? `Editar - ${app.name}` : 'Nueva app';
    }
    document.getElementById('appsBackupAppId').value = app?.id || '';
    document.getElementById('appsBackupAppName').value = app?.name || '';
    document.getElementById('appsBackupAppRepo').value = app?.repoUrl || '';
    document.getElementById('appsBackupAppDescription').value = app?.description || '';
    document.getElementById('appsBackupAppTags').value = Array.isArray(app?.tags) ? app.tags.join(', ') : '';
    modal.classList.add('active');
}

function closeAppsBackupModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('appsBackupModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

async function appsBackupSaveApp(event) {
    event.preventDefault();
    const id = document.getElementById('appsBackupAppId').value;
    const name = document.getElementById('appsBackupAppName').value.trim();
    const repoUrl = document.getElementById('appsBackupAppRepo').value.trim();
    const description = document.getElementById('appsBackupAppDescription').value.trim();
    const tagsRaw = document.getElementById('appsBackupAppTags').value;
    if (!name || !repoUrl) {
        showNotification('Nombre y repo son obligatorios', 'warning');
        return;
    }
    try {
        const response = await fetch(`${API_BASE}/api/apps-backup/app`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                id,
                name,
                repoUrl,
                description,
                tags: tagsRaw.split(',').map(tag => tag.trim()).filter(Boolean)
            })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudo guardar');
        appsBackupState = data.state || appsBackupState;
        renderAppsBackupPanel();
        closeAppsBackupModal();
        showNotification('App guardada', 'success');
    } catch (error) {
        showNotification(error.message, 'error');
    }
}

async function appsBackupDeleteApp(appId) {
    if (!confirm('¿Eliminar esta app?')) {
        return;
    }
    try {
        const response = await fetch(`${API_BASE}/api/apps-backup/app/delete`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: appId })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudo eliminar');
        appsBackupState = data.state || appsBackupState;
        renderAppsBackupPanel();
        showNotification('App eliminada', 'success');
    } catch (error) {
        showNotification(error.message, 'error');
    }
}

async function appsBackupSetDeployment(appId, vmName, env) {
    try {
        const response = await fetch(`${API_BASE}/api/apps-backup/deployment`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ appId, vmName, env })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'No se pudo guardar');
        if (!appsBackupState.deployments) appsBackupState.deployments = {};
        if (Object.keys(data.deployments || {}).length) {
            appsBackupState.deployments[appId] = data.deployments;
        } else {
            delete appsBackupState.deployments[appId];
        }
        renderAppsBackupPanel();
        const modal = document.getElementById('appsBackupDeployModal');
        if (modal && modal.classList.contains('active') && modal.dataset.appId === appId) {
            appsBackupRenderDeployModal(appId);
        }
    } catch (error) {
        showNotification(error.message, 'error');
    }
}

async function loadAppsBackupData() {
    try {
        showLoadingOverlay('Cargando Apps(Desarrollador)...');
        await fetchAppsBackupState();
        await fetchAppsState();
        await fetchAppsBackupMachines();
        await loadAppsBackupVmAlerts();
        renderAppsBackupPanel();
    } catch (error) {
        const content = document.getElementById('appsBackupContent');
        if (content) {
            content.innerHTML = `<div class="card-description" style="color: var(--error-color);">Error cargando Apps(Desarrollador): ${error.message}</div>`;
        }
    } finally {
        hideLoadingOverlay();
    }
}

async function appsDeployTestRequest(appId, vmName) {
    if (!appsState.testPool || appsState.testPool.length === 0) {
        await fetchAppsState();
    }
    if (!appsState.testPool || appsState.testPool.length === 0) {
        throw new Error('Pool de test vacío');
    }
    const payload = { appId };
    if (vmName && vmName !== 'random') {
        payload.vmName = vmName;
    }
    const response = await fetch(`${API_BASE}/api/apps/deploy-test`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
    });
    const data = await response.json();
    if (!data.success) {
        throw new Error(data.error || 'Error en despliegue');
    }
    return data.result;
}

async function appsBackupDeployTestRequest(backupAppId, sourceAppId, repoUrl, vmName, ref = '', options = {}) {
    if (!appsState.testPool || appsState.testPool.length === 0) {
        await fetchAppsState();
    }
    if (!appsState.testPool || appsState.testPool.length === 0) {
        throw new Error('Pool de test vacío');
    }
    const fallbackRepo = repoUrl || (appsBackupState.apps?.[backupAppId]?.repoUrl || '');
    const normalizedRepo = appsBackupNormalizeRepoUrl(fallbackRepo);
    const useRepo = !sourceAppId;
    if (useRepo && !normalizedRepo) {
        throw new Error('Repo no disponible para desplegar');
    }
    const payload = useRepo ? { repoUrl: normalizedRepo } : { appId: sourceAppId };
    if (vmName && vmName !== 'random') {
        payload.vmName = vmName;
    }
    if (ref) {
        payload.ref = ref;
    }
    if (options.profile) {
        payload.profile = options.profile;
    }
    if (options.targetContainer) {
        payload.targetContainer = options.targetContainer;
    }
    if (options.targetPort) {
        payload.targetPort = options.targetPort;
    }
    if (backupAppId) {
        payload.backupAppId = backupAppId;
    }
    const endpoint = useRepo ? '/api/apps-backup/deploy-test' : '/api/apps/deploy-test';
    const response = await fetch(`${API_BASE}${endpoint}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
    });
    const data = await response.json();
    if (!data.success) {
        const err = new Error(data.message || data.error || 'Error en despliegue');
        err.code = data.code || '';
        throw err;
    }
    return data.result;
}

async function appsBackupDeployTest(backupAppId, sourceAppId, repoUrl = '') {
    const select = document.getElementById(`apps-backup-deploy-${backupAppId}`);
    const refSelect = document.getElementById(`apps-backup-ref-${backupAppId}`);
    const targetSelect = document.getElementById(`apps-backup-target-${backupAppId}`);
    const vmName = select ? select.value : '';
    const ref = refSelect ? refSelect.value.trim() : '';
    const app = appsBackupState.apps?.[backupAppId] || null;
    const target = appsBackupResolveSelectedDeployTarget(app, targetSelect ? targetSelect.value : '');
    if (!isAdminRole()) {
        requestApproval('deploy_test', {
            source: 'apps_backup',
            appId: sourceAppId || '',
            sourceAppId: sourceAppId || '',
            backupAppId,
            repoUrl: repoUrl || '',
            vmName: vmName && vmName !== 'random' ? vmName : '',
            ref,
            profile: target.profile,
            targetContainer: target.container,
            targetPort: target.port
        });
        return;
    }
    try {
        appsBackupSetDeployUiState(backupAppId, {
            busyAction: 'deploy',
            selectedVm: vmName || 'random',
            selectedRef: ref,
            selectedTarget: target.value,
            deployErrorCode: '',
            deployErrorHint: ''
        }, true);
        const result = await appsBackupDeployTestRequest(backupAppId, sourceAppId, repoUrl, vmName, ref, {
            profile: target.profile,
            targetContainer: target.container,
            targetPort: target.port
        });
        const versionInfo = [result.branch, result.sha].filter(Boolean).join(' @ ');
        showNotification(`Deploy en ${result.vmName}${versionInfo ? ` (${versionInfo})` : ''}: ${result.output || 'OK'}`, 'success');
        await fetchAppsBackupMachines();
        appsBackupRenderDeployModal(backupAppId);
    } catch (error) {
        const hint = appsBackupGetDeployErrorHint(error.code, error.message);
        appsBackupSetDeployUiState(backupAppId, {
            deployErrorCode: String(error.code || '').trim(),
            deployErrorHint: hint
        }, true);
        showNotification(hint, 'error');
    } finally {
        appsBackupSetDeployUiState(backupAppId, { busyAction: '' }, true);
    }
}

async function appsBackupRollbackSelected(appId, repoUrl = '') {
    if (!isAdminRole()) {
        showNotification('Solo admin puede ejecutar rollback', 'warning');
        return;
    }
    const refSelect = document.getElementById(`apps-backup-ref-${appId}`);
    const vmSelect = document.getElementById(`apps-backup-deploy-${appId}`);
    const targetSelect = document.getElementById(`apps-backup-target-${appId}`);
    const ref = refSelect ? refSelect.value.trim() : '';
    const vmName = vmSelect ? vmSelect.value : '';
    const app = appsBackupState.apps?.[appId] || null;
    const target = appsBackupResolveSelectedDeployTarget(app, targetSelect ? targetSelect.value : '');
    const fallbackRepo = repoUrl || (appsBackupState.apps?.[appId]?.repoUrl || '');
    const normalizedRepo = appsBackupNormalizeRepoUrl(fallbackRepo);
    if (!normalizedRepo || !ref) {
        showNotification('Selecciona una versión para rollback', 'warning');
        return;
    }
    if (!confirm(`¿Rollback a "${ref}"?`)) {
        return;
    }
    try {
        appsBackupSetDeployUiState(appId, {
            busyAction: 'rollback',
            selectedVm: vmName || 'random',
            selectedRef: ref,
            selectedTarget: target.value,
            deployErrorCode: '',
            deployErrorHint: ''
        }, true);
        const payload = {
            repoUrl: normalizedRepo,
            ref,
            profile: target.profile,
            targetContainer: target.container,
            targetPort: target.port,
            backupAppId: appId
        };
        if (vmName && vmName !== 'random') payload.vmName = vmName;
        const response = await fetch(`${API_BASE}/api/apps-backup/rollback`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await response.json();
        if (!data.success) {
            const rollbackError = new Error(data.message || data.error || 'Rollback falló');
            rollbackError.code = data.code || '';
            throw rollbackError;
        }
        const result = data.result || {};
        showNotification(`Rollback aplicado en ${result.vmName} @ ${result.sha || ref}`, 'success');
        await fetchAppsBackupMachines();
        appsBackupRenderDeployModal(appId);
    } catch (error) {
        const hint = appsBackupGetDeployErrorHint(error.code, error.message);
        appsBackupSetDeployUiState(appId, {
            deployErrorCode: String(error.code || '').trim(),
            deployErrorHint: hint
        }, true);
        showNotification(hint, 'error');
    } finally {
        appsBackupSetDeployUiState(appId, { busyAction: '' }, true);
    }
}

async function appsBackupQuickRollback(appId, sha) {
    const refSelect = document.getElementById(`apps-backup-ref-${appId}`);
    if (refSelect) {
        refSelect.value = sha;
    }
    appsBackupSetDeployUiState(appId, { selectedRef: sha }, false);
    await appsBackupRollbackSelected(appId, appsBackupState.apps?.[appId]?.repoUrl || '');
}

function appsAppendOutput(message, type = 'info') {
    const output = document.getElementById('apps-output');
    if (!output) return;
    const time = new Date().toLocaleTimeString('es-ES', { hour12: false });
    const prefix = type === 'error' ? 'ERROR' : 'INFO';
    const line = `[${time}] ${prefix}: ${message}`;
    output.textContent = output.textContent ? `${output.textContent}\n${line}` : line;
    output.scrollTop = output.scrollHeight;
}

async function fetchAppsState() {
    const response = await fetch(`${API_BASE}/api/apps/state`);
    const data = await response.json();
    if (data.success && data.state) {
        appsState = data.state;
    }
}

async function saveAppsState() {
    await fetch(`${API_BASE}/api/apps/state`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            favorites: appsState.favorites || [],
            categories: appsState.categories || [],
            testPool: appsState.testPool || []
        })
    });
}

async function fetchAppsContainers() {
    const response = await fetch(`${API_BASE}/api/apps/containers`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({})
    });
    const data = await response.json();
    if (data.success) {
        appsContainers = data.apps || [];
    }
}

async function loadAppsData() {
    try {
        showLoadingOverlay('Cargando Apps(Admin)...');
        await fetchAppsState();
        await fetchAppsContainers();
        await fetchAppsDevBranches();
        renderAppsPanel();
    } catch (error) {
        const content = document.getElementById('appsContent');
        if (content) {
            content.innerHTML = `<div class="card-description" style="color: var(--error-color);">Error cargando Apps(Admin): ${error.message}</div>`;
        }
    } finally {
        hideLoadingOverlay();
    }
}

function isFavoriteApp(appId) {
    return (appsState.favorites || []).includes(appId);
}

function getAppCategoryId(appId) {
    const categories = appsState.categories || [];
    const found = categories.find(cat => Array.isArray(cat.appIds) && cat.appIds.includes(appId));
    return found ? found.id : '';
}

async function appsToggleFavorite(appId) {
    const favorites = new Set(appsState.favorites || []);
    if (favorites.has(appId)) {
        favorites.delete(appId);
    } else {
        favorites.add(appId);
    }
    appsState.favorites = Array.from(favorites);
    await saveAppsState();
    renderAppsPanel();
}

async function appsCreateCategory() {
    const name = prompt('Nombre de la categoría:');
    if (!name) return;
    const id = `cat-${Date.now().toString(36)}`;
    const categories = appsState.categories || [];
    categories.push({ id, name: name.trim(), appIds: [] });
    appsState.categories = categories;
    await saveAppsState();
    renderAppsPanel();
}

async function appsAssignCategory(appId, categoryId) {
    const categories = appsState.categories || [];
    categories.forEach(cat => {
        cat.appIds = (cat.appIds || []).filter(id => id !== appId);
    });
    if (categoryId) {
        const target = categories.find(cat => cat.id === categoryId);
        if (target) {
            target.appIds = target.appIds || [];
            target.appIds.push(appId);
        }
    }
    appsState.categories = categories;
    await saveAppsState();
    renderAppsPanel();
}

function appsToggleCategory(categoryId) {
    appsCategoryOpen[categoryId] = !appsCategoryOpen[categoryId];
    renderAppsPanel();
}

async function appsToggleTestPool(vmName) {
    const pool = new Set(appsState.testPool || []);
    if (pool.has(vmName)) {
        pool.delete(vmName);
    } else {
        pool.add(vmName);
    }
    appsState.testPool = Array.from(pool);
    await saveAppsState();
    renderAppsPanel();
}

function getAllVmsList() {
    const vmsByKvm = appData.vms || {};
    const all = [];
    Object.values(vmsByKvm).forEach(list => {
        (list || []).forEach(vm => all.push(vm));
    });
    return all;
}

async function appsDockerControl(appId, action) {
    try {
        const response = await fetch(`${API_BASE}/api/apps/docker/control`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ appId, action })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'Error controlando contenedor');
        appsAppendOutput(data.output || `Contenedor ${action} OK`, 'info');
    } catch (error) {
        appsAppendOutput(error.message, 'error');
        showNotification(error.message, 'error');
    }
}

async function appsDockerLogs(appId) {
    try {
        const response = await fetch(`${API_BASE}/api/apps/docker/logs`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ appId, tail: 80 })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'Error obteniendo logs');
        const app = appsContainers.find(item => item.id === appId) || (appsState.apps || {})[appId];
        const title = app ? `Logs - ${app.container}` : 'Logs';
        showAppsLogsModal(title, data.logs || 'Sin logs disponibles');
        appsAppendOutput(`Logs cargados para ${app?.container || appId}`, 'info');
    } catch (error) {
        appsAppendOutput(error.message, 'error');
        showNotification(error.message, 'error');
    }
}

function showAppsLogsModal(title, content) {
    const modal = document.getElementById('appsLogsModal');
    const modalTitle = document.getElementById('appsLogsModalTitle');
    const modalBody = document.getElementById('appsLogsModalBody');
    if (!modal || !modalTitle || !modalBody) return;
    modalTitle.textContent = title || 'Logs';
    modalBody.innerHTML = `<pre class="apps-output" style="max-height: 420px;">${content || ''}</pre>`;
    modal.classList.add('active');
}

function closeAppsLogsModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('appsLogsModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

function appsCopyFromInput(inputId) {
    const input = document.getElementById(inputId);
    if (!input) return;
    const value = input.value || '';
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(value)
            .then(() => showNotification('Copiado al portapapeles', 'success'))
            .catch(() => showNotification('No se pudo copiar', 'warning'));
    } else {
        input.select();
        document.execCommand('copy');
        showNotification('Copiado al portapapeles', 'success');
    }
}

function appsEscapeHtml(value) {
    return String(value || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function appsLoadDevAccessRepoStore() {
    try {
        const raw = localStorage.getItem(APPS_DEV_ACCESS_REPO_STORAGE_KEY);
        const parsed = raw ? JSON.parse(raw) : {};
        return parsed && typeof parsed === 'object' ? parsed : {};
    } catch (error) {
        return {};
    }
}

function appsGetSelectedDevAccessRepo(appId) {
    const store = appsLoadDevAccessRepoStore();
    return store[appId] || '';
}

function appsSaveSelectedDevAccessRepo(appId, pathValue) {
    try {
        const store = appsLoadDevAccessRepoStore();
        store[appId] = pathValue;
        localStorage.setItem(APPS_DEV_ACCESS_REPO_STORAGE_KEY, JSON.stringify(store));
    } catch (error) {
        // Ignore storage errors
    }
}

function appsBuildDevAccessRepoCandidates(app) {
    const unique = new Set();
    const addPath = (value) => {
        const normalized = String(value || '').trim();
        if (normalized) unique.add(normalized);
    };
    addPath(app?.repoPath);
    Object.values(appsState.apps || {}).forEach(item => addPath(item.repoPath));
    (appsContainers || []).forEach(item => addPath(item.repoPath));
    return Array.from(unique);
}

function appsRenderDevAccessRepoList(filterValue = '') {
    const list = document.getElementById('appsDevAccessRepoList');
    if (!list) return;
    const filter = String(filterValue || '').toLowerCase();
    const items = appsDevAccessRepoCandidates.filter(path => !filter || path.toLowerCase().includes(filter));
    if (!items.length) {
        list.innerHTML = '<div class="card-description">No hay repos para mostrar.</div>';
        return;
    }
    list.innerHTML = items.map(path => `
        <button class="apps-dev-access-repo-item" type="button" onclick="appsSelectDevAccessRepo(${JSON.stringify(path).replace(/"/g, '&quot;')})">
            ${appsEscapeHtml(path)}
        </button>
    `).join('');
}

function appsToggleDevAccessRepoPicker(force) {
    const picker = document.getElementById('appsDevAccessRepoPicker');
    if (!picker) return;
    const shouldShow = typeof force === 'boolean' ? force : !picker.classList.contains('active');
    picker.classList.toggle('active', shouldShow);
    if (shouldShow) {
        const search = document.getElementById('appsDevAccessRepoSearch');
        if (search) {
            search.value = '';
            search.focus();
        }
        appsRenderDevAccessRepoList('');
    }
}

function appsSelectDevAccessRepo(pathValue) {
    const appId = document.getElementById('appsDevAccessAppId')?.value || '';
    const input = document.getElementById('appsDevAccessPath');
    if (input) {
        input.value = pathValue;
    }
    if (appId) {
        appsSaveSelectedDevAccessRepo(appId, pathValue);
    }
    appsToggleDevAccessRepoPicker(false);
}

function appsFilterDevAccessRepos() {
    const search = document.getElementById('appsDevAccessRepoSearch');
    const value = search ? search.value : '';
    appsRenderDevAccessRepoList(value);
}

function appsInitDevAccessRepoPicker(app) {
    const appId = app?.id || '';
    appsDevAccessRepoCandidates = appsBuildDevAccessRepoCandidates(app);
    const stored = appId ? appsGetSelectedDevAccessRepo(appId) : '';
    const input = document.getElementById('appsDevAccessPath');
    if (input) {
        input.value = stored || app?.repoPath || '';
    }
    appsRenderDevAccessRepoList('');
}

function appsLoadDevAccessHiddenStore() {
    try {
        const raw = localStorage.getItem(APPS_DEV_ACCESS_HIDE_STORAGE_KEY);
        const parsed = raw ? JSON.parse(raw) : {};
        return parsed && typeof parsed === 'object' ? parsed : {};
    } catch (error) {
        return {};
    }
}

function appsGetDevAccessHiddenPaths(appId) {
    const store = appsLoadDevAccessHiddenStore();
    const value = store[appId];
    return Array.isArray(value) ? value : [];
}

function appsSaveDevAccessHiddenPaths(appId, paths) {
    try {
        const store = appsLoadDevAccessHiddenStore();
        store[appId] = paths;
        localStorage.setItem(APPS_DEV_ACCESS_HIDE_STORAGE_KEY, JSON.stringify(store));
    } catch (error) {
        // Ignore storage errors
    }
}

function appsNormalizeHiddenPath(value) {
    return String(value || '').trim();
}

function appsSetDevAccessHiddenPaths(appId, paths) {
    if (!appId) return;
    const unique = Array.from(new Set((paths || [])
        .map(appsNormalizeHiddenPath)
        .filter(Boolean)));
    appsSaveDevAccessHiddenPaths(appId, unique);
    const input = document.getElementById('appsDevAccessHiddenPaths');
    if (input) {
        input.value = JSON.stringify(unique);
    }
    appsRenderDevAccessHiddenPaths(appId);
}

function appsRenderDevAccessHiddenPaths(appId) {
    const list = document.getElementById('appsDevAccessHideList');
    if (!list) return;
    const paths = appsGetDevAccessHiddenPaths(appId);
    if (!paths.length) {
        list.innerHTML = '<div class="card-description">Sin archivos ocultos.</div>';
    } else {
        list.innerHTML = paths.map(path => {
            const encoded = encodeURIComponent(path);
            const label = appsEscapeHtml(path);
            return `
                <span class="apps-dev-access-chip">
                    <span>${label}</span>
                    <button class="apps-dev-access-chip-remove" type="button" data-value="${encoded}" onclick="appsRemoveDevAccessHidden(this)">&times;</button>
                </span>
            `;
        }).join('');
    }
    APPS_DEV_ACCESS_HIDE_PRESETS.forEach(preset => {
        const checkbox = document.querySelector(`.apps-dev-access-hide-grid input[data-value="${preset.value}"]`);
        if (checkbox) {
            checkbox.checked = paths.includes(preset.value);
        }
    });
}

function appsToggleDevAccessHidden(checkbox) {
    const appId = document.getElementById('appsDevAccessAppId')?.value || '';
    if (!appId || !checkbox) return;
    const value = checkbox.dataset.value || '';
    const current = appsGetDevAccessHiddenPaths(appId);
    const next = checkbox.checked
        ? [...current, value]
        : current.filter(item => item !== value);
    appsSetDevAccessHiddenPaths(appId, next);
}

function appsAddDevAccessHidden() {
    const appId = document.getElementById('appsDevAccessAppId')?.value || '';
    const input = document.getElementById('appsDevAccessHideInput');
    if (!appId || !input) return;
    const value = appsNormalizeHiddenPath(input.value);
    if (!value) {
        showNotification('Ingresa un patrón válido', 'warning');
        return;
    }
    const current = appsGetDevAccessHiddenPaths(appId);
    appsSetDevAccessHiddenPaths(appId, [...current, value]);
    input.value = '';
}

function appsRemoveDevAccessHidden(button) {
    const appId = document.getElementById('appsDevAccessAppId')?.value || '';
    if (!appId || !button) return;
    const value = decodeURIComponent(button.dataset.value || '');
    const current = appsGetDevAccessHiddenPaths(appId);
    appsSetDevAccessHiddenPaths(appId, current.filter(item => item !== value));
}

function appsInitDevAccessHiddenPaths(appId) {
    const presets = APPS_DEV_ACCESS_HIDE_PRESETS.map(preset => `
        <label class="apps-dev-access-checkbox">
            <input type="checkbox" data-value="${preset.value}" onchange="appsToggleDevAccessHidden(this)">
            <span>${preset.label}</span>
        </label>
    `).join('');
    const grid = document.getElementById('appsDevAccessHideGrid');
    if (grid) {
        grid.innerHTML = presets;
    }
    appsRenderDevAccessHiddenPaths(appId);
}

function appsOpenDevAccess() {
    const input = document.getElementById('appsDevAccessUrl');
    const url = input ? input.value : '';
    if (url) {
        window.open(url, '_blank');
    }
}

function appsLoadDevAccessStorage() {
    try {
        const raw = localStorage.getItem(APPS_DEV_ACCESS_STORAGE_KEY);
        const parsed = raw ? JSON.parse(raw) : {};
        return parsed && typeof parsed === 'object' ? parsed : {};
    } catch (error) {
        return {};
    }
}

async function fetchAppsDevBranches() {
    const response = await fetch(`${API_BASE}/api/apps/dev-branches`);
    const data = await response.json();
    if (data.success) {
        appsDevBranches = data.branches || [];
    }
}

function getDevBranchByAppId(appId) {
    return appsDevBranches.find(branch => branch.appId === appId) || null;
}

function appsHasDevBranchChanges(branch) {
    if (!branch || !Array.isArray(branch.changes)) return false;
    return branch.changes.some(item => {
        const value = String(item || '').trim();
        if (!value) return false;
        return value.toLowerCase() !== 'sin cambios';
    });
}

function appsBuildGithubCompareUrl(repoUrl, baseBranch, branch) {
    const raw = String(repoUrl || '').trim();
    if (!raw || !baseBranch || !branch) return '';
    let host = '';
    let path = '';
    if (raw.startsWith('git@')) {
        const match = raw.match(/^git@([^:]+):(.+?)(\.git)?$/);
        if (!match) return '';
        host = match[1];
        path = match[2];
    } else {
        try {
            const sanitized = raw.replace(/^git\+/, '');
            const parsed = new URL(sanitized);
            host = parsed.hostname;
            path = parsed.pathname.replace(/^\/+/, '');
        } catch (error) {
            return '';
        }
    }
    if (host !== 'github.com' || !path) return '';
    const cleanPath = path.replace(/\.git$/, '');
    const base = encodeURIComponent(baseBranch);
    const head = encodeURIComponent(branch);
    return `https://github.com/${cleanPath}/compare/${base}...${head}?expand=1`;
}

function renderAppsDevAccessBranch(appId) {
    const container = document.getElementById('appsDevAccessBranch');
    if (!container) return;
    const branch = getDevBranchByAppId(appId);
    if (!branch) {
        container.innerHTML = appsIsDevAccessViewer()
            ? '<div class="card-description">Sin rama temporal para esta app.</div>'
            : '<div class="card-description">Sin rama temporal para esta app. Crea un acceso dev para generarla.</div>';
        return;
    }
    const status = branch.status || 'active';
    const statusLabel = status === 'active'
        ? 'En desarrollo'
        : (status === 'ready' ? 'Listo para merge' : 'Merged');
    const statusClass = status === 'active'
        ? 'status-active'
        : (status === 'ready' ? 'status-ready' : 'status-merged');
    const expiresAtValue = branch.expiresAt ? new Date(branch.expiresAt).toLocaleString('es-ES') : 'Sin expiración';
    const changes = Array.isArray(branch.changes) && branch.changes.length
        ? branch.changes.map(item => `<li>${item}</li>`).join('')
        : '<li>Sin cambios</li>';
    const commits = Array.isArray(branch.commits) && branch.commits.length
        ? branch.commits.map(item => `<li>${item}</li>`).join('')
        : '';
    const hasChanges = appsHasDevBranchChanges(branch);
    const canMerge = status !== 'merged' && (hasChanges || status === 'ready');
    const githubUrl = appsBuildGithubCompareUrl(branch.repoUrl, branch.baseBranch, branch.branch);
    const canManage = !appsIsDevAccessViewer();
    container.innerHTML = `
        <div class="apps-dev-access-section-title">Rama temporal</div>
        <div class="apps-dev-branch-card">
            <div class="apps-dev-branch-header">
                <div>
                    <div class="apps-dev-branch-title">${branch.branch}</div>
                    <div class="apps-dev-branch-branch">Base: ${branch.baseBranch || 'N/D'}</div>
                </div>
                <span class="apps-dev-branch-status ${statusClass}">${statusLabel}</span>
            </div>
            <div class="apps-dev-branch-meta">
                <div>VM: ${branch.vmName || 'N/D'}</div>
                <div>Expira: ${expiresAtValue}</div>
                ${branch.mergedAt ? `<div>Merge: ${new Date(branch.mergedAt).toLocaleString('es-ES')}</div>` : ''}
            </div>
            <div class="apps-dev-branch-changes">
                <div class="apps-dev-branch-changes-title">Cambios detectados</div>
                <ul>${changes}</ul>
            </div>
            ${commits ? `
                <div class="apps-dev-branch-changes">
                    <div class="apps-dev-branch-changes-title">Commits</div>
                    <ul>${commits}</ul>
                </div>
            ` : ''}
            ${canManage ? `
                <div class="apps-dev-branch-actions">
                    <button class="control-btn btn-primary btn-small" ${canMerge ? '' : 'disabled'} onclick="appsMergeDevBranch('${appId}')">Merge a main</button>
                    ${githubUrl ? `<a class="control-btn btn-secondary btn-small" href="${githubUrl}" target="_blank" rel="noopener">Abrir en GitHub</a>` : ''}
                </div>
            ` : ''}
        </div>
    `;
}

async function appsRefreshDevAccessBranch(appId) {
    try {
        await fetchAppsDevBranches();
    } catch (error) {
        // ignore
    }
    renderAppsDevAccessBranch(appId);
}

async function appsMergeDevBranch(appId) {
    try {
        const response = await fetch(`${API_BASE}/api/apps/dev-branch/merge`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ appId })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'Error en merge');
        showNotification('Merge realizado', 'success');
        await fetchAppsDevBranches();
        renderAppsDevAccessBranch(appId);
    } catch (error) {
        showNotification(error.message, 'error');
    }
}

function appsSaveDevAccessStorage(store) {
    try {
        localStorage.setItem(APPS_DEV_ACCESS_STORAGE_KEY, JSON.stringify(store || {}));
    } catch (error) {
        // Ignore storage errors (private mode, etc.)
    }
}

function appsGetDevAccessSession(appId) {
    const store = appsLoadDevAccessStorage();
    return store[appId] || null;
}

function appsSaveDevAccessSession(appId, session) {
    const store = appsLoadDevAccessStorage();
    store[appId] = session;
    appsSaveDevAccessStorage(store);
}

function appsClearDevAccessSession(appId) {
    const store = appsLoadDevAccessStorage();
    if (store[appId]) {
        delete store[appId];
        appsSaveDevAccessStorage(store);
    }
}

function appsClearDevAccessCountdown() {
    if (appsDevAccessTimer) {
        clearInterval(appsDevAccessTimer);
        appsDevAccessTimer = null;
    }
}

function appsIsDevAccessViewer() {
    return appsDevAccessMode === 'viewer';
}

function appsPromptDevAccessMinutes(defaultMinutes = 60) {
    const raw = prompt('Minutos de acceso (1 a 1440)', String(defaultMinutes));
    if (raw === null) return null;
    const minutes = parseInt(raw, 10);
    if (!Number.isInteger(minutes) || minutes < 1 || minutes > 1440) {
        showNotification('Tiempo inválido (1 a 1440 minutos)', 'warning');
        return null;
    }
    return minutes;
}

function appsRequestDevAccess() {
    const appId = document.getElementById('appsDevAccessAppId')?.value || '';
    if (!appsIsDevAccessViewer()) {
        return;
    }
    const minutes = appsPromptDevAccessMinutes(60);
    if (!minutes) {
        return;
    }
    if (appId) {
        requestApproval('dev_access_create', {
            appId,
            requestedMinutes: minutes
        });
    }
    showNotification('Solicitud enviada al administrador', 'info');
    const result = document.getElementById('appsDevAccessResult');
    if (result) {
        const target = appId ? `para ${appsEscapeHtml(appId)}` : 'para esta app';
        result.innerHTML = `<div class="card-description">Solicitud enviada ${target}. El administrador debe crear el acceso desde Apps(Admin).</div>`;
    }
}

async function appsCreateDevAccessRequest(appId, minutes, pathValue = '', hiddenPaths = []) {
    const response = await fetch(`${API_BASE}/api/apps/dev-access`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ appId, minutes, path: pathValue, hiddenPaths })
    });
    const data = await response.json();
    if (!data.success) {
        throw new Error(data.error || 'Error creando acceso');
    }
    const stored = {
        id: data.id || '',
        url: data.url || '',
        urlAlt: data.urlLocal || '',
        password: data.password || '',
        expiresAt: data.expiresAt || null
    };
    appsSaveDevAccessSession(appId, stored);
    await fetchAppsDevBranches();
    return stored;
}

async function appsRevokeDevAccessRequest(appId, sessionId = '') {
    const store = appsLoadDevAccessStorage();
    const resolvedId = sessionId || store[appId]?.id || '';
    if (!resolvedId) {
        throw new Error('No hay sesión activa para revocar');
    }
    const response = await fetch(`${API_BASE}/api/apps/dev-access/${encodeURIComponent(resolvedId)}`, {
        method: 'DELETE'
    });
    const data = await response.json();
    if (!data.success) {
        throw new Error(data.error || 'Error revocando acceso');
    }
    appsClearDevAccessSession(appId);
    appsClearDevAccessCountdown();
    await fetchAppsDevBranches();
    return data;
}

function appsRenderDevAccessViewerEmpty(message) {
    const result = document.getElementById('appsDevAccessResult');
    if (!result) return;
    const safeMessage = appsEscapeHtml(message || 'No hay acceso activo.');
    result.innerHTML = `
        <div class="apps-dev-access-block">
            <div class="card-description">${safeMessage}</div>
            <div class="apps-dev-access-actions">
                <button class="control-btn btn-secondary btn-small" type="button" onclick="appsRequestDevAccess()">Solicitar autorización</button>
            </div>
        </div>
    `;
}

function appsFormatCountdown(ms) {
    const totalSeconds = Math.max(Math.floor(ms / 1000), 0);
    const hours = Math.floor(totalSeconds / 3600);
    const minutes = Math.floor((totalSeconds % 3600) / 60);
    const seconds = totalSeconds % 60;
    if (hours > 0) {
        return `${hours}h ${String(minutes).padStart(2, '0')}m ${String(seconds).padStart(2, '0')}s`;
    }
    return `${String(minutes).padStart(2, '0')}:${String(seconds).padStart(2, '0')}`;
}

function appsStartDevAccessCountdown(expiresAt) {
    const target = document.getElementById('appsDevAccessCountdown');
    if (!target || !expiresAt) return;
    const update = () => {
        const diff = expiresAt - Date.now();
        if (diff <= 0) {
            target.textContent = 'Expirado';
            appsClearDevAccessCountdown();
            return;
        }
        target.textContent = appsFormatCountdown(diff);
    };
    appsClearDevAccessCountdown();
    update();
    appsDevAccessTimer = setInterval(update, 1000);
}

function appsRenderDevAccessResult(session) {
    const result = document.getElementById('appsDevAccessResult');
    if (!result || !session) return;
    const expiresAtValue = session.expiresAt ? new Date(session.expiresAt).toLocaleString('es-ES') : 'N/D';
    const actionsHtml = appsIsDevAccessViewer()
        ? ''
        : `
            <div class="apps-dev-access-actions">
                <button class="control-btn btn-danger btn-small" type="button" onclick="appsRevokeDevAccess()">Revocar acceso</button>
            </div>
        `;
    const altRow = session.urlAlt ? `
        <div class="apps-dev-access-row">
            <div class="apps-dev-access-label">URL directa</div>
            <div class="apps-dev-access-inline">
                <input type="text" id="appsDevAccessAltUrl" readonly>
                <button class="control-btn btn-secondary btn-small" type="button" onclick="appsCopyFromInput('appsDevAccessAltUrl')">Copiar</button>
                <button class="control-btn btn-info btn-small" type="button" onclick="appsOpenDevAccessAlt()">Abrir</button>
            </div>
        </div>
    ` : '';
    result.innerHTML = `
        <div class="apps-dev-access-block">
            <div class="apps-dev-access-row">
                <div class="apps-dev-access-label">URL</div>
                <div class="apps-dev-access-inline">
                    <input type="text" id="appsDevAccessUrl" readonly>
                    <button class="control-btn btn-secondary btn-small" type="button" onclick="appsCopyFromInput('appsDevAccessUrl')">Copiar</button>
                    <button class="control-btn btn-info btn-small" type="button" onclick="appsOpenDevAccess()">Abrir</button>
                </div>
            </div>
            <div class="apps-dev-access-row">
                <div class="apps-dev-access-label">Contraseña</div>
                <div class="apps-dev-access-inline">
                    <input type="text" id="appsDevAccessPassValue" readonly>
                    <button class="control-btn btn-secondary btn-small" type="button" onclick="appsCopyFromInput('appsDevAccessPassValue')">Copiar</button>
                </div>
            </div>
            ${altRow}
            <div class="apps-dev-access-row">
                <div class="apps-dev-access-label">Tiempo restante</div>
                <div class="apps-dev-access-timer" id="appsDevAccessCountdown"></div>
            </div>
            ${actionsHtml}
            <div class="apps-dev-access-expiry">Expira: ${expiresAtValue}</div>
        </div>
    `;
    const urlInput = document.getElementById('appsDevAccessUrl');
    const passInput = document.getElementById('appsDevAccessPassValue');
    if (urlInput) urlInput.value = session.url || '';
    if (passInput) passInput.value = session.password || '';
    const altInput = document.getElementById('appsDevAccessAltUrl');
    if (altInput && session.urlAlt) altInput.value = session.urlAlt || '';
    if (session.expiresAt) {
        appsStartDevAccessCountdown(session.expiresAt);
    }
    const sessionInput = document.getElementById('appsDevAccessSessionId');
    if (sessionInput) {
        sessionInput.value = session.id || '';
    }
    const appId = document.getElementById('appsDevAccessAppId')?.value || '';
    if (appId) {
        renderAppsDevAccessBranch(appId);
    }
}

function appsOpenDevAccessAlt() {
    const input = document.getElementById('appsDevAccessAltUrl');
    const url = input ? input.value : '';
    if (url) {
        window.open(url, '_blank');
    }
}

async function appsRestoreDevAccessSession(appId) {
    let stored = appsGetDevAccessSession(appId);
    const result = document.getElementById('appsDevAccessResult');
    const fetchActiveForApp = async () => {
        const response = await fetch(`${API_BASE}/api/apps-backup/dev-access-active?appId=${encodeURIComponent(appId)}`);
        const data = await response.json();
        if (!data.success || !data.active || !data.session) {
            return null;
        }
        return {
            id: data.session.id || '',
            url: data.session.url || '',
            urlAlt: data.session.urlLocal || '',
            password: data.session.password || '',
            expiresAt: data.session.expiresAt || null
        };
    };
    if (!stored || (stored.expiresAt && Date.now() >= stored.expiresAt)) {
        appsClearDevAccessSession(appId);
        try {
            const active = await fetchActiveForApp();
            if (active) {
                appsSaveDevAccessSession(appId, active);
                stored = active;
            }
        } catch (error) {
            // noop
        }
        if (!stored) {
            if (appsIsDevAccessViewer()) {
                appsRenderDevAccessViewerEmpty('No hay acceso activo.');
            } else if (result) {
                result.innerHTML = '<div class="card-description">No hay acceso activo.</div>';
            }
            return;
        }
    }
    if (result) {
        result.innerHTML = '<div class="card-description">Recuperando acceso activo...</div>';
    }
    appsRenderDevAccessResult(stored);
    try {
        const response = await fetch(`${API_BASE}/api/apps/dev-access/${encodeURIComponent(stored.id)}`);
        const data = await response.json();
        if (!data.success || !data.active) {
            appsClearDevAccessSession(appId);
            let restored = null;
            try {
                restored = await fetchActiveForApp();
            } catch (error) {
                restored = null;
            }
            if (restored) {
                appsSaveDevAccessSession(appId, restored);
                appsRenderDevAccessResult(restored);
            } else if (appsIsDevAccessViewer()) {
                appsRenderDevAccessViewerEmpty('El acceso ya no está activo.');
            } else if (result) {
                result.innerHTML = '<div class="card-description">El acceso ya no está activo.</div>';
            }
            return;
        }
        if (data.session) {
            const merged = {
                ...stored,
                url: data.session.url || stored.url,
                urlAlt: data.session.urlLocal || stored.urlAlt,
                expiresAt: data.session.expiresAt || stored.expiresAt
            };
            appsSaveDevAccessSession(appId, merged);
            appsRenderDevAccessResult(merged);
        }
    } catch (error) {
        // Si no se puede validar, dejamos lo guardado para recuperar la info
    }
}

function appsBuildDevAccessAdminBody() {
    return `
        <form id="appsDevAccessForm" onsubmit="appsCreateDevAccess(event)">
            <input type="hidden" id="appsDevAccessAppId">
            <input type="hidden" id="appsDevAccessSessionId">
            <div class="apps-dev-access-form">
                <label>Tiempo (min):
                    <input type="number" id="appsDevAccessMinutes" min="1" max="1440" value="60">
                </label>
                <label>Ruta del repo (host):
                    <div class="apps-dev-access-repo-select">
                        <input type="text" id="appsDevAccessPath" placeholder="Selecciona una ruta" readonly onclick="appsToggleDevAccessRepoPicker(true)">
                        <button class="control-btn btn-secondary btn-small" type="button" onclick="appsToggleDevAccessRepoPicker()">Explorar</button>
                    </div>
                </label>
                <div class="apps-dev-access-repo-picker" id="appsDevAccessRepoPicker">
                    <input type="text" id="appsDevAccessRepoSearch" placeholder="Buscar repos..." oninput="appsFilterDevAccessRepos()">
                    <div class="apps-dev-access-repo-list" id="appsDevAccessRepoList"></div>
                </div>
                <div class="apps-dev-access-note">La contraseña se autogenera al crear el acceso.</div>
                <div class="apps-dev-access-hide">
                    <div class="apps-dev-access-section-title">Archivos ocultos en la rama</div>
                    <div class="apps-dev-access-hide-grid" id="appsDevAccessHideGrid"></div>
                    <div class="apps-dev-access-hide-custom">
                        <input type="text" id="appsDevAccessHideInput" placeholder="Agregar patrón (ej: config/*.secret.json)">
                        <button class="control-btn btn-secondary btn-small" type="button" onclick="appsAddDevAccessHidden()">Agregar</button>
                    </div>
                    <div class="apps-dev-access-hide-list" id="appsDevAccessHideList"></div>
                    <input type="hidden" id="appsDevAccessHiddenPaths">
                    <div class="apps-dev-access-note">Se aplicará al crear la rama temporal.</div>
                </div>
            </div>
            <div class="form-actions">
                <button class="control-btn btn-primary" type="submit">Crear acceso</button>
                <button class="control-btn btn-secondary" type="button" onclick="closeAppsDevAccessModal()">Cerrar</button>
            </div>
            <div id="appsDevAccessResult" class="apps-dev-access-result"></div>
            <div id="appsDevAccessBranch" class="apps-dev-access-branch"></div>
        </form>
    `;
}

function appsBuildDevAccessViewerBody() {
    return `
        <div class="apps-dev-access-viewer">
            <input type="hidden" id="appsDevAccessAppId">
            <input type="hidden" id="appsDevAccessSessionId">
            <div class="apps-dev-access-note">Acceso VS Code disponible cuando el administrador lo habilite.</div>
            <div id="appsDevAccessResult" class="apps-dev-access-result"></div>
            <div id="appsDevAccessBranch" class="apps-dev-access-branch"></div>
        </div>
    `;
}

function showAppsDevAccessModal(appId, options = {}) {
    const app = appsContainers.find(item => item.id === appId) || (appsState.apps || {})[appId];
    if (!app) {
        showNotification('App no encontrada', 'error');
        return;
    }
    appsDevAccessMode = options.mode === 'viewer' ? 'viewer' : 'admin';
    const isViewer = appsIsDevAccessViewer();
    const modalId = 'appsDevAccessModal';
    let modal = document.getElementById(modalId);
    if (!modal) {
        const modalHtml = `
            <div class="modal-overlay" id="${modalId}" onclick="closeAppsDevAccessModal(event)">
                <div class="modal-content modal-large" onclick="event.stopPropagation()">
                    <div class="modal-header">
                        <h3 id="appsDevAccessTitle">Acceso dev</h3>
                        <button class="modal-close" onclick="closeAppsDevAccessModal()">&times;</button>
                    </div>
                    <div class="modal-body" id="appsDevAccessBody"></div>
                </div>
            </div>
        `;
        document.body.insertAdjacentHTML('beforeend', modalHtml);
        modal = document.getElementById(modalId);
    }
    const body = document.getElementById('appsDevAccessBody');
    if (body) {
        body.innerHTML = isViewer ? appsBuildDevAccessViewerBody() : appsBuildDevAccessAdminBody();
    }
    const title = document.getElementById('appsDevAccessTitle');
    if (title) {
        const label = isViewer ? 'Acceso VS Code' : 'Acceso dev';
        title.textContent = `${label} - ${app.container}`;
    }
    const appIdInput = document.getElementById('appsDevAccessAppId');
    if (appIdInput) {
        appIdInput.value = appId;
    }
    const minutesInput = document.getElementById('appsDevAccessMinutes');
    if (minutesInput) {
        minutesInput.value = 60;
    }
    const sessionInput = document.getElementById('appsDevAccessSessionId');
    if (sessionInput) {
        sessionInput.value = '';
    }
    const result = document.getElementById('appsDevAccessResult');
    if (result) {
        result.innerHTML = '';
    }
    const branchContainer = document.getElementById('appsDevAccessBranch');
    if (branchContainer) {
        branchContainer.innerHTML = '';
    }
    if (!isViewer) {
        appsInitDevAccessRepoPicker(app);
        appsInitDevAccessHiddenPaths(appId);
    } else {
        appsRenderDevAccessViewerEmpty('No hay acceso activo.');
    }
    appsClearDevAccessCountdown();
    modal.classList.add('active');
    appsRestoreDevAccessSession(appId);
    appsRefreshDevAccessBranch(appId);
}

function closeAppsDevAccessModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('appsDevAccessModal');
    if (modal) {
        modal.classList.remove('active');
    }
    appsClearDevAccessCountdown();
}

async function appsCreateDevAccess(event) {
    event.preventDefault();
    const appId = document.getElementById('appsDevAccessAppId').value;
    if (appsIsDevAccessViewer()) {
        showNotification('Acción disponible solo en modo administrador', 'warning');
        return;
    }
    const sessionInput = document.getElementById('appsDevAccessSessionId');
    const minutes = parseInt(document.getElementById('appsDevAccessMinutes').value, 10);
    const pathValue = document.getElementById('appsDevAccessPath').value.trim();
    const hiddenPaths = appsGetDevAccessHiddenPaths(appId);
    if (!Number.isInteger(minutes) || minutes < 1 || minutes > 1440) {
        showNotification('Tiempo inválido (1 a 1440 minutos)', 'warning');
        return;
    }
    if (!isAdminRole()) {
        requestApproval('dev_access_create', {
            appId,
            requestedMinutes: minutes,
            path: pathValue,
            hiddenPaths
        });
        return;
    }
    const result = document.getElementById('appsDevAccessResult');
    if (result) {
        result.innerHTML = '<div class="card-description">Creando acceso...</div>';
    }
    try {
        const stored = await appsCreateDevAccessRequest(appId, minutes, pathValue, hiddenPaths);
        if (sessionInput) {
            sessionInput.value = stored.id || '';
        }
        appsRenderDevAccessResult(stored);
        appsAppendOutput(`Acceso dev creado para ${appId}`, 'info');
    } catch (error) {
        if (result) {
            result.innerHTML = `<div class="card-description" style="color: var(--error-color);">Error: ${error.message}</div>`;
        }
        showNotification(error.message, 'error');
    }
}

async function appsRevokeDevAccess() {
    const appId = document.getElementById('appsDevAccessAppId')?.value || '';
    if (!isAdminRole()) {
        const sessionId = document.getElementById('appsDevAccessSessionId')?.value || '';
        requestApproval('dev_access_revoke', { appId, sessionId });
        return;
    }
    if (appsIsDevAccessViewer()) {
        showNotification('Acción disponible solo en modo administrador', 'warning');
        return;
    }
    const sessionId = document.getElementById('appsDevAccessSessionId')?.value || '';
    const result = document.getElementById('appsDevAccessResult');
    if (!sessionId) {
        showNotification('No hay sesión activa para revocar', 'warning');
        return;
    }
    if (result) {
        result.innerHTML = '<div class="card-description">Revocando acceso...</div>';
    }
    try {
        await appsRevokeDevAccessRequest(appId, sessionId);
        showNotification('Acceso revocado', 'success');
        if (result) {
            result.innerHTML = '<div class="card-description">Acceso revocado.</div>';
        }
        document.getElementById('appsDevAccessSessionId').value = '';
        if (appId) {
            appsClearDevAccessSession(appId);
        }
        appsClearDevAccessCountdown();
        if (appId) {
            await fetchAppsDevBranches();
            renderAppsDevAccessBranch(appId);
        }
    } catch (error) {
        if (result) {
            result.innerHTML = `<div class="card-description" style="color: var(--error-color);">Error: ${error.message}</div>`;
        }
        showNotification(error.message, 'error');
    }
}

async function appsDeployTest(appId) {
    const select = document.getElementById(`apps-deploy-${appId}`);
    const vmName = select ? select.value : '';
    if (!isAdminRole()) {
        requestApproval('deploy_test', {
            source: 'apps',
            appId,
            vmName: vmName && vmName !== 'random' ? vmName : ''
        });
        return;
    }
    try {
        const result = await appsDeployTestRequest(appId, vmName);
        appsAppendOutput(`Despliegue test en ${result.vmName}: ${result.output || 'OK'}`, 'info');
    } catch (error) {
        appsAppendOutput(error.message, 'error');
        showNotification(error.message, 'error');
    }
}

function renderAppsPanel() {
    const content = document.getElementById('appsContent');
    if (!content) return;
    const favorites = new Set(appsState.favorites || []);
    const categories = appsState.categories || [];
    const pool = appsState.testPool || [];

    const favoriteApps = appsContainers.filter(app => favorites.has(app.id));
    const categoryApps = (categoryId) => appsContainers.filter(app => getAppCategoryId(app.id) === categoryId);
    const uncategorizedApps = appsContainers.filter(app => !getAppCategoryId(app.id));

    const vms = getAllVmsList();
    const poolOptions = pool.map(vm => `<option value="${vm}">${vm}</option>`).join('');
    const onlinePool = vms.filter(vm => pool.includes(vm.name) && vm.status === 'online').length;
    content.innerHTML = `
        <div class="apps-header">
            <h2>${renderIcon('box', 'icon-sm')} Apps(Admin)</h2>
            <div class="apps-header-actions">
                <button class="control-btn btn-primary" onclick="loadAppsData()">Actualizar</button>
                <button class="control-btn btn-secondary" onclick="appsCreateCategory()">+ Categoría</button>
            </div>
        </div>

        <div class="apps-section apps-pool-section">
            <div class="apps-pool-head">
                <div class="apps-section-title">Pool de test</div>
                <div class="apps-pool-summary">
                    <span class="apps-pool-chip">Seleccionadas: ${pool.length}</span>
                    <span class="apps-pool-chip is-online">Online: ${onlinePool}</span>
                    <span class="apps-pool-chip">Total VMs: ${vms.length}</span>
                </div>
            </div>
            <div class="apps-pool">
                ${vms.length ? vms.map(vm => `
                    <div class="apps-pool-item ${pool.includes(vm.name) ? 'is-selected' : ''}">
                        <button class="apps-star ${pool.includes(vm.name) ? 'active' : ''}" onclick="appsToggleTestPool('${vm.name}')">${renderIcon('star', 'icon-sm')}</button>
                        <span class="apps-pool-name">${vm.name}</span>
                        <span class="badge ${vm.status === 'online' ? 'badge-success' : 'badge-warning'}">${vm.status}</span>
                    </div>
                `).join('') : '<div class="card-description">No hay VMs</div>'}
            </div>
        </div>

        <div class="apps-section">
            <div class="apps-section-title">Favoritas</div>
            <div class="apps-grid">
                ${favoriteApps.length ? favoriteApps.map(app => renderAppCard(app, poolOptions, categories)).join('') : '<div class="card-description">Sin favoritas</div>'}
            </div>
        </div>

        <div class="apps-section">
            <div class="apps-section-title">Categorías</div>
            <div class="apps-categories">
                ${categories.length ? categories.map(cat => renderCategoryCard(cat, categoryApps(cat.id), poolOptions, categories)).join('') : '<div class="card-description">Sin categorías</div>'}
            </div>
        </div>

        <div class="apps-section">
            <div class="apps-section-title">Sin categoría</div>
            <div class="apps-grid">
                ${uncategorizedApps.length ? uncategorizedApps.map(app => renderAppCard(app, poolOptions, categories)).join('') : '<div class="card-description">Sin apps</div>'}
            </div>
        </div>

        <pre class="apps-output" id="apps-output"></pre>
    `;
}

function renderCategoryCard(category, apps, poolOptions, categories) {
    const open = appsCategoryOpen[category.id];
    return `
        <div class="apps-category-card">
            <div class="apps-category-header" onclick="appsToggleCategory('${category.id}')">
                <div class="apps-category-title">${renderIcon('folder', 'icon-sm')} ${category.name}</div>
                <div class="apps-category-count">${apps.length}</div>
            </div>
            ${open ? `<div class="apps-grid">${apps.map(app => renderAppCard(app, poolOptions, categories)).join('')}</div>` : ''}
        </div>
    `;
}

function renderAppCard(app, poolOptions, categories) {
    const isFav = isFavoriteApp(app.id);
    const categoryId = getAppCategoryId(app.id);
    return `
        <div class="apps-card">
            <div class="apps-card-header">
                <div>
                    <div class="apps-card-title">${app.container}</div>
                    <div class="apps-card-subtitle">${app.hostId} · ${app.image}</div>
                </div>
                <button class="apps-star ${isFav ? 'active' : ''}" onclick="appsToggleFavorite('${app.id}')">${renderIcon('star', 'icon-sm')}</button>
            </div>
            <div class="apps-card-meta">Estado: ${app.status || 'N/A'}</div>
            <div class="apps-card-actions">
                <button class="control-btn btn-success apps-action-btn icon-tooltip" data-label="Iniciar" title="Iniciar" aria-label="Iniciar" onclick="appsDockerControl('${app.id}', 'start')">${renderIcon('play', 'icon-sm')}</button>
                <button class="control-btn btn-warning apps-action-btn icon-tooltip" data-label="Reiniciar" title="Reiniciar" aria-label="Reiniciar" onclick="appsDockerControl('${app.id}', 'restart')">${renderIcon('refresh', 'icon-sm')}</button>
                <button class="control-btn btn-danger apps-action-btn icon-tooltip" data-label="Detener" title="Detener" aria-label="Detener" onclick="appsDockerControl('${app.id}', 'stop')">${renderIcon('power', 'icon-sm')}</button>
                <button class="control-btn btn-secondary apps-action-btn icon-tooltip" data-label="Logs" title="Logs" aria-label="Logs" onclick="appsDockerLogs('${app.id}')">${renderIcon('list', 'icon-sm')}</button>
                <button class="control-btn btn-info apps-action-btn icon-tooltip" data-label="Acceso dev" title="Acceso dev" aria-label="Acceso dev" onclick="showAppsDevAccessModal('${app.id}')">${renderIcon('vscode', 'icon-sm')}</button>
            </div>
            <div class="apps-card-inputs">
                <label>Categoría:
                    <select onchange="appsAssignCategory('${app.id}', this.value)">
                        <option value="">Sin categoría</option>
                        ${(categories || []).map(cat => `<option value="${cat.id}" ${cat.id === categoryId ? 'selected' : ''}>${cat.name}</option>`).join('')}
                    </select>
                </label>
            </div>
            <div class="apps-card-deploy">
                <select id="apps-deploy-${app.id}">
                    <option value="random">Random (pool)</option>
                    ${poolOptions}
                </select>
                <button class="control-btn btn-primary apps-action-btn icon-tooltip" data-label="Desplegar" title="Desplegar" aria-label="Desplegar" onclick="appsDeployTest('${app.id}')">${renderIcon('rocket', 'icon-sm')}</button>
            </div>
        </div>
    `;
}
