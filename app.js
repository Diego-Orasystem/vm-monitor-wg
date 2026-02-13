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

let appsState = { apps: {}, favorites: [], categories: [], testPool: [] };
let appsContainers = [];
let appsCategoryOpen = {};
let appsDeployTargets = {};

const WG_DEVOPS_DEMO_CONFIG = {
    vmName: 'sapflowfront',
    host: '10.90.0.176',
    user: 'develop',
    password: 'V3l0#Tux_C0d3r!',
    sudoPassword: 'V3l0#Tux_C0d3r!',
    repoPath: '/home/develop/github-minio',
    composeFile: '/home/develop/github-minio/docker-compose.yml',
    container: 'github-minio-minio-1'
};
let wgDemoLastPid = null;
let wgDemoSelectedContainer = '';

// Inicialización
document.addEventListener('DOMContentLoaded', async () => {
    updateTimestamp();
    setInterval(updateTimestamp, 1000);
    await loadRealData();
    renderLayer0();
});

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
        html += `<span class="breadcrumb-item ${currentLayer === 1 ? 'active' : ''}" onclick="goToLayer(1)">VMs</span>`;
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
                            ⚠️
                        </span>
                    ` : ''}
                    ${isOffline ? `
                        <button class="sidebar-start-btn" onclick="event.stopPropagation(); controlVM('${vm.name}', 'start')" title="Iniciar VM">
                            ▶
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
                                ℹ️ Info
                            </button>
                            <span class="card-badge ${kvm.status === 'online' ? 'badge-success' : 'badge-warning'}">${kvm.status}</span>
                        </div>
                    </div>
                    <div class="card-description">${kvm.description || 'Sin descripción'}</div>
                    <div class="card-meta">
                        <span>IP: ${kvm.ip || 'N/A'}</span>
                        <span>→</span>
                    </div>
                    <div class="card-meta">
                        <span>CPU: ${kvm.cpu || 'N/A'}</span>
                        <span>RAM: ${kvm.ram || 'N/A'}</span>
                    </div>
                    <div style="margin-top: 12px; padding-top: 12px; border-top: 1px solid var(--border-color);">
                        <button class="control-btn btn-primary" style="width: 100%;" onclick="event.stopPropagation(); selectKVM('${kvm.id}', ${index})">
                            Ver Máquinas Virtuales →
                        </button>
                    </div>
                </div>
            `).join('')}
        </div>
    `;
}

// Seleccionar KVM
function selectKVM(kvmId, tabIndex) {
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
    
    if (vms.length === 0) {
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
                </div>
            `).join('')}
        </div>
    `;
    
    // Si hay VMs, seleccionar el primero automáticamente
    if (vms.length > 0) {
        selectVM(vms[0].id || vms[0].name, 0);
    }
}

// Ir a Capa 1: Máquinas Virtuales (compatibilidad)
function goToLayer1(vmId) {
    currentVM = vmId;
    currentLayer = 1;
    goToLayer(1);
    selectVM(vmId, 0);
}

// Seleccionar VM
async function selectVM(vmId, tabIndex) {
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
                    icon: '💾',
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
                icon: '👻',
                title: 'Discos Fantasma Detectados',
                message: `Se encontraron ${ghostDisks.length} disco(s) fantasma(s) (creados pero no formateados ni en uso): ${ghostDisks.map(d => d.target).join(', ')}`
            });
        }
        
        if (unformattedDisks.length > 0) {
            alerts.push({
                type: 'warning',
                icon: '💿',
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
                    <div class="alert-icon-large">${alert.icon}</div>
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
                        ⚠️ Discos Fantasma (Creados pero no formateados ni en uso)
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
                                    ${disk.mounted ? '<span class="detail-badge detail-badge-danger">⚠️ Montado sin formato</span>' : '<span class="detail-badge">No montado</span>'}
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
                    ⏻ Apagar
                </button>
                <button class="control-btn btn-danger" onclick="controlVM('${vm.name}', 'destroy')" title="Forzar apagado">
                    ⚠ Forzar Apagado
                </button>
                <button class="control-btn btn-info" onclick="controlVM('${vm.name}', 'reboot')" title="Reiniciar VM">
                    ↻ Reiniciar
                </button>
                <button class="control-btn btn-secondary" onclick="controlVM('${vm.name}', 'suspend')" title="Suspender VM">
                    ⏸ Suspender
                </button>
            ` : `
                <button class="control-btn btn-success" onclick="controlVM('${vm.name}', 'start')" title="Iniciar VM">
                    ▶ Iniciar
                </button>
                ${vm.status === 'suspended' ? `
                    <button class="control-btn btn-info" onclick="controlVM('${vm.name}', 'resume')" title="Reanudar VM">
                        ▶ Reanudar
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
            <div style="font-size: 22px; margin-bottom: 6px;">🧭</div>
            <div style="font-weight: 600; margin-bottom: 4px;">Información y control</div>
            <div style="font-size: 12px; color: var(--text-secondary);">Detalles, control y ajustes</div>
        </button>
        <button class="modal-trigger-btn" onclick="showVMProcessModal('${vm.name}')">
            <div style="font-size: 22px; margin-bottom: 6px;">🧪</div>
            <div style="font-weight: 600; margin-bottom: 4px;">Procesos y servicios</div>
            <div style="font-size: 12px; color: var(--text-secondary);">Tabla de procesos y acciones</div>
        </button>
        <button class="modal-trigger-btn" onclick="showDeployModal('${vm.name}')">
            <div style="font-size: 22px; margin-bottom: 6px;">🚀</div>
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
                        <div style="font-size: 24px; margin-bottom: 8px;">💾</div>
                        <div style="font-weight: 600; margin-bottom: 4px;">Almacenamiento</div>
                        <div style="font-size: 12px; color: var(--text-secondary);">
                            ${storageCount} elemento${storageCount !== 1 ? 's' : ''} disponible${storageCount !== 1 ? 's' : ''}
                        </div>
                    </button>
                    <button class="modal-trigger-btn" onclick="showNetworkModal('${vm.name}')">
                        <div style="font-size: 24px; margin-bottom: 8px;">🌐</div>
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
                ${isVmOnline ? '<p class="settings-warning">⚠ La VM debe estar apagada para cambiar el número de vCPUs.</p>' : ''}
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

// Mostrar/ocultar loading overlay
function showLoadingOverlay(message) {
    const overlay = document.getElementById('loadingOverlay');
    const text = overlay.querySelector('.loading-text');
    if (overlay) {
        if (text && message) text.textContent = message;
        overlay.classList.add('active');
    }
}

function hideLoadingOverlay() {
    const overlay = document.getElementById('loadingOverlay');
    if (overlay) {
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
            goToLayer(1);
            renderVMsForKVM(currentKVM);
        } else {
            renderLayer0();
        }
    } else {
        goToLayer(layerNumber);
    }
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
                        ⚠️ Discos Fantasma (Creados pero no formateados ni en uso)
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
                                    ${disk.mounted ? '<span class="detail-badge detail-badge-danger">⚠️ Montado sin formato</span>' : '<span class="detail-badge">No montado</span>'}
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
    // Limpiar intervalos de otras secciones
    if (metricsUpdateInterval) {
        clearInterval(metricsUpdateInterval);
        metricsUpdateInterval = null;
    }
    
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
                ➕ Crear Nueva Red
            </button>
        </div>
        ${hasServers ? `
            <div class="openvpn-grid">
                ${servers.map(server => renderOpenVPNServerCard(server)).join('')}
            </div>
        ` : `
            <div class="card-description" style="text-align: center; padding: 40px;">
                <div style="font-size: 48px; margin-bottom: 16px;">🔐</div>
                <div style="font-size: 18px; margin-bottom: 8px; color: var(--text-primary);">No hay redes WireGuard configuradas</div>
                <div style="font-size: 14px; color: var(--text-secondary); margin-bottom: 20px;">
                    Crea tu primera red para comenzar a gestionar dispositivos
                </div>
                <button class="control-btn btn-success" onclick="showCreateServerModal()">
                    ➕ Crear Primera Red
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
    
    const demoPanel = document.getElementById('wg-devops-demo-panel');
    const serversContainer = document.getElementById('wg-servers-list');
    const serversHtml = renderWireGuardServersHtml(servers);
    if (demoPanel && serversContainer) {
        serversContainer.innerHTML = serversHtml;
        return;
    }

    contentArea.innerHTML = `
        ${renderWireGuardDevOpsDemo()}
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
            return `<span style="color: var(--success-color); font-weight: 600;">🟢 Hace ${seconds}s</span>`;
        }
    } else if (handshakeLower.includes('minute')) {
        const minutes = parseInt(handshakeLower.match(/(\d+)\s*minute/)?.[1] || '0');
        if (minutes < 5) {
            return `<span style="color: var(--warning-color);">🟡 Hace ${minutes}min</span>`;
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
    const statusIcon = server.isUp ? '🟢' : '⚫';
    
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
    
        return `
        <div class="openvpn-card">
            <div class="openvpn-card-header">
                <div class="openvpn-card-title">
                    <span class="openvpn-icon">🔐</span>
                    <span>${server.name}</span>
                </div>
                <div style="display: flex; align-items: center; gap: 8px;">
                    <span class="card-badge ${statusClass}">${statusIcon} ${statusText}</span>
                    <button class="info-btn" onclick="showOpenVPNServerDetails('${server.name}')" title="Ver detalles">ℹ️</button>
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
                            ${server.clients.slice(0, 3).map(client => {
                                const isConnected = client.isConnected;
                                return `
                                <div class="openvpn-peer-preview" style="border-left: 3px solid ${isConnected ? 'var(--success-color)' : 'var(--text-secondary)'};">
                                    <div style="display: flex; align-items: center; gap: 8px; flex: 1;">
                                        <span style="font-size: 10px;">${isConnected ? '🟢' : '⚫'}</span>
                                        <span class="openvpn-peer-key-small">${client.name}</span>
                                        ${isConnected ? '<span style="font-size: 10px; color: var(--success-color);">●</span>' : ''}
                                    </div>
                                    <div style="display: flex; gap: 4px;">
                                        <button class="peer-download-btn" onclick="showDownloadPeerConfigModal('${server.name}', ${JSON.stringify(server).replace(/"/g, '&quot;')}, ${JSON.stringify(client).replace(/"/g, '&quot;')})" title="Descargar configuración">⬇️</button>
                                        <button class="peer-edit-btn" onclick="showEditClientModal('${server.name}', '${client.name.replace(/'/g, "\\'")}', ${JSON.stringify(client).replace(/"/g, '&quot;')})" title="Editar cliente">✏️</button>
                                        <button class="peer-remove-btn" onclick="removeOpenVPNClient('${server.name}', '${(client.publicKey || client.name).replace(/'/g, "\\'")}')" title="Eliminar dispositivo">🗑️</button>
                                    </div>
                                </div>
                            `;
                            }).join('')}
                            ${totalClients > 3 ? `<div class="openvpn-peer-more">+${totalClients - 3} más</div>` : ''}
                        </div>
                    ` : `
                        <div class="openvpn-no-peers">
                            <span>Sin clientes configurados</span>
                        </div>
                    `}
                </div>
                
                <div class="openvpn-actions">
                    <button class="control-btn btn-primary" onclick="showAddClientModal('${server.name}')" title="Agregar cliente">
                        ➕ Agregar Cliente
                    </button>
                    ${server.isUp ? `
                        <button class="control-btn btn-warning" onclick="controlOpenVPNServer('${server.name}', 'down')" title="Desactivar red">
                            ⏻ Desactivar
                        </button>
                    ` : `
                        <button class="control-btn btn-success" onclick="controlOpenVPNServer('${server.name}', 'up')" title="Activar red">
                            ▶ Activar
                        </button>
                    `}
                    <button class="control-btn btn-info" onclick="showOpenVPNServerDetails('${server.name}')" title="Ver detalles">
                        ℹ️ Detalles
                    </button>
                    <button class="control-btn btn-danger" onclick="deleteOpenVPNServer('${server.name}')" title="Eliminar red">
                        🗑️ Eliminar
                    </button>
                </div>
                </div>
            </div>
        `;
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
                    <span style="font-size: 16px;">${isConnected ? '🟢' : '⚫'}</span>
                    <span class="openvpn-peer-key">${peer.publicKey.substring(0, 20)}...</span>
                    ${isConnected ? '<span class="card-badge badge-success" style="font-size: 10px; padding: 2px 6px;">Conectado</span>' : '<span class="card-badge badge-secondary" style="font-size: 10px; padding: 2px 6px;">Desconectado</span>'}
                </div>
                <div style="display: flex; gap: 4px;">
                    <button class="peer-download-btn" onclick="showDownloadPeerConfigModal('${iface.name}', ${JSON.stringify(iface).replace(/"/g, '&quot;')}, ${JSON.stringify(peer).replace(/"/g, '&quot;')})" title="Descargar configuración del cliente">⬇️</button>
                    <button class="peer-edit-btn" onclick="showEditPeerModal('${iface.name}', '${peer.publicKey.replace(/'/g, "\\'")}', ${JSON.stringify(peer).replace(/"/g, '&quot;')})" title="Editar dispositivo">✏️</button>
                    <button class="peer-remove-btn" onclick="removeOpenVPNClient('${iface.name}', '${peer.publicKey.replace(/'/g, "\\'")}')" title="Eliminar dispositivo">🗑️</button>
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
                    <div><strong>RX:</strong> ${formatBytes(peer.transferRx || 0)} ${peer.transferRx > 0 ? '<span style="color: var(--success-color); font-size: 10px;">●</span>' : ''}</div>
                    <div><strong>TX:</strong> ${formatBytes(peer.transferTx || 0)} ${peer.transferTx > 0 ? '<span style="color: var(--success-color); font-size: 10px;">●</span>' : ''}</div>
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
                                ${iface.isUp ? '🟢 Activa' : '⚫ Inactiva'}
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
                                        🔑 Verificar
                                    </button>
                                </div>
                                <small style="color: var(--text-secondary);">Las claves se generan automáticamente al crear la red. No es necesario completar este campo.</small>
                            </div>
                            <div class="form-actions">
                                <button type="button" class="control-btn btn-secondary" onclick="closeCreateInterfaceModal()">
                                    Cancelar
                                </button>
                                <button type="submit" class="control-btn btn-success">
                                    ➕ Crear Red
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
                                    ➕ Agregar Dispositivo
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
                                    💾 Guardar Cambios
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
                            <strong>📋 Instrucciones:</strong>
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
                                       value="${peerData.endpoint || ''}">
                                <small style="color: var(--text-secondary);">IP pública o dominio del servidor con el puerto. Si está vacío, se usará el valor configurado en el peer.</small>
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
                                    ⬇️ Descargar .conf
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
    document.getElementById('downloadPeerServerEndpoint').value = peerData.endpoint || '';
    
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
    document.getElementById('downloadPeerAllowedIPs').value = peerData.allowedIPs ? peerData.allowedIPs.join(', ') : '0.0.0.0/0';
    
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
        closeDownloadPeerConfigModal();
    }
});

// Mostrar modal de almacenamiento
function showStorageModal(vmName) {
    if (!currentVMStorageData) {
        showNotification('No hay datos de almacenamiento disponibles', 'error');
        return;
    }
    
    const modal = document.getElementById('storageModal');
    const modalTitle = document.getElementById('storageModalTitle');
    const modalBody = document.getElementById('storageModalBody');
    
    if (!modal || !modalTitle || !modalBody) return;
    
    modalTitle.textContent = `Almacenamiento - ${vmName}`;
    
    const { disks, pools, volumes } = currentVMStorageData;
    const storageHtml = renderStorageInfo(disks, pools, volumes);
    
    modalBody.innerHTML = storageHtml;
    modal.classList.add('active');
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

// ==================== MODULO APPS ====================

function showAppsPanel() {
    if (metricsUpdateInterval) {
        clearInterval(metricsUpdateInterval);
        metricsUpdateInterval = null;
    }
    if (openvpnUpdateInterval) {
        clearInterval(openvpnUpdateInterval);
        openvpnUpdateInterval = null;
    }
    document.querySelectorAll('.content-panel').forEach(panel => {
        panel.classList.add('hidden');
    });
    const appsPanel = document.getElementById('appsPanel');
    if (appsPanel) {
        appsPanel.classList.remove('hidden');
        loadAppsData();
    }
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
        showLoadingOverlay('Cargando Apps...');
        await fetchAppsState();
        await fetchAppsContainers();
        renderAppsPanel();
    } catch (error) {
        const content = document.getElementById('appsContent');
        if (content) {
            content.innerHTML = `<div class="card-description" style="color: var(--error-color);">Error cargando Apps: ${error.message}</div>`;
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

async function appsDockerExec(appId) {
    try {
        const input = document.getElementById(`apps-exec-${appId}`);
        const command = input ? input.value.trim() : '';
        if (!command) {
            showNotification('Ingresa un comando', 'warning');
            return;
        }
        const response = await fetch(`${API_BASE}/api/apps/docker/exec`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ appId, command })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'Error exec');
        appsAppendOutput(data.output || '', 'info');
    } catch (error) {
        appsAppendOutput(error.message, 'error');
        showNotification(error.message, 'error');
    }
}

function appsGenerateDevAccessPassword() {
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
    let value = '';
    for (let i = 0; i < 12; i += 1) {
        value += alphabet[Math.floor(Math.random() * alphabet.length)];
    }
    return value;
}

function appsRegenerateDevPassword() {
    const input = document.getElementById('appsDevAccessPassword');
    if (input) {
        input.value = appsGenerateDevAccessPassword();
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

function appsOpenDevAccess() {
    const input = document.getElementById('appsDevAccessUrl');
    const url = input ? input.value : '';
    if (url) {
        window.open(url, '_blank');
    }
}

function showAppsDevAccessModal(appId) {
    const app = appsContainers.find(item => item.id === appId) || (appsState.apps || {})[appId];
    if (!app) {
        showNotification('App no encontrada', 'error');
        return;
    }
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
                    <div class="modal-body">
                        <form id="appsDevAccessForm" onsubmit="appsCreateDevAccess(event)">
                            <input type="hidden" id="appsDevAccessAppId">
                            <div class="apps-dev-access-form">
                                <label>Tiempo (min):
                                    <input type="number" id="appsDevAccessMinutes" min="1" max="1440" value="60">
                                </label>
                                <label>Ruta del repo (host):
                                    <input type="text" id="appsDevAccessPath" placeholder="/ruta/del/repo">
                                </label>
                                <label>Contraseña temporal:
                                    <div class="apps-dev-access-inline">
                                        <input type="text" id="appsDevAccessPassword">
                                        <button class="control-btn btn-secondary btn-small" type="button" onclick="appsRegenerateDevPassword()">Regenerar</button>
                                    </div>
                                </label>
                            </div>
                            <div class="form-actions">
                                <button class="control-btn btn-primary" type="submit">Crear acceso</button>
                                <button class="control-btn btn-secondary" type="button" onclick="closeAppsDevAccessModal()">Cerrar</button>
                            </div>
                            <div id="appsDevAccessResult" class="apps-dev-access-result"></div>
                        </form>
                    </div>
                </div>
            </div>
        `;
        document.body.insertAdjacentHTML('beforeend', modalHtml);
        modal = document.getElementById(modalId);
    }
    const title = document.getElementById('appsDevAccessTitle');
    if (title) {
        title.textContent = `Acceso dev - ${app.container}`;
    }
    document.getElementById('appsDevAccessAppId').value = appId;
    document.getElementById('appsDevAccessMinutes').value = 60;
    document.getElementById('appsDevAccessPath').value = app.repoPath || '';
    document.getElementById('appsDevAccessPassword').value = appsGenerateDevAccessPassword();
    const result = document.getElementById('appsDevAccessResult');
    if (result) {
        result.innerHTML = '';
    }
    modal.classList.add('active');
}

function closeAppsDevAccessModal(event) {
    if (event && event.target !== event.currentTarget) {
        return;
    }
    const modal = document.getElementById('appsDevAccessModal');
    if (modal) {
        modal.classList.remove('active');
    }
}

async function appsCreateDevAccess(event) {
    event.preventDefault();
    const appId = document.getElementById('appsDevAccessAppId').value;
    const minutes = parseInt(document.getElementById('appsDevAccessMinutes').value, 10);
    const pathValue = document.getElementById('appsDevAccessPath').value.trim();
    const password = document.getElementById('appsDevAccessPassword').value.trim();
    if (!Number.isInteger(minutes) || minutes < 1 || minutes > 1440) {
        showNotification('Tiempo inválido (1 a 1440 minutos)', 'warning');
        return;
    }
    const result = document.getElementById('appsDevAccessResult');
    if (result) {
        result.innerHTML = '<div class="card-description">Creando acceso...</div>';
    }
    try {
        const response = await fetch(`${API_BASE}/api/apps/dev-access`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ appId, minutes, path: pathValue, password })
        });
        const data = await response.json();
        if (!data.success) throw new Error(data.error || 'Error creando acceso');
        const expiresAt = data.expiresAt ? new Date(data.expiresAt).toLocaleString('es-ES') : 'N/D';
        if (result) {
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
                    <div class="apps-dev-access-expiry">Expira: ${expiresAt}</div>
                </div>
            `;
            const urlInput = document.getElementById('appsDevAccessUrl');
            const passInput = document.getElementById('appsDevAccessPassValue');
            if (urlInput) urlInput.value = data.url || '';
            if (passInput) passInput.value = data.password || '';
        }
        appsAppendOutput(`Acceso dev creado para ${appId}`, 'info');
    } catch (error) {
        if (result) {
            result.innerHTML = `<div class="card-description" style="color: var(--error-color);">Error: ${error.message}</div>`;
        }
        showNotification(error.message, 'error');
    }
}

async function appsDeployTest(appId) {
    try {
        const select = document.getElementById(`apps-deploy-${appId}`);
        const vmName = select ? select.value : '';
        if (!appsState.testPool || appsState.testPool.length === 0) {
            showNotification('Pool de test vacío', 'warning');
            return;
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
        if (!data.success) throw new Error(data.error || 'Error en despliegue');
        appsAppendOutput(`Despliegue test en ${data.result.vmName}: ${data.result.output || 'OK'}`, 'info');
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

    content.innerHTML = `
        <div class="apps-header">
            <h2>📦 Apps</h2>
            <div class="apps-header-actions">
                <button class="control-btn btn-primary" onclick="loadAppsData()">Actualizar</button>
                <button class="control-btn btn-secondary" onclick="appsCreateCategory()">+ Categoría</button>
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

        <div class="apps-section">
            <div class="apps-section-title">Pool de test</div>
            <div class="apps-pool">
                ${vms.length ? vms.map(vm => `
                    <div class="apps-pool-item">
                        <button class="apps-star ${pool.includes(vm.name) ? 'active' : ''}" onclick="appsToggleTestPool('${vm.name}')">★</button>
                        <span>${vm.name}</span>
                        <span class="badge ${vm.status === 'online' ? 'badge-success' : 'badge-warning'}">${vm.status}</span>
                    </div>
                `).join('') : '<div class="card-description">No hay VMs</div>'}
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
                <div class="apps-category-title">📁 ${category.name}</div>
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
                <button class="apps-star ${isFav ? 'active' : ''}" onclick="appsToggleFavorite('${app.id}')">★</button>
            </div>
            <div class="apps-card-meta">Estado: ${app.status || 'N/A'}</div>
            <div class="apps-card-actions">
                <button class="control-btn btn-success" onclick="appsDockerControl('${app.id}', 'start')">Iniciar</button>
                <button class="control-btn btn-danger" onclick="appsDockerControl('${app.id}', 'stop')">Detener</button>
                <button class="control-btn btn-warning" onclick="appsDockerControl('${app.id}', 'restart')">Restart</button>
                <button class="control-btn btn-secondary" onclick="appsDockerLogs('${app.id}')">Logs</button>
                <button class="control-btn btn-secondary" onclick="appsDockerExec('${app.id}')">Exec</button>
                <button class="control-btn btn-info" onclick="showAppsDevAccessModal('${app.id}')">Acceso dev</button>
            </div>
            <div class="apps-card-inputs">
                <label>Exec:
                    <input id="apps-exec-${app.id}" type="text" value="ls /">
                </label>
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
                <button class="control-btn btn-primary" onclick="appsDeployTest('${app.id}')">Desplegar test</button>
            </div>
        </div>
    `;
}
