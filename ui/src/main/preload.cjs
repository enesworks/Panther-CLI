const { contextBridge, ipcRenderer } = require('electron');

if (contextBridge && contextBridge.exposeInMainWorld) {
  contextBridge.exposeInMainWorld('panter', {
    getStatus: () => ipcRenderer.invoke('api:getStatus'),
    startService: () => ipcRenderer.invoke('api:startService'),
    stopService: () => ipcRenderer.invoke('api:stopService'),
    updateConfig: (cfg) => ipcRenderer.invoke('api:updateConfig', cfg),
    setSmartMode: (enable) => ipcRenderer.invoke('api:setSmartMode', enable),
    resolveDNS: (domain) => ipcRenderer.invoke('api:resolveDNS', domain),
    hideWindow: () => ipcRenderer.send('window:hide'),
    quitApp: () => ipcRenderer.send('app:quit'),

    getAutoStart: () => ipcRenderer.invoke('app:getAutoStart'),
    setAutoStart: (enable) => ipcRenderer.invoke('app:setAutoStart', enable),
    getSettings: () => ipcRenderer.invoke('app:getSettings'),
    saveSettings: (settings) => ipcRenderer.invoke('app:saveSettings', settings),
  });
}