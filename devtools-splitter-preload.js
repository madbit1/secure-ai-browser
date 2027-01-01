const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('dtSplit', {
  down: () => ipcRenderer.send('dt-split-down'),
  move: () => ipcRenderer.send('dt-split-move'),
  up: () => ipcRenderer.send('dt-split-up'),
  close: () => ipcRenderer.send('dt-split-close')
});
