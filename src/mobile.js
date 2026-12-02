export function isNativeApp(bridge = globalThis.RamosApp) {
  return typeof bridge?.postMessage === 'function';
}

export function appMessage(message) {
  const bridge = globalThis.RamosApp;
  if (!isNativeApp(bridge)) return false;
  bridge.postMessage(JSON.stringify(message));
  return true;
}
