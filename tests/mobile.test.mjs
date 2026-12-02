import test from 'node:test';
import assert from 'node:assert/strict';
import {appMessage, isNativeApp} from '../src/mobile.js';

const id = '11111111-1111-4111-8111-111111111111';
test('native layout requires the working app bridge and sends no message', () => {
  assert.equal(isNativeApp(null), false);
  assert.equal(isNativeApp({}), false);
  assert.equal(isNativeApp({postMessage: 'not a function'}), false);
  const messages = [];
  assert.equal(isNativeApp({postMessage: value => messages.push(value)}), true);
  assert.deepEqual(messages, []);
});
test('site sends export messages without reopening a login', () => {
  const messages = [];
  globalThis.RamosApp = {postMessage: text => messages.push(JSON.parse(text))};
  try {
    assert.equal(appMessage({action: 'export', name: 'logs.txt', text: 'teste'}), true);
    assert.deepEqual(messages, [{action: 'export', name: 'logs.txt', text: 'teste'}]);
  } finally { delete globalThis.RamosApp; }
});
