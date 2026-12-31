const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function renderer() {
    const messages = [];
    const frames = [];
    const inputs = { 'ping-target': 'localhost', 'ping-interval': '0.001', 'ping-size': '64', 'ping-count': '0' };
    const chart = { data: { labels: [], datasets: [{ data: [] }] }, update() {} };
    const state = { charts: { ping: chart }, chartDirty: {}, activeTab: 'ping', pingMode: 'single' };
    let now = 10000;
    const window = {
        __TAURI__: { core: { invoke: async () => { throw new Error('disk full'); } }, event: { listen: async () => {} } },
        NTT: {
            StateManager: state, CONFIG: { PING_MAX_POINTS: 50 }, Prefs: { save() {} },
            UIController: { syncGlobalStatus() {} }, showToast: msg => messages.push(msg),
            calcPercentile: () => null, csvCell: String, timestampSlug: () => 'test',
            downloadFile: (_, text) => { window.csv = text; }
        }
    };
    const context = vm.createContext({
        window, document: { getElementById: id => id in inputs ? { value: inputs[id] } : null },
        requestAnimationFrame: cb => frames.push(cb), Date: class extends Date { static now() { return now; } }
    });
    for (const file of ['bridge.js', 'renderer/ping.js']) {
        vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'frontend', file), 'utf8'), context);
    }
    window.api.startPing = () => {};
    const ping = window.PingModule;
    ping.toggle();
    ping.handleStatus({ running: true, runId: 5 });
    return { ping, state, chart, messages, window, inputs, frames, tick: () => now++ };
}

test('快 Ping 后台运行时限制采样内存，保留完整统计与最后一帧', () => {
    const { ping, state, chart, tick, frames } = renderer();
    for (let seq = 1; seq <= 5000; ++seq) {
        ping.handleSample({ runId: 5, seq, status: 'ok', rtt: 2 });
        tick();
    }
    assert.equal(state.pingStats.sent, 5000);
    assert.equal(state.pingStats.count, 5000);
    assert.equal(ping.samples.length, 1000);
    assert.ok(ping.sampleTimes.length <= 1050);
    assert.equal(chart.data.labels.length, 50);
    assert.equal(frames.length, 1);
    frames.shift()();
    ping.handleSample({ runId: 5, seq: 5001, status: 'timeout' });
    assert.equal(chart.data.datasets[0].data.at(-1), null);
    assert.equal(state.pingStats.lost, 1);
});

test('乱序回复导出保留真实序号、原始目标，忽略旧任务', async () => {
    const { ping, inputs, window } = renderer();
    ping.handleSample({ runId: 4, seq: 3, status: 'ok', rtt: 1 });
    ping.handleSample({ runId: 5, seq: 2, timestamp: 't1', status: 'ok', rtt: 3 });
    ping.handleSample({ runId: 5, seq: 1, timestamp: 't2', status: 'timeout' });
    inputs['ping-target'] = 'changed';
    inputs['ping-size'] = '100';
    ping.exportCsv();
    assert.match(window.csv, /\n2,t1,localhost,OK,3\n1,t2,localhost,TIMEOUT,$/);
    window.api.saveTestHistory = async record => { window.record = record; return record; };
    await ping.saveToHistory();
    assert.equal(window.record.params.目标, 'localhost');
    assert.equal(window.record.params.包大小, 64);
});

test('历史写入失败时只提示错误', async () => {
    const { ping, messages } = renderer();
    ping.handleSample({ runId: 5, seq: 1, status: 'ok', rtt: 3 });
    await ping.saveToHistory();
    assert.equal(messages.length, 1);
    assert.match(messages[0], /disk full/);
});
