/* ==========================================================================
   【免责声明】本项目仅限在拥有或已获明确授权的网络和设备上使用。
   在适用法律允许的最大范围内，安装、使用本软件、本项目源代码或衍生作品所产生的
   一切风险、损失与后果，均由使用者自行承担，与本项目作者、贡献者、维护者及
   分发者无关。完整条款见 LICENSE-EULA.txt 与 DISCLAIMER.md。
   ========================================================================== */
(function () {
  'use strict';

  const token = document.querySelector('meta[name="evil-token"]').content;
  const $ = (id) => document.getElementById(id);
  const list = $('deviceList');
  const drawer = $('drawer');
  const scrim = $('scrim');
  const toast = $('toast');
  const stateText = { free: '未限制', limit: '已限速', block: '已阻断', temp: '临时断网' };
  const directionText = { u: '上传', d: '下载', b: '上传和下载' };
  const directionShort = { u: '上行', d: '下行', b: '双向' };
  const errorText = {
    busy: '正在处理上一项操作，请稍候',
    device: '设备已变化，请重新选择',
    rate: '限速值格式不正确',
    seconds: '断网时间需为 10–300 秒',
    blocked: '操作未执行，请检查设备与当前网络',
    failed: '操作失败，网络状态未确认'
  };
  let current = { d: [] }, selected = null, toastTimer, scanning = false;

  async function api(path, body) {
    const options = { headers: { 'X-Evil-Token': token }, cache: 'no-store' };
    if (body) {
      options.method = 'POST';
      options.headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body);
    }
    const response = await fetch(path, options);
    const data = await response.json();
    if (!response.ok || (body && !data.ok)) throw new Error(data.e || 'failed');
    return data;
  }

  function showToast(message) {
    clearTimeout(toastTimer);
    toast.textContent = message;
    toast.hidden = false;
    toastTimer = setTimeout(() => { toast.hidden = true; }, 2600);
  }

  function setBusy(busy) {
    document.querySelectorAll('button').forEach((button) => { button.disabled = Boolean(busy); });
    $('summary').textContent = busy === 'scan' ? '正在扫描局域网…' : busy ? '正在应用操作…' : `${current.d.length} 台设备`;
  }

  function badge(row) {
    const [, , , state, detail, direction] = row;
    const node = document.createElement('span');
    node.className = `badge ${state}`;
    node.append(stateText[state] || '未知');
    if (state === 'limit') {
      const extra = document.createElement('span');
      extra.className = 'state-detail';
      extra.textContent = `${detail} · ${directionShort[direction] || ''}`;
      node.append(extra);
    } else if (state === 'temp') {
      const extra = document.createElement('span');
      extra.className = 'state-detail';
      extra.textContent = `${detail} 秒`;
      node.append(extra);
    }
    return node;
  }

  function renderList() {
    list.replaceChildren();
    current.d.forEach((row) => {
      const [id, name, ip, , , , tag] = row;
      const item = document.createElement('article');
      item.className = 'device-row';
      const identity = document.createElement('div');
      identity.className = 'identity';
      const avatar = document.createElement('span');
      avatar.className = 'avatar';
      avatar.textContent = tag === 'g' ? '网' : tag === 'l' ? '本' : (name || '?').slice(0, 1).toUpperCase();
      const wrap = document.createElement('div');
      wrap.className = 'name-wrap';
      const title = document.createElement('span');
      title.className = 'device-name';
      title.textContent = name || '未知设备';
      const address = document.createElement('span');
      address.className = 'device-ip';
      address.textContent = tag === 'g' ? `${ip} · 网关` : tag === 'l' ? `${ip} · 本机` : ip;
      wrap.append(title, address);
      identity.append(avatar, wrap);
      const status = badge(row);
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'button row-button';
      button.textContent = '调整';
      button.addEventListener('click', () => openDevice(id));
      item.append(identity, status, button);
      list.append(item);
    });
    $('emptyState').hidden = current.d.length !== 0;
    $('netName').textContent = `${current.k === 'wifi' ? '无线网络' : '有线网络'} · ${current.d.length} 台`;
    setBusy(current.b);
  }

  function rowFor(id) {
    return current.d.find((row) => row[0] === id);
  }

  function renderSelected() {
    if (selected === null) return;
    const row = rowFor(selected);
    if (!row) { closeDrawer(); return; }
    const [, name, ip, state, detail, direction] = row;
    $('deviceName').textContent = name;
    $('deviceMeta').textContent = `${ip} · ${direction ? directionText[direction] + '方向' : '当前设备'}`;
    $('deviceState').textContent = state === 'limit' ? `${stateText[state]} ${detail}` : state === 'temp' ? `约 ${detail} 秒后恢复` : stateText[state];
  }

  function openDevice(id) {
    selected = id;
    renderSelected();
    scrim.hidden = false;
    drawer.classList.add('open');
    drawer.setAttribute('aria-hidden', 'false');
  }

  function closeDrawer() {
    selected = null;
    scrim.hidden = true;
    drawer.classList.remove('open');
    drawer.setAttribute('aria-hidden', 'true');
  }

  async function act(body, success) {
    try {
      await api('/api/action', body);
      showToast(success);
      await refresh();
    } catch (error) {
      showToast(errorText[error.message] || errorText.failed);
      await refresh();
    }
  }

  async function refresh() {
    try {
      current = await api('/api/state');
      renderList();
      renderSelected();
      if (!current.q && !current.b && !scanning) {
        scanning = true;
        await act({ a: 'scan' }, '正在扫描局域网');
      }
    } catch (error) {
      $('netName').textContent = '本机服务已断开';
      $('summary').textContent = '请重新打开桌面快捷方式';
    }
  }

  document.querySelectorAll('.preset').forEach((button) => {
    button.addEventListener('click', () => {
      document.querySelectorAll('.preset').forEach((item) => item.classList.remove('active'));
      button.classList.add('active');
      $('rateInput').value = button.dataset.rate;
    });
  });
  $('rateInput').addEventListener('input', () => document.querySelectorAll('.preset').forEach((item) => item.classList.toggle('active', item.dataset.rate === $('rateInput').value)));
  $('closeDrawer').addEventListener('click', closeDrawer);
  scrim.addEventListener('click', closeDrawer);
  document.addEventListener('keydown', (event) => { if (event.key === 'Escape') closeDrawer(); });
  $('scanButton').addEventListener('click', () => act({ a: 'scan' }, '扫描已开始'));
  $('freeAllButton').addEventListener('click', () => act({ a: 'free_all' }, '已恢复全部设备'));
  $('limitButton').addEventListener('click', () => {
    if (selected === null) return;
    act({ a: 'limit', id: selected, r: $('rateInput').value.trim(), d: $('directionInput').value }, '限速已应用');
  });
  $('tempBlockButton').addEventListener('click', () => {
    if (selected === null) return;
    act({ a: 'block', id: selected, d: 'b', s: Number($('secondsInput').value) }, '临时断网已开始');
  });
  $('blockButton').addEventListener('click', () => {
    if (selected === null) return;
    act({ a: 'block', id: selected, d: 'b' }, '已持续阻断该设备');
  });
  $('freeButton').addEventListener('click', () => {
    if (selected !== null) act({ a: 'free', id: selected }, '该设备已恢复');
  });

  refresh();
  setInterval(refresh, 1500);
}());
