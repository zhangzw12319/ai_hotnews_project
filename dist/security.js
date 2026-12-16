'use strict';

// The server decides the access mode. The UI only reflects its decision.
function createAccess(onReady, onLock, onRoleChange) {
  const $ = selector => document.querySelector(selector);
  const login = $('#login-form'), gate = $('#gate'), retry = $('#retry-connection');
  const labels = {local:'本机在线', lan:'家庭网在线', remote:'私网已加密'};
  let mode = '', generation = 0, canEdit = false;

  function setPermission(allowed) {
    canEdit = allowed === true;
    $('[data-add]').hidden = !canEdit;
    $('#read-only').hidden = canEdit;
  }

  function status(message = labels[mode]) {
    for (const el of document.querySelectorAll('[data-connection]')) {
      el.textContent = message;
      el.classList.toggle('connected', message === labels[mode]);
    }
  }
  function lock(title, note, showLogin = false) {
    if (mode) {
      mode = '';
      canEdit = false;
      generation++;
      onLock();
    }
    $('#library').hidden = true;
    gate.hidden = false;
    $('#gate-title').textContent = title;
    $('#gate-note').textContent = note;
    $('#login-error').textContent = '';
    login.hidden = !showLogin;
    retry.hidden = showLogin;
  }
  function enter(session) {
    if (!Object.hasOwn(labels, session.mode) || (session.mode === 'remote' && location.protocol !== 'https:')) {
      return lock('无法安全连接', '请从本机访问设置中复制私有 HTTPS 地址。');
    }
    if (!session.authenticated) {
      return lock('登录拾闻', '请使用在电脑上设置的拾闻账号。', session.mode === 'remote');
    }
    mode = session.mode;
    setPermission(session.canEdit);
    generation++;
    gate.hidden = true;
    $('#library').hidden = false;
    for (const el of document.querySelectorAll('[data-local]')) el.hidden = mode !== 'local';
    for (const el of document.querySelectorAll('[data-remote]')) el.hidden = mode !== 'remote';
    status();
    onReady();
  }
  async function request(path, method = 'GET', body) {
    const current = generation;
    const options = {method, cache:'no-store', mode:'same-origin', redirect:'error'};
    if (body !== undefined) {
      options.headers = {'Content-Type':'application/json'};
      options.body = JSON.stringify(body);
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), method === 'GET' ? 15000 : 120000);
    let res, data;
    try {
      res = await fetch(path, {...options, signal:controller.signal});
      data = await res.json();
    } catch {
      if (mode && current === generation) status('连接中断');
      throw Error('无法连接拾闻，请检查网络和电脑上的服务。');
    } finally { clearTimeout(timer); }
    if (current !== generation) throw Error('登录状态已更改。');
    if (!res.ok) {
      const error = Error(data.error || '请求失败，请稍后重试。');
      error.status = res.status;
      if (res.status === 401 && mode === 'remote') {
        lock('请重新登录', '登录已失效，请登录后继续。', true);
      } else if (res.status === 403 && data.code === 'read_only' && mode) {
        setPermission(false);
        onRoleChange();
      } else if (res.status === 403) {
        lock('访问受限', '请在运行拾闻的电脑上检查设备授权和访问设置。');
      } else if (res.status >= 500 && res.status !== 507) status('服务异常');
      throw error;
    }
    if (path === '/api/version' && typeof data.canEdit === 'boolean' && data.canEdit !== canEdit) {
      setPermission(data.canEdit);
      onRoleChange();
    }
    if (mode) status();
    return data;
  }
  async function start() {
    retry.disabled = true;
    try { enter(await request('/api/session')); }
    catch (error) {
      if (error.status !== 403) lock('服务未连接', error.message);
    } finally { retry.disabled = false; }
  }
  retry.onclick = start;
  login.onsubmit = async event => {
    event.preventDefault();
    const submit = login.querySelector('button'), password = $('#login-password');
    if (submit.disabled) return;
    submit.disabled = true;
    $('#login-error').textContent = '';
    try {
      const session = await request('/api/login', 'POST', {username:$('#login-name').value.trim(), password:password.value});
      login.reset();
      enter(session);
    } catch (error) {
      password.value = '';
      $('#login-error').textContent = error.message;
    } finally { submit.disabled = false; }
  };
  for (const button of document.querySelectorAll('[data-logout]')) {
    button.onclick = async () => {
      button.disabled = true;
      try {
        await request('/api/logout', 'POST', {});
        location.reload();
      } catch (error) {
        if (mode) window.alert('无法确认退出，请检查连接后重试。');
      } finally { button.disabled = false; }
    };
  }
  bindSecuritySettings(request);
  return {request, start, get mode() { return mode; }, get canEdit() { return canEdit; }, offline:() => status('连接中断')};
}

function bindSecuritySettings(request) {
  const $ = selector => document.querySelector(selector);
  const dialog = $('#security-dialog'), form = $('#security-form'), save = $('#security-save');
  const accounts = $('#account-section'), editor = $('#account-dialog'), accountForm = $('#account-form');
  const password = $('#new-password'), confirm = $('#confirm-password'), username = $('#remote-name');
  const role = $('#account-role');
  const enabled = $('#allow-remote'), devices = $('#device-list'), address = $('#remote-url');
  const qr = $('#remote-qr');
  qr.onerror = () => { $('#show-qr').hidden = true; };
  let settings, editing;
  function notify(message, error = false) {
    $('#security-message').textContent = message;
    $('#security-message').classList.toggle('error', error);
  }
  function renderAccounts(data) {
    // Account writes apply immediately. Keep edits to LAN, devices and the remote switch.
    settings.accounts = data.accounts;
    settings.enabled = data.enabled;
    const count = data.accounts.length;
    if (!count) enabled.checked = false;
    $('#account-count').textContent = count + ' / 5';
    $('#add-account').disabled = count >= 5;
    $('#account-limit').hidden = count < 5;
    const list = $('#account-list');
    list.replaceChildren();
    if (!count) list.textContent = '还没有账号。添加后可开启远程登录。';
    for (const account of data.accounts) {
      const row = $('#account-row').content.cloneNode(true);
      row.querySelector('bdi').textContent = account.username;
      row.querySelector('.account-role').textContent = account.role === 'editor' ? '可编辑' : '只读';
      row.querySelector('.edit-account').onclick = () => editAccount(account);
      row.querySelector('.delete-account').onclick = () => deleteAccount(account);
      list.append(row);
    }
    accounts.hidden = false;
    renderVPN(settings);
  }
  function renderVPN(data) {
    $('#vpn-state').textContent = !data.tailscaleOnline ? 'Tailscale 未连接。可先保存账号。'
      : !data.httpsReady ? 'Tailscale 在线，私有 HTTPS 尚未就绪。可先保存账号。'
      : '私有 HTTPS 已就绪。请只勾选你认识的设备。';
    if (data.enabled && !data.httpsReady) $('#vpn-state').textContent = '远程登录已开启，但私有 HTTPS 暂不可用。可直接退出所有远程会话，或取消允许登录后保存。';
  }
  function render(data) {
    settings = data;
    enabled.checked = data.enabled;
    renderAccounts(data);
    address.value = /^https:\/\/[a-z0-9.-]+\.ts\.net\/?$/i.test(data.remoteUrl) ? data.remoteUrl : '';
    $('#access-url').hidden = !address.value;
    $('#show-qr').hidden = !address.value;
    if (address.value) qr.src = '/api/security/qr';
    devices.replaceChildren();
    const known = new Map(data.devices.map(device => [device.id, device]));
    for (const id of data.trustedDevices) {
      if (!known.has(id)) known.set(id, {id, name:'已授权设备（暂未发现）'});
    }
    for (const device of known.values()) {
      const label = document.createElement('label'), input = document.createElement('input');
      input.type = 'checkbox';
      input.value = device.id;
      input.checked = data.trustedDevices.includes(device.id);
      label.append(input, document.createTextNode(device.name + (device.online ? ' · 在线' : ' · 离线')));
      devices.append(label);
    }
    if (!devices.childElementCount) devices.textContent = '尚未发现其他设备。请先让手机加入同一 Tailscale 网络，再重新打开设置。';
    $('#lan-address').value = data.lanAddress;
    $('#lan-clients').value = data.lanClients.join('\n');
    $('#lan-count').textContent = data.lanActive ? '已生效 · ' + data.lanClients.length + ' 台' : data.lanClients.length ? '未生效' : '已关闭';
    form.hidden = false;
  }
  async function perform(action, reportError = message => notify(message, true)) {
    if (dialog.hasAttribute('aria-busy')) return;
    dialog.setAttribute('aria-busy', 'true');
    form.inert = accounts.inert = accountForm.inert = save.disabled = true;
    const closeButtons = document.querySelectorAll('#security-dialog [data-close], #account-dialog [data-close]');
    closeButtons.forEach(button => { button.disabled = true; });
    try { await action(); }
    catch (error) { reportError(error.message); }
    finally {
      form.inert = accounts.inert = accountForm.inert = false;
      save.disabled = form.hidden;
      closeButtons.forEach(button => { button.disabled = false; });
      dialog.removeAttribute('aria-busy');
    }
  }
  function accountError(message) {
    $('#account-error').textContent = message;
  }
  function editAccount(account) {
    editing = account;
    accountForm.reset();
    accountError('');
    $('#account-title').textContent = editing ? '修改账号' : '添加账号';
    $('#password-hint').textContent = editing ? '留空保留原密码' : '';
    username.value = editing?.username || '';
    role.value = editing?.role === 'editor' ? 'editor' : 'reader';
    editor.showModal();
    username.focus();
  }
  $('#add-account').onclick = () => editAccount(null);
  function clearAccount() {
    accountForm.reset();
    editing = null;
    accountError('');
  }
  editor.querySelectorAll('[data-close]').forEach(button => { button.onclick = clearAccount; });
  editor.onclose = () => { if (!editor.open) clearAccount(); };
  const accountPath = account => '/api/security/accounts' + (account ? '/' + encodeURIComponent(account.id) : '');
  accountForm.onsubmit = event => {
    event.preventDefault();
    if (accountForm.inert) return;
    const name = username.value.trim();
    if (!name || [...name].length > 64) return accountError('请填写 1 至 64 个字符的用户名。');
    const nameKey = value => value.normalize('NFKC').toLowerCase();
    if (settings.accounts.some(a => a.id !== editing?.id && nameKey(a.username) === nameKey(name))) {
      return accountError('用户名已存在，请使用其他名称。');
    }
    if (!editing || password.value) {
      const length = [...password.value].length;
      if (length < 15 || length > 128 || new Set(password.value).size < 5) return accountError('请按密码要求输入新密码。');
    }
    if (password.value !== confirm.value) return accountError('两次输入的密码不一致。');
    if (editing && name === editing.username && !password.value && role.value === editing.role) return accountError('请修改用户名、权限或密码。');
    perform(async () => {
      accountError('');
      const payload = {username:name, password:password.value, role:role.value};
      password.value = confirm.value = '';
      const result = await request(accountPath(editing), editing ? 'PUT' : 'POST', payload);
      renderAccounts(result);
      notify(editing ? '账号已更新。' : '账号已添加。');
      editor.close();
    }, accountError);
  };
  function deleteAccount(account) {
    const last = settings.accounts.length === 1;
    const warning = last ? '这是最后一个账号，删除后将自动关闭远程登录。' : '';
    if (!window.confirm('确定删除账号「' + account.username + '」？' + warning + '资料库中的收藏将保留。')) return;
    perform(async () => {
      renderAccounts(await request(accountPath(account), 'DELETE'));
      notify(settings.accounts.length ? '账号已删除。' : '账号已删除，远程登录已关闭。');
    });
  }
  for (const button of document.querySelectorAll('[data-security]')) {
    button.onclick = () => {
      dialog.showModal();
      notify('正在读取设置…');
      perform(async () => {
        render(await request('/api/security'));
        notify('');
      });
    };
  }
  dialog.oncancel = editor.oncancel = event => {
    if (dialog.hasAttribute('aria-busy')) event.preventDefault();
    else if (event.target === editor) clearAccount();
  };
  dialog.onclose = () => {
    if (dialog.open) return;
    if (editor.open) editor.close();
    settings = null;
    accounts.hidden = true;
    $('#account-list').replaceChildren();
    form.reset();
    form.hidden = true;
    $('#show-qr').open = $('#home-access').open = false;
    devices.replaceChildren();
    qr.removeAttribute('src');
  };
  $('#copy-url').onclick = async () => {
    try { await navigator.clipboard.writeText(address.value); notify('已复制私有地址。'); }
    catch { address.select(); notify('地址已选中，请手动复制。'); }
  };
  $('#revoke').onclick = () => {
    if (!window.confirm('所有已登录的远程设备都需要重新登录，确定继续？')) return;
    perform(async () => {
      await request('/api/security/revoke', 'POST', {});
      notify('已退出所有远程会话。');
    });
  };
  form.onsubmit = event => {
    event.preventDefault();
    if (save.disabled) return;
    const trustedDevices = Array.from(devices.querySelectorAll(':checked'), input => input.value);
    if (enabled.checked && !settings.accounts.length) return notify('请先添加至少一个远程账号。', true);
    if (enabled.checked && !trustedDevices.length) return notify('请先勾选受信任的设备。', true);
    if (enabled.checked && !settings.httpsReady) return notify('私有 HTTPS 尚未就绪，请先取消勾选允许登录。', true);
    const lanClients = $('#lan-clients').value.split(/[\s,，]+/).filter(Boolean);
    const payload = {enabled:enabled.checked, trustedDevices, lanClients, lanAddress:$('#lan-address').value.trim()};
    perform(async () => {
      notify('正在保存…');
      render(await request('/api/security', 'POST', payload));
      notify(lanClients.length && !settings.lanActive ? '已保存，家庭网络正在核验。稍后可重新打开设置查看状态。' : '访问设置已保存。');
    });
  };
}
