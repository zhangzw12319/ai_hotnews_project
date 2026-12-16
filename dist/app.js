(function mainApp(){
'use strict';
const paths = {
 layout:'<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
 time:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',topics:'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 17.5h7m-3.5-3.5v7"/>',
 star:'<path d="m12 3 2.7 5.6 6.2.9-4.5 4.4 1.1 6.2-5.5-2.9-5.5 2.9 1.1-6.2L3 9.5l6.2-.9Z"/>',
 panel:'<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/>',
 layers:'<path d="m3 8 9-5 9 5-9 5zM3 12l9 5 9-5M3 16l9 5 9-5"/>',
 search:'<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',plus:'<path d="M12 5v14M5 12h14"/>',x:'<path d="m6 6 12 12M18 6 6 18"/>',
 attach:'<path d="m8 13 6-6a3 3 0 0 1 4 4l-8 8a5 5 0 0 1-7-7l8-8"/>',
 calendar:'<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M7 3v4m10-4v4M3 10h18"/>',
 sparkle:'<path d="m10 3 2.1 6.1L18 11.5l-5.9 2.3L10 20l-2.3-6.2L2 11.5l5.7-2.4zM19 3v5m-2.5-2.5h5"/>',
 lines:'<path d="M8 6h13M8 12h13M8 18h13"/><circle cx="3" cy="6" r=".7"/><circle cx="3" cy="12" r=".7"/><circle cx="3" cy="18" r=".7"/>',
 chart:'<path d="M4 20V4m0 16h17M8 16v-4m5 4V8m5 8V5"/>',chev:'<path d="m9 6 6 6-6 6"/>'
};
paths.archive = '<rect x="3" y="4" width="18" height="5" rx="1"/><path d="M5 9v11h14V9M10 13h4"/>';
paths.journal = '<path d="M6 3h12a1 1 0 0 1 1 1v16H7a2 2 0 0 1-2-2V5a2 2 0 0 1 1-2zM5 17h14M9 7h6m-6 4h4"/>';
paths.lock = '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3"/>';
paths.logout = '<path d="M11 4H4v16h7M10 12h11M16 7l5 5-5 5"/>';
const $ = s=>document.querySelector(s);
const esc = value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const icon = name=>`<svg viewBox="0 0 24 24" aria-hidden="true" class="ic">${paths[name]||''}</svg>`;
document.querySelectorAll('[data-icon]').forEach(el=>{el.innerHTML=icon(el.dataset.icon)});

const labels = {overview:'今日概览', timeline:'收藏时间线', topics:'主题索引', stars:'已标星', backups:'备份与恢复', releases:'更新日志'};
const form = $('#add-form');
const editor = $('#add-dialog');
const detail = $('#detail-dialog');
const search = $('#search');
const fileInput = $('#entry-files');
const fileHint = '支持 JPG、PNG、WebP 和 PDF';
const primaryTypes = ['文章','视频','论文','项目','朋友圈分享','X观点'];
const suggestedSources = ['小红书','微信公众号','知乎','知识星球','项目网页','公司博客','个人博客','微信朋友圈','X','arXiv','GitHub','哔哩哔哩'];
let sourceFilter = '';
const timeline = new TimelineArchive();
let stats = {total:0, topics:[], types:[], featured:[]};
let listing = {items:[], total:0, page:1, pageSize:30};
let view = 'overview', topic = '', kind = '', query = '', page = 1;
let editing = null, opened = null, pageError = '', backupNote = '', backupBusy = false;
let backups = [], detailSequence = 0, loadingSequence = 0, toastTimer, searchTimer;
const formatNumber = n => Number(n).toLocaleString('zh-CN');
const pathFor = id => '/api/items/' + encodeURIComponent(id);
const field = id => $('#entry-' + id);
const heading = () => query ? '搜索结果' : (topic || labels[view]);
const isOverview = () => view === 'overview' && !query;
const isTopics = () => view === 'topics' && !topic && !query;
function safeLink(value) {
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol) ? url.href : '';
  } catch { return ''; }
}
// Only use the current item's own attachment, with one encoded filename segment.
function attachmentPath(id, url, allowPdf) {
  if (!/^(?:[0-9a-f]{32}|demo-[a-z0-9]+(?:-[a-z0-9]+)*)$/.test(id)) return '';
  const prefix = '/attachments/' + id + '/';
  if (typeof url !== 'string' || !url.startsWith(prefix) || /[?#]/.test(url)) return '';
  try {
    const name = decodeURIComponent(url.slice(prefix.length));
    if (/[\\/:\x00-\x1f]/.test(name)) return '';
    if (!/\.(?:png|jpe?g|gif|webp)$/i.test(name) && !(allowPdf && /\.pdf$/i.test(name))) return '';
    return prefix + encodeURIComponent(name);
  } catch { return ''; }
}
function coverPath(item) {
  return /^\/art\/feature-(?:network|stack|torus)\.png$/.test(item.cover)
    ? item.cover : attachmentPath(item.id, item.cover, false);
}
function dateLabel(value, options = {}) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleDateString('zh-CN', options);
}
function toast(message) {
  $('#toast').textContent = message;
  $('#toast').hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $('#toast').hidden = true; }, 3200);
}
let resumeEditor = false, checking = false;
const access = createAccess(() => {
  refresh();
  if (resumeEditor && access.canEdit) editor.showModal();
  if (!access.canEdit) form.reset();
  resumeEditor = false;
}, () => {
  loadingSequence++;
  detailSequence++;
  clearTimeout(searchTimer);
  resumeEditor = editor.open;
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  detail.replaceChildren();
  $('#main').replaceChildren();
}, () => {
  if (!access.canEdit) {
    if (editor.open) {
      editor.close();
      toast('当前账号只读，本次修改未保存。');
    }
    form.reset();
  }
  if (detail.open && opened) renderDetail(opened);
  else detail.replaceChildren();
  render();
});
const { request } = access;
function filterParams() {
  const params = new URLSearchParams();
  params.set('scope', view === 'stars' && !query ? 'stars' : 'active');
  if (kind) params.set('type', kind);
  if (sourceFilter) params.set('source', sourceFilter);
  if (query) params.set('q', query);
  else if (topic) params.set('topic', topic);
  return params;
}
function listURL() {
  const params = filterParams();
  params.set('page', String(page));
  params.set('pageSize', isOverview() ? '5' : '30');
  if (view === 'timeline') timeline.applyPeriod(params);
  return '/api/items?' + params;
}
async function refresh(includeStats = true) {
  if (!access.mode) return;
  const seq = ++loadingSequence;
  try {
    const needsList = !['backups','releases'].includes(view) && !isTopics();
    const archiveURL = '/api/archive?' + filterParams();
    const needsArchive = view === 'timeline' && (includeStats || timeline.calendarKey !== archiveURL);
    const [nextStats, nextList, nextBackups, nextArchive] = await Promise.all([
      includeStats ? request('/api/stats') : null,
      needsList ? request(listURL()) : null,
      view === 'backups' && access.mode === 'local' ? request('/api/backups') : null,
      needsArchive ? request(archiveURL) : null,
    ]);
    if (seq !== loadingSequence) return;
    pageError = '';
    if (nextStats) stats = nextStats;
    if (nextBackups) backups = nextBackups.backups;
    if (nextArchive) timeline.setCounts(nextArchive, archiveURL);
    if (nextList) {
      listing = nextList;
      const last = Math.max(1, Math.ceil(nextList.total / nextList.pageSize));
      if (page > last) { page = last; return refresh(false); }
      page = Number(nextList.page);
    }
  } catch (error) {
    if (seq !== loadingSequence) return;
    pageError = error.message;
  }
  render();
}
function go(nextView, nextTopic = '') {
  if (nextView === 'releases' || location.hash === '#releases') {
    const url = new URL(location.href);
    url.hash = nextView === 'releases' ? 'releases' : '';
    history.replaceState(null, '', url);
  }
  sourceFilter = '';
  timeline.reset();
  view = nextView; topic = nextTopic; kind = ''; page = 1;
  clearTimeout(searchTimer);
  query = ''; search.value = '';
  window.scrollTo(0, 0);
  return refresh();
}
async function checkVersion() {
  if (document.hidden || !access.mode || checking || backupBusy) return;
  checking = true;
  try {
    const version = await request('/api/version');
    if (document.querySelector('dialog[open]') || view === 'releases') return;
    if (version.revision !== stats.revision || pageError) await refresh();
  } catch { /* The connection indicator or sign-in screen is updated by request. */ }
  finally { checking = false; }
}
function starButton(item) {
  if (!access.canEdit) return item.starred ? `<span class="read-star starred" role="img" aria-label="已标星">${icon('star')}</span>` : '';
  const action = item.starred ? '取消标星' : '标星';
  return `<button type="button" class="icon-btn ${item.starred?'starred':''}" aria-label="${action}：${esc(item.title)}" aria-pressed="${Boolean(item.starred)}" data-star="${esc(item.id)}" data-next="${item.starred?'0':'1'}">${icon('star')}</button>`;
}
function badge(item) {
  const text = /arxiv/i.test(item.source) ? 'aχ' : (item.source || '藏').slice(0,1);
  return `<span class="source-mark ${item.type==='项目'?'v2':item.type==='文章'?'v3':''}">${esc(text)}</span>`;
}
function card(item) {
  const id = esc(item.id);
  return `<article class="feature"><button class="cover-btn" data-item="${id}" aria-label="查看${esc(item.title)}"><img class="cover" src="${esc(item.cover)}" alt=""></button>
    <div class="feature-body"><div class="source-line">${badge(item)}${esc(item.source)}<span class="sep">/</span>${esc(item.type)}</div>
    <h3><button data-item="${id}">${esc(item.title)}</button></h3><p class="feature-summary">${esc(item.summary)}</p>
    <div class="feature-foot"><span class="tag">${esc(item.tags[0] || item.type)}</span>${starButton(item)}</div></div></article>`;
}
function row(item) {
  const id = esc(item.id);
  const meta = (item.tags || []).slice(0,2).map(t=>`<button class="tag" data-topic="${esc(t)}">${esc(t)}</button>`).join('');
  return `<article class="feed-row"><time>${esc((item.created || '').slice(11,16))}</time><div class="item-content"><button class="feed-title" data-item="${id}">${esc(item.title)}</button>
    <p class="feed-summary">${esc(item.summary || item.url || '已保存附件')}</p>
    <div class="info-bits">${badge(item)}<span>${esc(item.source)}</span><span>·</span><span>${esc(item.type)}</span>${meta}</div></div>${starButton(item)}</article>`;
}
function feed(items) {
  if (!items.length) {
    return '<p class="empty">没有符合条件的收藏。</p>';
  }
  let previous = '';
  return items.map(item=>{
    const date = (item.created || '').slice(0,10);
    const caption = date !== previous ? `<div class="row-date">${esc(dateLabel(date+'T12:00:00',{month:'long',day:'numeric',weekday:'long'}))}<span class="small-line"></span></div>` : '';
    previous = date;
    return caption + row(item);
  }).join('');
}
function filters() {
  const types = ['',...new Set([...primaryTypes,...(stats.types || []),kind].filter(Boolean))];
  const sources = [...new Set([...(stats.sources || []),sourceFilter].filter(Boolean))];
  return `<div class="filter-row" aria-label="按内容类型筛选">${types.map(t=>`<button class="${t===kind?'on':''}" data-kind="${esc(t)}" aria-pressed="${t===kind}">${esc(t||'全部')}</button>`).join('')}
    <select class="source-filter" aria-label="筛选来源"><option value="">全部来源</option>${sources.map(s=>`<option value="${esc(s)}" ${s===sourceFilter?'selected':''}>${esc(s)}</option>`).join('')}</select></div>`;
}
function pager() {
  const {total,pageSize} = listing;
  const pages = Math.ceil(total/pageSize);
  if (pages < 2) return '';
  return `<nav class="pager" aria-label="分页"><button class="secondary" data-page="${page-1}" ${page===1?'disabled':''}>上一页</button>
    <span>第 ${page} / ${pages} 页 · 共 ${formatNumber(total)} 条</span>
    <button class="secondary" data-page="${page+1}" ${page===pages?'disabled':''}>下一页</button></nav>`;
}
function overview() {
  const topics = stats.topics.slice(0,5);
  const featured = stats.featured.map(item => ({...item, cover:coverPath(item)})).filter(i=>i.cover);
  const features = featured.length ? `<div class="section-heading"><div class="section-title">${icon('sparkle')}<h2>精选阅读</h2></div></div><section class="features" aria-label="精选阅读">${featured.map(card).join('')}</section>` : '';
  return features + `<div class="columns"><section class="feed-panel"><div class="section-heading"><div class="section-title">${icon('lines')}<h2>最近收藏</h2></div>
    <button class="link-btn" data-nav="timeline">查看全部 ${icon('chev')}</button></div>${filters()}${feed(listing.items)}</section>
    <aside class="rail"><div class="section-heading"><h2>常看主题</h2>${icon('chart')}</div>${topics.map(t=>`<button class="rank" data-topic="${esc(t.name)}"><span>${esc(t.name)}</span><span>${formatNumber(t.count)}</span><span class="track"><i style="width:${Number(t.count)/Number(topics[0].count)*100}%"></i></span></button>`).join('') || '<p class="form-help">给收藏添加主题后会在这里显示。</p>'}</aside></div>`;
}
function sizeLabel(bytes) {
  return bytes >= 1024*1024 ? `${(bytes/1024/1024).toFixed(1)} MB` : `${Math.ceil(bytes/1024)} KB`;
}
function backupPage() {
  if (access.mode !== 'local') return '<p class="form-help">请在运行拾闻的电脑上管理备份与恢复。</p>';
  const disabled = backupBusy ? 'disabled' : '';
  return `<div class="maintenance"><section><h2>资料备份</h2><p>将收藏和附件保存为本机 ZIP 文件。恢复副本会写入一个新目录。</p>
    <button class="primary" data-maint="create" ${disabled}>创建备份</button></section>
    <section><h2>SQLite 索引</h2><p>从本机资料重新生成索引，可用于核对或修复列表。</p>
    <button class="secondary" data-maint="rebuild" ${disabled}>重建索引</button></section></div>
    <div class="maintenance-result" role="status">${esc(backupNote)}</div>
    <div class="section-heading"><h2>已有备份</h2></div>${backups.map(b=>`<article class="backup-row"><div><b>${esc(b.name)}</b><small>${sizeLabel(b.size)}</small></div>
    <div class="backup-actions"><button class="secondary" data-maint="verify" data-name="${esc(b.name)}" ${disabled}>验证恢复</button>
    <button class="secondary" data-maint="restore" data-name="${esc(b.name)}" ${disabled}>恢复到新目录</button></div></article>`).join('')||'<p class="empty">尚未创建备份。</p>'}`;
}
function releasePage() {
  const releases = [...SHIWEN_RELEASES].sort((a, b) =>
    b.date.localeCompare(a.date) || b.version.localeCompare(a.version, 'en', {numeric:true}));
  return `<section class="release-archive" aria-label="版本归档">${releases.map((release, index) => {
    const changes = release.changes.map(([label, text]) =>
      `<div><dt>${esc(label)}</dt><dd>${esc(text)}</dd></div>`).join('');
    const date = dateLabel(release.date + 'T12:00:00', {year:'numeric', month:'long', day:'numeric'});
    return `<details class="release"${index === 0 ? ' open' : ''}>
      <summary><span class="release-meta"><span class="release-version">${esc(release.version)}</span>
      <time datetime="${esc(release.date)}">${esc(date)}</time></span><span class="release-title">${esc(release.title)}</span>${icon('chev')}</summary>
      <dl class="release-changes">${changes}</dl></details>`;
  }).join('')}</section>`;
}
function render() {
  const title = heading();
  $('#crumb-label').textContent = title;
  document.querySelectorAll('[data-view]').forEach(b=>{
    if (b.dataset.view === view && !query) b.setAttribute('aria-current','page');
    else b.removeAttribute('aria-current');
  });
  const date = dateLabel(Date.now(), {year:'numeric',month:'long',day:'numeric',weekday:'long'});
  let body;
  if (view === 'releases') {
    $('#main').innerHTML = `<div class="page-title"><h1>${esc(title)}</h1><div class="archive-count">共 <strong>${SHIWEN_RELEASES.length}</strong> 个版本</div></div>` + releasePage();
    return;
  }
  if (pageError) body = `<p class="empty" role="alert">${esc(pageError)}</p><button class="secondary" data-reload>重新加载</button>`;
  else if (view === 'backups') body = backupPage();
  else if (isOverview()) body = overview();
  else if (isTopics()) body = `<section class="topic-list">${stats.topics.map(t=>`<button class="topic-tile" data-topic="${esc(t.name)}"><b>${esc(t.name)}</b><small>${formatNumber(t.count)} 条收藏</small><span>${esc(t.latestTitle)}</span></button>`).join('')||'<p class="empty">还没有主题标签。</p>'}</section>`;
  else {
    const topicsLink = topic && !query ? '<div class="result-top"><button class="secondary" data-nav="topics">全部主题</button></div>' : '';
    const results = feed(listing.items) + pager();
    body = topicsLink + filters() + (view === 'timeline'
      ? timeline.render(results, Number(listing.total), icon('calendar')) : results);
  }
  $('#main').innerHTML = `<div class="page-title"><div><h1>${esc(title)}</h1><div class="date-label">${icon('calendar')}${esc(date)}</div></div>
    ${view === 'backups' ? '' : `<div class="archive-count">共 <strong>${formatNumber(stats.total)}</strong> 条收藏</div>`}</div>` + body;
}
function attachmentLink(id, file) {
  const path = attachmentPath(id, file.url, true);
  if (!path) return esc(file.name);
  const pdf = /\.pdf$/i.test(path);
  return `<a href="${esc(path)}" ${pdf ? 'download' : 'target="_blank" rel="noopener noreferrer"'}>${icon('attach')} ${pdf ? '下载 PDF · ' : ''}${esc(file.name)}</a>`;
}
async function showDetail(id) {
  const seq = ++detailSequence;
  const {item} = await request(pathFor(id));
  if (detailSequence !== seq) return;
  opened = item;
  renderDetail(item);
}
function renderDetail(item) {
  const url = safeLink(item.url);
  const files = (item.files || []).map(f=>`<p>${attachmentLink(item.id,f)}</p>`).join('');
  const edit = access.canEdit ? '<button class="secondary" data-edit>编辑收藏</button>' : '';
  const actions = edit + starButton(item) + (url ? `<a class="secondary" href="${esc(url)}" target="_blank" rel="noopener noreferrer">打开原文</a>` : '');
  detail.innerHTML = `<div class="dialog-title"><h2>${esc(item.title)}</h2><button class="icon-btn" data-close aria-label="关闭">${icon('x')}</button></div>
    <div class="detail-body"><div class="source-line">${badge(item)}${esc(item.source)} · ${esc(item.type)} · ${esc((item.created||'').slice(0,10))}${item.id.startsWith('demo-')?' · 示例收藏':''}</div>
    <div class="tags">${(item.tags||[]).map(t=>`<span class="tag">${esc(t)}</span>`).join('')}</div>
    ${item.summary?`<h3>内容摘要</h3><p>${esc(item.summary)}</p>`:''}
    ${item.note?`<h3>摘录与备注</h3><p class="note">${esc(item.note)}</p>`:''}
    ${files?`<h3>原始附件</h3>${files}`:''}
    ${actions ? `<div class="dialog-actions detail-actions">${actions}</div>` : ''}<p id="detail-msg" role="status"></p></div>`;
  if (!detail.open) detail.showModal();
}
function showEditor(item = null) {
  if (!access.canEdit) return;
  editing = item;
  detailSequence++;
  if (detail.open) detail.close();
  form.reset();
  const quick = !item && matchMedia('(max-width: 740px)').matches;
  editor.classList.toggle('quick', quick);
  setExtraFields(!quick);
  $('#editor-title').textContent = item ? '编辑收藏' : quick ? '快速收藏' : '添加收藏';
  $('#editor-help').textContent = item ? '修改内容后保存。新增附件将与已有附件一并保留。' : '链接、文字或附件，填一项即可保存。';
  field('url').value = item?.url || '';
  field('title').value = item?.title || '';
  const types = [...new Set([...primaryTypes,...(stats.types || []),item?.type].filter(Boolean))];
  field('type').innerHTML = '<option value="">自动识别</option>' + types.map(t=>`<option value="${esc(t)}">${esc(t)}</option>`).join('');
  field('type').value = item?.type || '';
  $('#source-suggestions').innerHTML = [...new Set([...suggestedSources,...(stats.sources || [])])]
    .map(s=>`<option value="${esc(s)}"></option>`).join('');
  field('source').value = item?.source || '';
  field('note').value = item?.note || '';
  field('summary').value = item?.summary || '';
  field('tags').value = (item?.tags || []).join('，');
  $('#form-error').textContent = '';
  $('#file-list').textContent = fileHint;
  $('#existing-files').hidden = !item?.files?.length;
  $('#existing-files').textContent = item?.files?.length ? '已保存附件 · ' + item.files.map(f=>f.name).join('、') : '';
  $('#save-entry').textContent = item ? '保存修改' : '保存收藏';
  editor.showModal();
  if (quick) field('url').focus();
}
function setExtraFields(expanded) {
  const toggle = $('#more-fields');
  toggle.setAttribute('aria-expanded', String(expanded));
  toggle.textContent = expanded ? '收起更多选项' : '补充标题、分类和标签';
  editor.querySelectorAll('.extra-field').forEach(el => { el.hidden = !expanded; });
}
$('#more-fields').onclick = event => {
  const expand = event.currentTarget.getAttribute('aria-expanded') !== 'true';
  setExtraFields(expand);
  if (expand) field('title').focus();
};
$('#paste-url').onclick = async () => {
  const url = field('url'), error = $('#form-error');
  error.textContent = '';
  try {
    const text = (await navigator.clipboard.readText()).trim();
    if (!safeLink(text) || text.length > url.maxLength) {
      error.textContent = '请复制一个完整的 HTTP 或 HTTPS 链接。';
      return;
    }
    url.value = text;
  } catch {
    url.focus();
    error.textContent = '请长按链接输入框，选择粘贴。';
  }
};
async function maintain(action, name) {
  if (backupBusy) return;
  const path = action === 'rebuild' ? '/api/index/rebuild' : action === 'create' ? '/api/backups' : `/api/backups/${encodeURIComponent(name)}/${action}`;
  backupBusy = true;
  backupNote = {create:'正在创建备份…',verify:'正在试恢复并核对备份…',restore:'正在恢复到新目录…',rebuild:'正在重建索引…'}[action];
  render();
  try {
    const result = await request(path, 'POST', {});
    if (action === 'verify') backupNote = `验证通过，已核对 ${result.files} 个文件，重建索引后有 ${result.items} 条有效收藏。`;
    if (action === 'restore') backupNote = `已恢复到新目录：${result.path}`;
    if (action === 'create') backupNote = `已创建备份：${result.name}`;
    if (action === 'rebuild') backupNote = 'SQLite 索引已重建。';
  } catch (error) { backupNote = error.message; }
  finally { backupBusy = false; await refresh(); }
}
async function clickButton(b) {
  if (b.hasAttribute('data-archive-toggle')) {
    timeline.expanded = !timeline.expanded;
    render();
    $('#archive-toggle')?.focus({preventScroll:true});
    return;
  }
  if (b.hasAttribute('data-month-offset')) {
    timeline.setMonthOffset(Number(b.dataset.monthOffset));
    render();
    document.getElementById(b.id)?.focus({preventScroll:true});
    return;
  }
  if (b.hasAttribute('data-period')) {
    timeline.select(b.dataset.period);
    page = 1;
    await refresh(false);
    document.getElementById(b.id)?.focus({preventScroll:true});
    return;
  }
  if (b.hasAttribute('data-add')) return showEditor();
  if (b.hasAttribute('data-close')) return b.closest('dialog')?.close();
  if (b.dataset.view || b.dataset.nav) return go(b.dataset.view || b.dataset.nav);
  if (b.hasAttribute('data-reload')) return refresh();
  if (b.dataset.topic) return go('topics', b.dataset.topic);
  if (b.hasAttribute('data-kind')) { kind = b.dataset.kind; page = 1; return refresh(false); }
  if (b.dataset.page) { page = Number(b.dataset.page); window.scrollTo(0,0); return refresh(false); }
  if (b.dataset.item) return showDetail(b.dataset.item);
  if (b.hasAttribute('data-edit')) return showEditor(opened);
  if (b.dataset.maint) return maintain(b.dataset.maint, b.dataset.name);
  if (b.dataset.star && access.canEdit) {
    b.disabled = true;
    try {
      await request(pathFor(b.dataset.star),'PATCH',{starred:b.dataset.next==='1'});
      if (detail.open && opened?.id===b.dataset.star) await showDetail(b.dataset.star);
      await refresh();
    } finally { b.disabled = false; }
  }
}
document.addEventListener('click', async event=>{
  const button = event.target.closest('button');
  if (!button || button.type === 'submit' && button.form) return;
  try { await clickButton(button); }
  catch (error) {
    if (detail.open && $('#detail-msg')) $('#detail-msg').textContent = error.message;
    else toast(error.message);
  }
});
[detail,editor].forEach(d=>d.addEventListener('click',e=>{
  if (e.target !== d || d === editor) return;
  const rect = d.getBoundingClientRect();
  if (e.clientX<rect.left || e.clientX>rect.right || e.clientY<rect.top || e.clientY>rect.bottom) d.close();
}));
$('#main').addEventListener('change', event=>{
  if (event.target.id === 'archive-year') {
    timeline.select(event.target.value);
    page = 1;
    refresh(false).then(()=>$('#archive-year')?.focus({preventScroll:true}));
    return;
  }
  if (!event.target.matches('.source-filter')) return;
  sourceFilter = event.target.value;
  page = 1;
  refresh(false);
});
search.oninput = () => {
  clearTimeout(searchTimer);
  loadingSequence++;
  query = search.value.trim(); page = 1;
  if (['backups', 'releases'].includes(view) && query) {
    view = 'timeline';
    if (location.hash === '#releases') history.replaceState(null, '', location.pathname + location.search);
  }
  searchTimer = setTimeout(()=>refresh(false),160);
};
document.addEventListener('keydown', e=>{
  if (e.key==='/' && access.mode && !document.querySelector('dialog[open]') && !/INPUT|TEXTAREA/.test(document.activeElement.tagName)) { e.preventDefault(); search.focus(); }
});
fileInput.onchange = () => { $('#file-list').textContent = Array.from(fileInput.files,f=>f.name).join('、') || fileHint; };
function readUpload(file) {
  return new Promise((resolve,reject)=>{
    const reader = new FileReader();
    reader.onerror = () => reject(Error('附件读取失败。'));
    reader.onload = () => resolve({name:file.name, data:reader.result.split(',')[1]});
    reader.readAsDataURL(file);
  });
}
form.onsubmit = async event=>{
  event.preventDefault();
  const err = $('#form-error'), save = $('#save-entry');
  if (save.disabled || !access.canEdit) return;
  const item = editing;
  const files = Array.from(fileInput.files);
  const title = field('title').value.trim(), url = field('url').value.trim();
  const note = field('note').value.trim(), summary = field('summary').value.trim();
  const tags = Array.from(new Set(field('tags').value.split(/[,，、\n]/).map(t=>t.trim()).filter(Boolean)));
  err.textContent = '';
  if (!title && !url && !note && !summary && !files.length && !item?.files?.length) { err.textContent='请添加文字、链接或附件。'; return; }
  if (url && !safeLink(url)) { err.textContent='请使用 HTTP 或 HTTPS 链接。'; return; }
  if (files.length>8 || files.reduce((sum,f)=>sum+f.size,0)>16*1024*1024) { err.textContent='每次最多新增 8 个附件，合计 16 MB。'; return; }
  save.disabled = true; save.textContent = '保存中…';
  for (const close of editor.querySelectorAll('[data-close]')) close.disabled = true;
  let submitted = false;
  try {
    const payload = {title,url,note,summary,tags,type:field('type').value,source:field('source').value.trim(),files:await Promise.all(files.map(readUpload))};
    if (!access.canEdit) return;
    if (item) payload.revision = item.revision;
    submitted = true;
    const result = await request(item ? pathFor(item.id) : '/api/items', item ? 'PUT' : 'POST', payload);
    submitted = false;
    editor.close();
    toast(item ? '修改已保存' : '已保存到本地资料库');
    if (item) { await refresh(); await showDetail(result.item?.id || item.id); }
    else await go('timeline');
  } catch (error) {
    if (error.status === 507) err.textContent = error.message;
    else if (submitted && (!error.status || error.status >= 500)) err.textContent = '保存结果暂时无法确认。请先核对收藏列表，避免重复保存。';
    else if (error.status === 401) err.textContent = '请确认内容后重新保存。';
    else err.textContent = error.status === 409 ? '该收藏已在其他位置修改。你填写的内容仍在这里。请先复制要保留的修改，再关闭并重新打开最新版本。' : error.message;
  } finally {
    save.disabled = false; save.textContent = item ? '保存修改' : '保存收藏';
    for (const close of editor.querySelectorAll('[data-close]')) close.disabled = false;
  }
};
editor.addEventListener('cancel',e=>{if ($('#save-entry').disabled) e.preventDefault();});
if (location.hash === '#releases') view = 'releases';
window.addEventListener('hashchange', () => {
  if (location.hash === '#releases') go('releases');
  else if (view === 'releases') go('overview');
});
access.start();
window.addEventListener('focus', checkVersion);
document.addEventListener('visibilitychange', checkVersion);
window.addEventListener('online', checkVersion);
window.addEventListener('offline', access.offline);
setInterval(checkVersion, 6000);

})();
