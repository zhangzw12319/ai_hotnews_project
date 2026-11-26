'use strict';

class TimelineArchive {
  constructor() {
    this.months = new Map();
    this.days = new Map();
    this.years = new Map();
    this.reset();
  }

  reset() {
    this.period = '';
    this.visibleMonth = '';
    this.expanded = false;
    this.calendarKey = '';
  }

  setCounts(data, key) {
    this.months = new Map(data.months
      .filter(row => /^\d{4}-(0[1-9]|1[0-2])$/.test(row.month))
      .sort((a,b) => b.month.localeCompare(a.month))
      .map(row => [row.month, Number(row.count)]));
    this.days = new Map(data.days
      .filter(row => /^\d{4}-\d{2}-\d{2}$/.test(row.day))
      .map(row => [row.day, Number(row.count)]));
    this.years.clear();
    for (const [month, count] of this.months) {
      const year = month.slice(0,4);
      this.years.set(year, (this.years.get(year) || 0) + count);
    }
    if (!this.visibleMonth) this.visibleMonth = this.months.keys().next().value || this.today().slice(0,7);
    this.calendarKey = key;
  }

  today() {
    const now = new Date();
    return [now.getFullYear(), this.pad(now.getMonth()+1), this.pad(now.getDate())].join('-');
  }

  pad(n) { return String(n).padStart(2,'0'); }

  date(year, month, day) {
    const value = new Date(2000,0,1,12);
    value.setFullYear(year, month-1, day);
    return value;
  }

  monthLabel(month) {
    const [year, number] = month.split('-');
    return year + ' 年 ' + Number(number) + ' 月';
  }

  periodLabel() {
    if (!this.period) return '全部日期';
    if (this.period.length === 4) return this.period + ' 年';
    const month = this.monthLabel(this.period.slice(0,7));
    return this.period.length === 7 ? month : month + ' ' + Number(this.period.slice(8)) + ' 日';
  }

  applyPeriod(params) {
    if (this.period) {
      const key = {4:'year', 7:'month', 10:'day'}[this.period.length];
      params.set(key, this.period);
    }
  }

  select(period) {
    this.period = period;
    if (period.length >= 7) this.visibleMonth = period.slice(0,7);
    if (period.length === 4) {
      this.visibleMonth = Array.from(this.months.keys()).find(key=>key.startsWith(period+'-')) || period+'-01';
    }
  }

  setMonthOffset(offset) {
    const [year, month] = this.visibleMonth.split('-').map(Number);
    const value = this.date(year,month+offset,1);
    if (value.getFullYear() < 1 || value.getFullYear() > 9999) return;
    this.visibleMonth = String(value.getFullYear()).padStart(4,'0') + '-' + this.pad(value.getMonth()+1);
  }

  calendar() {
    const [year,month] = this.visibleMonth.split('-').map(Number);
    const monthName = this.monthLabel(this.visibleMonth);
    const weekday = (this.date(year,month,1).getDay()+6) % 7;
    const length = this.date(year,month+1,0).getDate();
    const today = this.today();
    const selectedDay = this.period.length === 10 && this.period.startsWith(this.visibleMonth);
    let stampDay = selectedDay ? this.period : '';
    let grid = '<span class="calendar-space" aria-hidden="true"></span>'.repeat(weekday);
    for (let number = 1; number <= length; number++) {
      const day = this.visibleMonth + '-' + this.pad(number);
      const count = this.days.get(day) || 0;
      if (!selectedDay && count) stampDay = day;
      const caption = monthName + ' ' + number + ' 日，' + count + ' 条收藏';
      grid += '<button class="calendar-day' + (count ? ' has-entries' : '') +
        '" id="archive-day-' + day + '" data-period="' + day + '" aria-label="' + caption +
        '" title="' + caption + '" aria-pressed="' + (this.period === day) + '"' +
        (day === today ? ' aria-current="date"' : '') + '>' + number + '</button>';
    }
    const stamp = stampDay ? Number(stampDay.slice(8)) : month;
    const stampTitle = stampDay ? (selectedDay ? '已选日期' : '最近收藏') : '浏览月份';
    const stampName = stampDay ? monthName : year+' 年';
    const stampInfo = stampDay ? '星期' + '日一二三四五六'[this.date(year,month,stamp).getDay()] : '该月无收藏';
    const week = Array.from('一二三四五六日', day=>'<span aria-hidden="true">'+day+'</span>').join('');
    return '<section class="calendar-card" aria-label="收藏日历"><div class="calendar-top"><h2>收藏日历</h2>' +
      '<span>' + (this.months.get(this.visibleMonth) || 0) + ' 条收藏</span></div><div class="calendar-body">' +
      '<div class="calendar-stamp"><small>'+stampTitle+'</small><strong>'+this.pad(stamp)+'</strong>' +
      '<span>'+stampName+'</span><span>'+stampInfo+'</span></div><div class="calendar-sheet">' +
      '<div class="calendar-month-nav"><button id="archive-prev" data-month-offset="-1" aria-label="查看上个月">‹</button>' +
      '<b>'+monthName+'</b><button id="archive-next" data-month-offset="1" aria-label="查看下个月">›</button></div>' +
      '<div class="calendar-week">'+week+'</div><div class="calendar-grid">'+grid+'</div></div></div></section>';
  }

  monthList() {
    if (!this.months.size) return '<section class="archive-months"><h2>年月归档</h2><p>当前筛选下暂无收藏。</p></section>';
    const year = this.visibleMonth.slice(0,4);
    const options = Array.from(new Set([year,...this.years.keys()])).sort().reverse().map(key =>
      '<option value="'+key+'"'+(key===year?' selected':'')+'>'+key+' 年</option>').join('');
    const yearCount = this.years.get(year) || 0;
    let months = '';
    for (const [month,count] of this.months) {
      if (month.startsWith(year+'-')) months += this.archiveRow(month, this.monthLabel(month), count);
    }
    return '<section class="archive-months"><div class="archive-months-head"><h2>年月归档</h2>' +
      '<select id="archive-year" aria-label="选择归档年份">'+options+'</select></div>' +
      this.archiveRow(year, '全年', yearCount) + months + '</section>';
  }

  archiveRow(key, label, count) {
    return '<button class="archive-month-row" id="archive-period-'+key+'" data-period="'+key+
      '" aria-pressed="'+(key === this.period)+'"><span>'+label+'</span><span>'+count+' 条</span></button>';
  }

  render(results, total, calendarIcon) {
    const clear = this.period ? '<button id="archive-clear" class="archive-clear" data-period="">清除日期</button>' : '';
    const counts = '<div class="archive-results"><span>' + this.periodLabel() + ' · ' + total +
      ' 条</span>' + clear + '</div>';
    return '<div class="timeline-layout"><div class="timeline-entries">'+counts+results+'</div>' +
      '<aside class="timeline-side"><button id="archive-toggle" data-archive-toggle aria-controls="archive-tools" aria-expanded="'+
      this.expanded+'">'+calendarIcon+' 日历与归档 <span aria-hidden="true">'+(this.expanded?'−':'+')+'</span></button>' +
      '<div id="archive-tools" class="'+(this.expanded?'expanded':'')+'">'+this.calendar()+this.monthList()+'</div></aside></div>';
  }
}
