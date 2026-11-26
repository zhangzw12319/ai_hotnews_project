// Add each major release here together with the matching Git version tag.
// Entries are displayed newest first, with version as a tie-breaker for same-day releases.
const SHIWEN_RELEASES = [
  {
    version: 'v0.2.0',
    date: '2026-11-26',
    title: '收藏分类与日期归档',
    changes: [
      ['分类', '新增「朋友圈分享」和「X观点」。添加或编辑收藏时，可以分别选择内容类型和来源，也可以填写自己的来源名称。'],
      ['时间线', '日历标出有收藏的日期，点选某一天即可回看当天的内容。按年和月浏览时，可以查看各月的收藏数量。'],
      ['版本', '网站代码纳入本地 Git 管理。主要功能变更在本页按版本归档。'],
    ],
  },
  {
    version: 'v0.1.0',
    date: '2026-11-26',
    title: '本地知识库基线',
    changes: [
      ['收藏', '在电脑和手机上保存链接、摘录、截图或 PDF。打开详情可以修改笔记、追加附件和标星。'],
      ['检索', 'SQLite 为 Markdown 笔记建立索引，支持搜索、主题筛选和时间线分页。'],
      ['备份', '在本机创建 ZIP 备份，可校验文件、试恢复索引，也可将资料恢复到新目录。'],
    ],
  },
];
