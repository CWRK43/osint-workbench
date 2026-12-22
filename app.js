'use strict';
/* OSINT Workbench — investigation case graph + evidence vault + transparent
   confidence scoring. Local-first: all data stays in this browser.
   Pivot modules query public sources only (username profiles, DNS/RDAP/crt.sh,
   email MX/Gravatar, Pwned Passwords k-anonymity, local EXIF). Public sources and authorized
   targets only. */
(function () {

var DATA_KEY = 'osintworkbench-data-v1';
var LANG_KEY = 'osintworkbench-lang';
var SCHEMA_VERSION = 1;
var MAX_IMPORT_BYTES = 2000000;
var CAPS = { cases: 50, entities: 500, links: 1000, evidence: 1000, str: 2000, label: 200, url: 2000 };

var ENTITY_TYPES = ['person', 'username', 'email', 'domain', 'ip', 'organization', 'url'];
var CASE_STATUSES = ['open', 'paused', 'closed'];
var EVIDENCE_METHODS = ['manual_note', 'screenshot', 'saved_page', 'archive_link', 'file'];

/* Confidence signals: log-odds weights. A skeptical prior means a single weak
   signal (e.g. the same username) can never look like proof. The engine never
   returns certainty: probability is capped below 100%. */
var PRIOR = -1.0;
var SIGNALS = {
  same_username:        { weight: 0.2 },
  same_display_name:    { weight: 0.6 },
  same_avatar:          { weight: 1.6 },
  same_bio:             { weight: 1.4 },
  cross_link:           { weight: 2.2 },
  same_email_public:    { weight: 2.4 },
  shared_domain:        { weight: 1.2 },
  timing_correlation:   { weight: 0.8 },
  generic_username:     { weight: -0.8 },
  recycled_username:    { weight: -1.0 },
  conflicting_details:  { weight: -1.5 }
};

function computeConfidence(signalKeys) {
  var seen = {}, reasons = [], sum = PRIOR;
  (signalKeys || []).forEach(function (k) {
    if (seen[k] || !SIGNALS[k]) return;
    seen[k] = true;
    sum += SIGNALS[k].weight;
    reasons.push({ key: k, weight: SIGNALS[k].weight });
  });
  var p = 1 / (1 + Math.exp(-sum));
  if (p > 0.99) p = 0.99; /* never certainty */
  var score = Math.round(p * 100);
  var band = score < 35 ? 'weak' : score < 60 ? 'moderate' : score < 85 ? 'strong' : 'very_strong';
  reasons.sort(function (a, b) { return Math.abs(b.weight) - Math.abs(a.weight); });
  return { score: score, probability: p, band: band, reasons: reasons };
}

/* ---------- i18n ---------- */
var STRINGS = {
  en: {
    app_title: 'OSINT Workbench',
    tagline: 'Investigation graph, evidence vault, transparent confidence. Local-first; public sources and authorized targets only.',
    cases: 'Cases', new_case: 'New case', case_title: 'Case title', question: 'Research question',
    authorized_target: 'Authorized target / scope', status: 'Status', create: 'Create', delete_case: 'Delete case',
    confirm_delete_case: 'Delete this case and all its data?',
    status_open: 'Open', status_paused: 'Paused', status_closed: 'Closed',
    graph: 'Link graph', entities: 'Entities', links: 'Links', evidence: 'Evidence', report: 'Report',
    add_entity: 'Add entity', entity_type: 'Type', label: 'Label', notes: 'Notes', add: 'Add',
    add_link: 'Add link', from: 'From', to: 'To', relation: 'Relation', source: 'Source',
    signals: 'Confidence signals', confidence: 'Confidence',
    add_evidence: 'Add evidence', url: 'Source URL', method: 'Capture method',
    observation: 'Observation (what was seen)', interpretation: 'Interpretation (what it may mean)',
    limitation: 'Limitation (what it does not prove)', captured_at: 'Captured (UTC)',
    hash: 'SHA-256 integrity hash', verify: 'Verify hash', hash_ok: 'Hash matches content',
    hash_bad: 'Hash does NOT match content',
    export_json: 'Export case JSON', import_json: 'Import JSON', print_report: 'Print report',
    import_ok: 'Import complete.', import_failed: 'Import rejected; existing data untouched.',
    no_case: 'Create a case to begin.', empty: 'Nothing here yet.',
    selected: 'Selected', delete: 'Delete', required: 'Required fields are missing or invalid.',
    invalid_url: 'URL must start with http:// or https://',
    disclaimer: 'A confidence score is an analyst aid, not proof. Matching usernames, avatars or names do not prove two accounts belong to the same person. Use public sources and authorized targets only; never bypass logins, use leaked private data, or identify faces.',
    claims: 'Claims (links) by confidence', evidence_list: 'Evidence',
    band_weak: 'Weak', band_moderate: 'Moderate', band_strong: 'Strong', band_very_strong: 'Very strong (still not proof)',
    type_person: 'Person', type_username: 'Username', type_email: 'Email', type_domain: 'Domain',
    type_ip: 'IP address', type_organization: 'Organization', type_url: 'URL',
    method_manual_note: 'Manual note', method_screenshot: 'Screenshot', method_saved_page: 'Saved page',
    method_archive_link: 'Archive link', method_file: 'File',
    sig_same_username: 'Same username', sig_same_display_name: 'Same display name',
    sig_same_avatar: 'Same avatar image', sig_same_bio: 'Same / near-identical bio',
    sig_cross_link: 'Accounts link to each other', sig_same_email_public: 'Same publicly listed email',
    sig_shared_domain: 'Shared domain / website', sig_timing_correlation: 'Correlated activity timing',
    sig_generic_username: 'Generic / common username', sig_recycled_username: 'Username may be recycled',
    sig_conflicting_details: 'Conflicting details (location, age, language…)',
    reason_prior: 'Skeptical prior (starts unconvinced)',
    storage_failed: 'Saving failed (storage full or unavailable). Export JSON as backup.',
    graph_hint: 'Tap a node to select it. Edge colour shows link confidence.',
    pivots: 'Pivot modules (public sources only)',
    pivots_hint: 'Queries go from your browser to public services. A result is a lead, not proof. Add findings to the case to score them.',
    pivot_username: 'Username pivot', pivot_domain: 'Domain pivot', pivot_email: 'Email pivot', pivot_file: 'Image / file metadata (local)',
    username: 'Username', domain: 'Domain', email: 'Email address', run: 'Run', checking: 'Checking…',
    add_to_case: 'Add to case', added_to_case: 'Added to case.',
    found: 'Profile page responded (candidate)', not_found: 'Not found (404)', unknown: 'Unknown (CORS, rate limit or network)',
    profile_links: 'Public profile links', username_limitation: 'A responding profile page does not prove the same person operates it; some sites return 200 for missing profiles (soft-404). Verify manually.',
    invalid_username: 'Username: 1-64 chars, letters/digits/._- only.',
    invalid_domain: 'Enter a valid domain like example.com',
    invalid_email: 'Enter a valid email address.',
    dns_records: 'DNS records (DNS over HTTPS)', rdap: 'Registration (RDAP)', subdomains: 'Subdomains from certificate transparency (crt.sh)',
    no_records: 'No records returned.', domain_limitation: 'DNS/RDAP/crt.sh show public registration and certificate data; absence of a record does not prove it never existed.',
    registrar: 'Registrar', created: 'Created', expires: 'Expires', status_label: 'Status', nameservers: 'Nameservers',
    mx_records: 'MX records for email domain', gravatar: 'Gravatar', gravatar_found: 'Public Gravatar profile/avatar exists for this email hash.',
    gravatar_not_found: 'No public Gravatar for this email hash.', gravatar_unknown: 'Gravatar check unknown (network/CORS).',
    email_limitation: 'MX shows the domain can receive mail; it does not prove this mailbox exists. Gravatar presence is public profile data only.',
    password_check: 'Password breach check (k-anonymity)', password: 'Password to check (never sent in full)',
    password_hint: 'Only the first 5 chars of the SHA-1 hash are sent to Have I Been Pwned; the password itself never leaves this device and is not stored.',
    password_found: 'This password appears in known breaches', password_not_found: 'Not found in the Pwned Passwords corpus.',
    password_limitation: 'Absence from the corpus does not prove a password is safe or unused elsewhere.',
    times: 'times', file_choose: 'Choose image/file (processed locally, no upload)',
    file_hash: 'File SHA-256', file_size: 'Size (bytes)', metadata: 'Metadata found', no_metadata: 'No EXIF/text metadata found by the supported JPEG/PNG parser. Other formats or chunks may still contain metadata.',
    gps_warning: 'WARNING: GPS coordinates present — sharing this file may reveal where it was taken.',
    file_limitation: 'Metadata can be edited or stripped; it suggests, never proves, origin or location. File was processed locally and not uploaded.',
    pivot_failed: 'Lookup failed or timed out. Check connection and try again.',
    lookup_failed: 'Lookup failed (network/service error) — this is not proof of absence.',
    truncated_note: 'Result list truncated for display/case size; full count may be larger.',
    gps_partial: 'WARNING: partial GPS metadata present — location data may be in this file.',
    source_label: 'Source', captured_label: 'Captured (UTC)', limitation_label: 'Limitation',
    relation_profile_candidate: 'public profile candidate', relation_subdomain: 'subdomain of', relation_email_domain: 'email domain',
    obs_username: 'Username pivot results', obs_domain: 'Domain pivot results', obs_email: 'Email pivot results', obs_file: 'Local file metadata',
    interp_lead: 'Lead for analyst verification; not proof of identity or ownership.',
    planned_modules: 'Pivot findings enter this graph as hashed evidence; verify every lead manually.'
  },
  fa: {
    app_title: 'میزکار تحقیقات OSINT',
    tagline: 'گراف تحقیق، خزانه‌ی شواهد و امتیاز اطمینان شفاف. داده‌ها روی همین دستگاه می‌ماند؛ فقط منابع عمومی و هدف مجاز.',
    cases: 'پرونده‌ها', new_case: 'پرونده‌ی تازه', case_title: 'عنوان پرونده', question: 'سؤال تحقیق',
    authorized_target: 'هدف مجاز / محدوده', status: 'وضعیت', create: 'بساز', delete_case: 'حذف پرونده',
    confirm_delete_case: 'این پرونده و همه‌ی داده‌هایش حذف شود؟',
    status_open: 'باز', status_paused: 'متوقف', status_closed: 'بسته',
    graph: 'گراف پیوندها', entities: 'موجودیت‌ها', links: 'پیوندها', evidence: 'شواهد', report: 'گزارش',
    add_entity: 'افزودن موجودیت', entity_type: 'نوع', label: 'برچسب', notes: 'یادداشت', add: 'بیفزا',
    add_link: 'افزودن پیوند', from: 'از', to: 'به', relation: 'رابطه', source: 'منبع',
    signals: 'نشانه‌های اطمینان', confidence: 'اطمینان',
    add_evidence: 'افزودن مدرک', url: 'نشانی منبع', method: 'روش ثبت',
    observation: 'مشاهده (چه دیده شد)', interpretation: 'تفسیر (چه معنایی ممکن است داشته باشد)',
    limitation: 'محدودیت (چه چیزی را ثابت نمی‌کند)', captured_at: 'زمان ثبت (UTC)',
    hash: 'هش یکپارچگی SHA-256', verify: 'راستی‌آزمایی هش', hash_ok: 'هش با محتوا می‌خواند',
    hash_bad: 'هش با محتوا نمی‌خواند',
    export_json: 'خروجی JSON پرونده', import_json: 'ورودی JSON', print_report: 'چاپ گزارش',
    import_ok: 'ورودی کامل شد.', import_failed: 'ورودی رد شد؛ داده‌ی موجود دست نخورد.',
    no_case: 'برای شروع یک پرونده بساز.', empty: 'هنوز چیزی اینجا نیست.',
    selected: 'انتخاب‌شده', delete: 'حذف', required: 'فیلدهای لازم ناقص یا نامعتبرند.',
    invalid_url: 'نشانی باید با http:// یا https:// شروع شود',
    disclaimer: 'امتیاز اطمینان ابزار تحلیل‌گر است، نه اثبات. یکسان‌بودن نام کاربری، آواتار یا نام ثابت نمی‌کند دو حساب مال یک نفرند. فقط منابع عمومی و هدف مجاز؛ هرگز دورزدن ورود، داده‌ی نشت‌کرده‌ی خصوصی یا شناسایی چهره ممنوع است.',
    claims: 'ادعاها (پیوندها) بر اساس اطمینان', evidence_list: 'شواهد',
    band_weak: 'ضعیف', band_moderate: 'متوسط', band_strong: 'قوی', band_very_strong: 'بسیار قوی (باز هم اثبات نیست)',
    type_person: 'شخص', type_username: 'نام کاربری', type_email: 'ایمیل', type_domain: 'دامنه',
    type_ip: 'نشانی IP', type_organization: 'سازمان', type_url: 'نشانی وب',
    method_manual_note: 'یادداشت دستی', method_screenshot: 'اسکرین‌شات', method_saved_page: 'صفحه‌ی ذخیره‌شده',
    method_archive_link: 'پیوند آرشیو', method_file: 'فایل',
    sig_same_username: 'نام کاربری یکسان', sig_same_display_name: 'نام نمایشی یکسان',
    sig_same_avatar: 'تصویر آواتار یکسان', sig_same_bio: 'بیوی یکسان یا تقریباً یکسان',
    sig_cross_link: 'حساب‌ها به هم پیوند داده‌اند', sig_same_email_public: 'ایمیل عمومی یکسان',
    sig_shared_domain: 'دامنه / وب‌سایت مشترک', sig_timing_correlation: 'هم‌زمانی فعالیت‌ها',
    sig_generic_username: 'نام کاربری عمومی و رایج', sig_recycled_username: 'احتمال بازیافت نام کاربری',
    sig_conflicting_details: 'جزئیات متعارض (مکان، سن، زبان…)',
    reason_prior: 'پیش‌فرض بدبینانه (از بی‌اعتمادی شروع می‌شود)',
    storage_failed: 'ذخیره ناموفق بود (حافظه پر یا در دسترس نیست). خروجی JSON را پشتیبان بگیر.',
    graph_hint: 'برای انتخاب، روی گره بزن. رنگ یال، اطمینان پیوند را نشان می‌دهد.',
    pivots: 'ماژول‌های pivot (فقط منابع عمومی)',
    pivots_hint: 'درخواست‌ها از مرورگر تو به سرویس‌های عمومی می‌روند. نتیجه سرنخ است، نه اثبات. برای امتیازدهی، یافته را به پرونده بیفزا.',
    pivot_username: 'pivot نام کاربری', pivot_domain: 'pivot دامنه', pivot_email: 'pivot ایمیل', pivot_file: 'متادیتای تصویر / فایل (محلی)',
    username: 'نام کاربری', domain: 'دامنه', email: 'نشانی ایمیل', run: 'اجرا', checking: 'در حال بررسی…',
    add_to_case: 'افزودن به پرونده', added_to_case: 'به پرونده افزوده شد.',
    found: 'صفحه پروفایل پاسخ داد (نامزد)', not_found: 'یافت نشد (404)', unknown: 'نامشخص (CORS، محدودیت نرخ یا شبکه)',
    profile_links: 'پیوندهای پروفایل عمومی', username_limitation: 'پاسخ‌دادن صفحه پروفایل ثابت نمی‌کند همان شخص آن را اداره می‌کند؛ بعضی سایت‌ها برای پروفایل ناموجود هم 200 برمی‌گردانند (soft-404). دستی راستی‌آزمایی کن.',
    invalid_username: 'نام کاربری: ۱ تا ۶۴ نویسه، فقط حرف/عدد/._-',
    invalid_domain: 'دامنه معتبر وارد کن، مثل example.com',
    invalid_email: 'نشانی ایمیل معتبر وارد کن.',
    dns_records: 'رکوردهای DNS (DNS روی HTTPS)', rdap: 'ثبت دامنه (RDAP)', subdomains: 'زیردامنه‌ها از شفافیت گواهی (crt.sh)',
    no_records: 'رکوردی برنگشت.', domain_limitation: 'DNS/RDAP/crt.sh داده عمومی ثبت و گواهی را نشان می‌دهند؛ نبود رکورد ثابت نمی‌کند هرگز وجود نداشته است.',
    registrar: 'ثبت‌کننده', created: 'ساخته‌شده', expires: 'انقضا', status_label: 'وضعیت', nameservers: 'نام‌سرورها',
    mx_records: 'رکوردهای MX دامنه ایمیل', gravatar: 'Gravatar', gravatar_found: 'برای هش این ایمیل، پروفایل/آواتار عمومی Gravatar وجود دارد.',
    gravatar_not_found: 'Gravatar عمومی برای هش این ایمیل نیست.', gravatar_unknown: 'بررسی Gravatar نامشخص است (شبکه/CORS).',
    email_limitation: 'MX نشان می‌دهد دامنه می‌تواند ایمیل بگیرد؛ ثابت نمی‌کند این صندوق پستی وجود دارد. حضور Gravatar فقط داده پروفایل عمومی است.',
    password_check: 'بررسی رمز در نشت‌ها (k-anonymity)', password: 'رمز برای بررسی (هرگز کامل ارسال نمی‌شود)',
    password_hint: 'فقط ۵ نویسه اول هش SHA-1 به Have I Been Pwned ارسال می‌شود؛ خود رمز از این دستگاه بیرون نمی‌رود و ذخیره نمی‌شود.',
    password_found: 'این رمز در نشت‌های شناخته‌شده دیده شده است', password_not_found: 'در مجموعه Pwned Passwords یافت نشد.',
    password_limitation: 'نبودن در مجموعه ثابت نمی‌کند رمز امن است یا جای دیگری استفاده نشده است.',
    times: 'بار', file_choose: 'تصویر/فایل را انتخاب کن (محلی پردازش می‌شود، بدون آپلود)',
    file_hash: 'SHA-256 فایل', file_size: 'حجم (بایت)', metadata: 'متادیتای یافت‌شده', no_metadata: 'تجزیه‌گر پشتیبانی‌شده JPEG/PNG متادیتای EXIF/متنی نیافت. قالب‌ها یا بخش‌های دیگر ممکن است هنوز متادیتا داشته باشند.',
    gps_warning: 'هشدار: مختصات GPS موجود است؛ اشتراک این فایل ممکن است مکان گرفته‌شدن آن را آشکار کند.',
    file_limitation: 'متادیتا قابل ویرایش یا حذف است؛ خاستگاه یا مکان را پیشنهاد می‌کند، هرگز ثابت نمی‌کند. فایل محلی پردازش شد و آپلود نشد.',
    pivot_failed: 'جستجو ناموفق بود یا زمانش تمام شد. اتصال را بررسی و دوباره تلاش کن.',
    lookup_failed: 'جستجو ناموفق بود (خطای شبکه/سرویس)؛ این اثبات نبودن نیست.',
    truncated_note: 'فهرست نتیجه برای نمایش/حجم پرونده بریده شده است؛ تعداد کامل ممکن است بیشتر باشد.',
    gps_partial: 'هشدار: متادیتای GPS ناقص موجود است؛ داده مکان ممکن است در این فایل باشد.',
    source_label: 'منبع', captured_label: 'زمان ثبت (UTC)', limitation_label: 'محدودیت',
    relation_profile_candidate: 'نامزد پروفایل عمومی', relation_subdomain: 'زیردامنه‌ی', relation_email_domain: 'دامنه ایمیل',
    obs_username: 'نتایج pivot نام کاربری', obs_domain: 'نتایج pivot دامنه', obs_email: 'نتایج pivot ایمیل', obs_file: 'متادیتای فایل محلی',
    interp_lead: 'سرنخ برای راستی‌آزمایی تحلیل‌گر؛ اثبات هویت یا مالکیت نیست.',
    planned_modules: 'یافته‌های pivot به‌صورت مدرک هش‌دار وارد این گراف می‌شوند؛ هر سرنخ را دستی راستی‌آزمایی کن.'
  }
};

/* ---------- pure helpers ---------- */
function uid() {
  return 'id-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 10);
}
function isStr(v, max) { return typeof v === 'string' && v.length <= max; }
function isValidUrl(u) {
  if (!isStr(u, CAPS.url) || !u) return false;
  try { var x = new URL(u); return (x.protocol === 'http:' || x.protocol === 'https:') && !x.username && !x.password; }
  catch (e) { return false; }
}
function canonicalEvidence(ev) {
  return JSON.stringify([ev.url, ev.capturedAt, ev.method, ev.observation, ev.interpretation, ev.limitation]);
}
function sha256Hex(text) {
  var enc = new TextEncoder().encode(text);
  return crypto.subtle.digest('SHA-256', enc).then(function (buf) {
    return Array.from(new Uint8Array(buf)).map(function (b) {
      return b.toString(16).padStart(2, '0');
    }).join('');
  });
}
function layoutGraph(entities, width, height) {
  var cx = width / 2, cy = height / 2;
  var r = Math.max(40, Math.min(width, height) / 2 - 50);
  return entities.map(function (e, i) {
    if (entities.length === 1) return { id: e.id, x: cx, y: cy };
    var a = (2 * Math.PI * i) / entities.length - Math.PI / 2;
    return { id: e.id, x: cx + r * Math.cos(a), y: cy + r * Math.sin(a) };
  });
}
function buildReport(caseData) {
  var byId = {};
  caseData.entities.forEach(function (e) { byId[e.id] = e; });
  var claims = caseData.links.map(function (l) {
    var c = computeConfidence(l.signals);
    return {
      linkId: l.id, from: byId[l.fromId] ? byId[l.fromId].label : '?',
      to: byId[l.toId] ? byId[l.toId].label : '?', relation: l.relation,
      source: l.source, score: c.score, band: c.band, reasons: c.reasons
    };
  }).sort(function (a, b) { return b.score - a.score; });
  return { title: caseData.title, question: caseData.question,
           authorizedTarget: caseData.authorizedTarget, status: caseData.status,
           claims: claims, evidence: caseData.evidence.slice() };
}

/* ---------- hostile import validation ---------- */
function validateCase(c, errors, path) {
  if (!c || typeof c !== 'object' || Array.isArray(c)) { errors.push(path + ': not an object'); return; }
  if (!isStr(c.id, 64) || !/^[A-Za-z0-9_-]+$/.test(c.id)) errors.push(path + '.id invalid');
  ['title', 'question', 'authorizedTarget'].forEach(function (f) {
    if (!isStr(c[f], CAPS.str)) errors.push(path + '.' + f + ' invalid');
  });
  if (CASE_STATUSES.indexOf(c.status) < 0) errors.push(path + '.status invalid');
  if (!isStr(c.createdAt, 40) || isNaN(Date.parse(c.createdAt))) errors.push(path + '.createdAt invalid');
  ['entities', 'links', 'evidence'].forEach(function (f) {
    if (!Array.isArray(c[f]) || c[f].length > CAPS[f]) errors.push(path + '.' + f + ' invalid or too many');
  });
  if (errors.length) return;
  var ids = Object.create(null);
  c.entities.forEach(function (e, i) {
    var p = path + '.entities[' + i + ']';
    if (!e || typeof e !== 'object') { errors.push(p); return; }
    if (!isStr(e.id, 64) || !/^[A-Za-z0-9_-]+$/.test(e.id) || ids[e.id]) errors.push(p + '.id invalid/duplicate');
    ids[e.id] = true;
    if (ENTITY_TYPES.indexOf(e.type) < 0) errors.push(p + '.type invalid');
    if (!isStr(e.label, CAPS.label) || !e.label.trim()) errors.push(p + '.label invalid');
    if (!isStr(e.notes || '', CAPS.str)) errors.push(p + '.notes invalid');
  });
  var linkIds = Object.create(null);
  c.links.forEach(function (l, i) {
    var p = path + '.links[' + i + ']';
    if (!l || typeof l !== 'object') { errors.push(p); return; }
    if (!isStr(l.id, 64) || !/^[A-Za-z0-9_-]+$/.test(l.id) || linkIds[l.id]) errors.push(p + '.id invalid/duplicate');
    linkIds[l.id] = true;
    if (!ids[l.fromId] || !ids[l.toId]) errors.push(p + ' references unknown entity');
    if (l.fromId === l.toId) errors.push(p + ' self-link');
    if (!isStr(l.relation, CAPS.label) || !isStr(l.source, CAPS.str)) errors.push(p + ' text invalid');
    if (!Array.isArray(l.signals) || l.signals.length > 20 ||
        new Set(l.signals).size !== l.signals.length ||
        l.signals.some(function (s) { return !SIGNALS[s]; }))
      errors.push(p + '.signals invalid');
  });
  var evIds = Object.create(null);
  c.evidence.forEach(function (ev, i) {
    var p = path + '.evidence[' + i + ']';
    if (!ev || typeof ev !== 'object') { errors.push(p); return; }
    if (!isStr(ev.id, 64) || !/^[A-Za-z0-9_-]+$/.test(ev.id) || evIds[ev.id]) errors.push(p + '.id invalid/duplicate');
    evIds[ev.id] = true;
    if (!isValidUrl(ev.url) && !/^local-file:[^\s]{1,500}$/.test(ev.url)) errors.push(p + '.url invalid');
    if (!isStr(ev.capturedAt, 40) || isNaN(Date.parse(ev.capturedAt))) errors.push(p + '.capturedAt invalid');
    if (EVIDENCE_METHODS.indexOf(ev.method) < 0) errors.push(p + '.method invalid');
    ['observation', 'interpretation', 'limitation'].forEach(function (f) {
      if (!isStr(ev[f], CAPS.str)) errors.push(p + '.' + f + ' invalid');
    });
    if (!isStr(ev.hash, 64) || !/^[0-9a-f]{64}$/.test(ev.hash)) errors.push(p + '.hash invalid');
  });
}
function validateImportText(text) {
  var errors = [];
  if (typeof text !== 'string' || text.length > MAX_IMPORT_BYTES)
    return { ok: false, errors: ['file too large'] };
  var data;
  try { data = JSON.parse(text); } catch (e) { return { ok: false, errors: ['not JSON'] }; }
  /* Accept either a full state export or a single-case export. */
  var cases = null;
  if (data && data.schemaVersion === SCHEMA_VERSION && Array.isArray(data.cases)) cases = data.cases;
  else if (data && data.schemaVersion === SCHEMA_VERSION && data.case) cases = [data.case];
  else return { ok: false, errors: ['unknown schema'] };
  if (!cases.length || cases.length > CAPS.cases) return { ok: false, errors: ['no cases or too many cases'] };
  var caseIds = Object.create(null);
  cases.forEach(function (c, i) {
    validateCase(c, errors, 'cases[' + i + ']');
    if (c && caseIds[c.id]) errors.push('duplicate case id');
    if (c) caseIds[c.id] = true;
  });
  if (errors.length) return { ok: false, errors: errors };
  return { ok: true, errors: [], cases: cases };
}
/* Async: verify every evidence hash actually matches its content. */
function verifyCaseHashes(cases) {
  var jobs = [];
  cases.forEach(function (c) {
    c.evidence.forEach(function (ev) {
      jobs.push(sha256Hex(canonicalEvidence(ev)).then(function (h) { return h === ev.hash; }));
    });
  });
  return Promise.all(jobs).then(function (r) { return r.every(Boolean); });
}

/* ---------- pivot modules: public sources only ---------- */
var USERNAME_SITES = [
  { name: 'GitHub', url: 'https://github.com/{u}', check: 'https://api.github.com/users/{u}' },
  { name: 'GitLab', url: 'https://gitlab.com/{u}' },
  { name: 'Reddit', url: 'https://www.reddit.com/user/{u}' },
  { name: 'X', url: 'https://x.com/{u}' },
  { name: 'Instagram', url: 'https://www.instagram.com/{u}/' },
  { name: 'Telegram', url: 'https://t.me/{u}' },
  { name: 'YouTube', url: 'https://www.youtube.com/@{u}' },
  { name: 'TikTok', url: 'https://www.tiktok.com/@{u}' },
  { name: 'Twitch', url: 'https://www.twitch.tv/{u}' },
  { name: 'Pinterest', url: 'https://www.pinterest.com/{u}/' },
  { name: 'Medium', url: 'https://medium.com/@{u}' },
  { name: 'Dev.to', url: 'https://dev.to/{u}' },
  { name: 'Keybase', url: 'https://keybase.io/{u}' },
  { name: 'Hacker News', url: 'https://news.ycombinator.com/user?id={u}' }
];
function validateUsername(u) {
  return typeof u === 'string' && /^[A-Za-z0-9]([A-Za-z0-9._-]{0,62}[A-Za-z0-9])?$/.test(u.trim()) &&
    u.trim().indexOf('..') < 0;
}
function usernameProfileUrls(u) {
  var enc = encodeURIComponent(u.trim());
  return USERNAME_SITES.map(function (s) {
    return { name: s.name, url: s.url.replace('{u}', enc),
             checkUrl: (s.check || s.url).replace('{u}', enc) };
  });
}
/* Honest classification: 200 = candidate only (soft-404 exists),
   404/410 = not found, anything else = unknown. Never proof. */
function classifyProfileStatus(status) {
  if (status === 200) return 'found';
  if (status === 404 || status === 410) return 'not_found';
  return 'unknown';
}
function normalizeDomain(input) {
  if (typeof input !== 'string') return null;
  var d = input.trim().toLowerCase();
  d = d.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.$/, '');
  if (d.length > 253 || d.indexOf('.') < 0) return null;
  var labels = d.split('.');
  for (var i = 0; i < labels.length; i++) {
    if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(labels[i])) return null;
  }
  if (!/^[a-z]{2,}$/.test(labels[labels.length - 1])) return null;
  return d;
}
var DNS_TYPES = { 1: 'A', 28: 'AAAA', 15: 'MX', 16: 'TXT', 2: 'NS', 5: 'CNAME', 6: 'SOA' };
function parseDohResponse(json) {
  var out = [];
  if (!json || !Array.isArray(json.Answer)) return out;
  json.Answer.slice(0, 200).forEach(function (a) {
    if (!a || typeof a.data !== 'string') return;
    out.push({ type: DNS_TYPES[a.type] || String(a.type), name: String(a.name || ''),
               ttl: typeof a.TTL === 'number' ? a.TTL : null,
               data: a.data.replace(/^"|"$/g, '').slice(0, 500) });
  });
  return out;
}
function parseRdap(json) {
  var out = { registrar: null, created: null, expires: null, status: [], nameservers: [] };
  if (!json || typeof json !== 'object') return out;
  if (Array.isArray(json.status)) out.status = json.status.slice(0, 20).map(String);
  if (Array.isArray(json.nameservers))
    out.nameservers = json.nameservers.slice(0, 20).map(function (n) {
      return String((n && n.ldhName) || '').toLowerCase();
    }).filter(Boolean);
  if (Array.isArray(json.events)) json.events.forEach(function (e) {
    if (!e) return;
    if (e.eventAction === 'registration') out.created = String(e.eventDate || '');
    if (e.eventAction === 'expiration') out.expires = String(e.eventDate || '');
  });
  if (Array.isArray(json.entities)) json.entities.forEach(function (en) {
    if (!en || !Array.isArray(en.roles) || en.roles.indexOf('registrar') < 0) return;
    var v = en.vcardArray && en.vcardArray[1];
    if (Array.isArray(v)) v.forEach(function (row) {
      if (Array.isArray(row) && row[0] === 'fn') out.registrar = String(row[3] || '');
    });
    if (!out.registrar && en.handle) out.registrar = String(en.handle);
  });
  return out;
}
function parseCrtSh(json, domain) {
  var seen = {}, out = [];
  if (!Array.isArray(json)) return out;
  json.slice(0, 2000).forEach(function (row) {
    var names = String((row && row.name_value) || '').split('\n');
    names.forEach(function (n) {
      n = n.trim().toLowerCase().replace(/^\*\./, '');
      if (!n || seen[n]) return;
      if (domain && n !== domain && n.slice(-(domain.length + 1)) !== '.' + domain) return;
      if (!normalizeDomain(n)) return;
      seen[n] = true; out.push(n);
    });
  });
  return out.sort().slice(0, 200);
}
function validateEmail(e) {
  if (typeof e !== 'string' || e.length > 254) return null;
  var m = e.trim().toLowerCase().match(/^[^@\s]+@([^@\s]+)$/);
  if (!m) return null;
  var dom = normalizeDomain(m[1]);
  if (!dom) return null;
  var local = e.trim().toLowerCase().split('@')[0];
  if (!/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$/.test(local) || local.indexOf('..') >= 0 ||
      local[0] === '.' || local[local.length - 1] === '.') return null;
  return { email: local + '@' + dom, domain: dom };
}
function parsePwnedRange(text, suffix) {
  if (typeof text !== 'string' || typeof suffix !== 'string') return 0;
  var target = suffix.toUpperCase(), count = 0;
  text.split('\n').forEach(function (line) {
    var parts = line.trim().split(':');
    if (parts[0] && parts[0].toUpperCase() === target) {
      var n = parseInt(parts[1], 10);
      if (isFinite(n) && n > 0) count = n;
    }
  });
  return count;
}
function sha1Hex(text) {
  return crypto.subtle.digest('SHA-1', new TextEncoder().encode(text)).then(function (buf) {
    return Array.from(new Uint8Array(buf)).map(function (b) {
      return b.toString(16).padStart(2, '0');
    }).join('').toUpperCase();
  });
}
function sha256BytesHex(buffer) {
  return crypto.subtle.digest('SHA-256', buffer).then(function (buf) {
    return Array.from(new Uint8Array(buf)).map(function (b) {
      return b.toString(16).padStart(2, '0');
    }).join('');
  });
}
/* fetch with timeout; fetchImpl injectable for tests. */
function fetchWithTimeout(url, options, timeoutMs, fetchImpl) {
  var f = fetchImpl || (typeof fetch !== 'undefined' ? fetch : null);
  if (!f) return Promise.reject(new Error('fetch unavailable'));
  var ms = timeoutMs || 8000;
  if (typeof AbortController !== 'undefined' && !fetchImpl) {
    var ctrl = new AbortController();
    var timer = setTimeout(function () { ctrl.abort(); }, ms);
    var opts = {}; for (var k in (options || {})) opts[k] = options[k];
    opts.signal = ctrl.signal;
    return f(url, opts).then(function (r) { clearTimeout(timer); return r; },
      function (e) { clearTimeout(timer); throw e; });
  }
  return Promise.race([
    f(url, options || {}),
    new Promise(function (_, reject) {
      setTimeout(function () { reject(new Error('timeout')); }, ms);
    })
  ]);
}

/* ---------- local EXIF / PNG text metadata (no upload) ---------- */
function parseExif(buffer) {
  var out = { tags: {}, gps: null, gpsPartial: false };
  try {
    var v = new DataView(buffer);
    if (v.byteLength < 4) return out;
    /* PNG text chunks */
    if (v.getUint32(0) === 0x89504E47) {
      var off = 8, dec = new TextDecoder('utf-8', { fatal: false });
      while (off + 12 <= v.byteLength) {
        var len = v.getUint32(off), type = '';
        for (var i = 0; i < 4; i++) type += String.fromCharCode(v.getUint8(off + 4 + i));
        if ((type === 'tEXt' || type === 'iTXt') && len > 0 && len < 100000 &&
            off + 12 + len <= v.byteLength) {
          var raw = dec.decode(new Uint8Array(buffer, off + 8, len));
          var nul = raw.indexOf('\0');
          if (nul > 0) {
            var val = raw.slice(nul + 1);
            if (type === 'iTXt') {
              /* keyword\0 compressionFlag(1) compressionMethod(1) language\0 translated\0 text */
              var rest = val.slice(2);
              var n1 = rest.indexOf('\0'), n2 = n1 >= 0 ? rest.indexOf('\0', n1 + 1) : -1;
              val = n2 >= 0 ? rest.slice(n2 + 1) : '';
              if (val.charCodeAt(0) === 1) val = ''; /* compressed: not decoded */
            }
            if (val.trim()) out.tags[raw.slice(0, nul).slice(0, 80)] =
              val.replace(/\0/g, ' ').trim().slice(0, 500);
          }
        }
        if (type === 'IEND' || len > v.byteLength) break;
        off += 12 + len;
      }
      return out;
    }
    /* JPEG APP1 Exif */
    if (v.getUint16(0) !== 0xFFD8) return out;
    var pos = 2, tiff = -1;
    while (pos + 4 <= v.byteLength) {
      if (v.getUint8(pos) !== 0xFF) break;
      var marker = v.getUint8(pos + 1);
      if (marker === 0xDA || marker === 0xD9) break;
      var segLen = v.getUint16(pos + 2);
      if (segLen < 2) break;
      if (marker === 0xE1 && pos + 10 <= v.byteLength &&
          v.getUint32(pos + 4) === 0x45786966 && v.getUint16(pos + 8) === 0) {
        tiff = pos + 10; break;
      }
      pos += 2 + segLen;
    }
    if (tiff < 0 || tiff + 8 > v.byteLength) return out;
    var little = v.getUint16(tiff) === 0x4949;
    var u16 = function (o) { return v.getUint16(o, little); };
    var u32 = function (o) { return v.getUint32(o, little); };
    if (u16(tiff + 2) !== 42) return out;
    var NAMES = { 0x010F: 'Make', 0x0110: 'Model', 0x0131: 'Software', 0x0132: 'DateTime',
      0x013B: 'Artist', 0x010E: 'ImageDescription', 0x8298: 'Copyright',
      0x9003: 'DateTimeOriginal', 0x9004: 'DateTimeDigitized', 0xA002: 'PixelXDimension',
      0xA003: 'PixelYDimension', 0x8827: 'ISOSpeed', 0x829A: 'ExposureTime',
      0x829D: 'FNumber', 0x920A: 'FocalLength', 0x0112: 'Orientation' };
    function readValue(off, type, count) {
      var sizes = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8 };
      var total = (sizes[type] || 1) * count;
      var base = total <= 4 ? off : tiff + u32(off);
      if (base < 0 || base + Math.min(total, 8) > v.byteLength) return null;
      if (type === 2) {
        var s = '';
        for (var i = 0; i < Math.min(count, 500) && base + i < v.byteLength; i++) {
          var ch = v.getUint8(base + i); if (ch === 0) break;
          s += String.fromCharCode(ch);
        }
        return s.trim();
      }
      var vals = [];
      for (var j = 0; j < Math.min(count, 4); j++) {
        if (type === 3) vals.push(u16(base + j * 2));
        else if (type === 4) vals.push(u32(base + j * 4));
        else if (type === 5 || type === 10) {
          var num = type === 5 ? u32(base + j * 8) : v.getInt32(base + j * 8, little);
          var den = type === 5 ? u32(base + j * 8 + 4) : v.getInt32(base + j * 8 + 4, little);
          vals.push(den ? num / den : 0);
        } else if (type === 9) vals.push(v.getInt32(base + j * 4, little));
        else vals.push(v.getUint8(base + j));
      }
      return count === 1 ? vals[0] : vals;
    }
    function readIfd(ifdOff, collect) {
      var base = tiff + ifdOff;
      if (base + 2 > v.byteLength) return {};
      var n = Math.min(u16(base), 200), pointers = {};
      for (var i = 0; i < n; i++) {
        var e = base + 2 + i * 12;
        if (e + 12 > v.byteLength) break;
        var tag = u16(e), type = u16(e + 2), count = u32(e + 4);
        if (count > 100000) continue;
        var val = readValue(e + 8, type, count);
        if (tag === 0x8769) pointers.exif = val;
        else if (tag === 0x8825) pointers.gps = val;
        else if (collect && NAMES[tag] && val !== null && val !== '')
          out.tags[NAMES[tag]] = Array.isArray(val) ? val.join(', ') : String(val);
        else if (!collect) pointers[tag] = val;
      }
      return pointers;
    }
    var p0 = readIfd(u32(tiff + 4), true);
    if (typeof p0.exif === 'number') readIfd(p0.exif, true);
    if (typeof p0.gps === 'number') {
      var g = readIfd(p0.gps, false);
      function dms(arr, ref) {
        if (!Array.isArray(arr) || arr.length < 3) return null;
        var d = arr[0] + arr[1] / 60 + arr[2] / 3600;
        if (ref === 'S' || ref === 'W') d = -d;
        return Math.round(d * 1e6) / 1e6;
      }
      var lat = dms(g[2], g[1]), lon = dms(g[4], g[3]);
      if ((g[1] || g[2] || g[3] || g[4]) && (lat === null || lon === null ||
          Math.abs(lat) > 90 || Math.abs(lon) > 180)) out.gpsPartial = true;
      if (lat !== null && lon !== null) {
        out.gps = { lat: lat, lon: lon };
        out.tags.GPSLatitude = String(lat); out.tags.GPSLongitude = String(lon);
      }
    }
  } catch (e) { /* malformed file: return what we have */ }
  return out;
}

/* ---------- browser UI ---------- */
if (typeof document !== 'undefined') {
  var lang = 'en';
  try {
    lang = localStorage.getItem(LANG_KEY) ||
      ((navigator.language || 'en').toLowerCase().indexOf('fa') === 0 ? 'fa' : 'en');
  } catch (e) { /* storage unavailable */ }
  if (!STRINGS[lang]) lang = 'en';

  var state = { cases: [], activeCaseId: null };
  try {
    var raw = localStorage.getItem(DATA_KEY);
    if (raw) {
      var v0 = validateImportText(JSON.stringify(
        { schemaVersion: SCHEMA_VERSION, cases: JSON.parse(raw).cases }));
      if (v0.ok) {
        state.cases = v0.cases;
        var savedActive = JSON.parse(raw).activeCaseId;
        state.activeCaseId = v0.cases.some(function (c) { return c.id === savedActive; })
          ? savedActive : (v0.cases[0] ? v0.cases[0].id : null);
      } /* corrupt storage: start empty rather than crash */
    }
  } catch (e) { /* start empty; never crash on corrupt storage */ }

  var selectedEntityId = null;
  var $ = function (id) { return document.getElementById(id); };
  function t(k) { return STRINGS[lang][k] || STRINGS.en[k] || k; }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function fmtNum(n) { return new Intl.NumberFormat(lang === 'fa' ? 'fa-IR' : 'en-US').format(n); }
  function activeCase() {
    return state.cases.filter(function (c) { return c.id === state.activeCaseId; })[0] || null;
  }
  function save() {
    try { localStorage.setItem(DATA_KEY, JSON.stringify(state)); return true; }
    catch (e) { alert(t('storage_failed')); return false; }
  }
  function bandColor(band) {
    return { weak: '#b45309', moderate: '#ca8a04', strong: '#15803d', very_strong: '#166534' }[band];
  }
  function confidenceHtml(signals) {
    var c = computeConfidence(signals);
    var reasons = '<li>' + esc(t('reason_prior')) + ' (' + PRIOR.toFixed(1) + ')</li>' +
      c.reasons.map(function (r) {
        return '<li>' + esc(t('sig_' + r.key)) + ' (' + (r.weight > 0 ? '+' : '') + r.weight.toFixed(1) + ')</li>';
      }).join('');
    return '<span class="badge badge-' + c.band + '">' +
      esc(t('confidence')) + ': ' + fmtNum(c.score) + '% · ' + esc(t('band_' + c.band)) + '</span>' +
      '<ul class="reasons">' + reasons + '</ul>';
  }

  function render() {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === 'fa' ? 'rtl' : 'ltr';
    document.title = t('app_title');
    $('app-title').textContent = t('app_title');
    $('tagline').textContent = t('tagline');
    $('disclaimer').textContent = t('disclaimer');
    $('planned').textContent = t('planned_modules');
    $('lang-en').classList.toggle('on', lang === 'en');
    $('lang-fa').classList.toggle('on', lang === 'fa');

    /* case bar */
    var sel = $('case-select');
    sel.innerHTML = state.cases.map(function (c) {
      return '<option value="' + esc(c.id) + '"' + (c.id === state.activeCaseId ? ' selected' : '') + '>' +
        esc(c.title) + ' (' + esc(t('status_' + c.status)) + ')</option>';
    }).join('');
    $('cases-label').textContent = t('cases');
    $('new-case-btn').textContent = t('new_case');
    $('delete-case-btn').textContent = t('delete_case');
    $('export-btn').textContent = t('export_json');
    $('import-label').textContent = t('import_json');
    $('print-btn').textContent = t('print_report');

    var c = activeCase();
    $('workspace').hidden = !c;
    $('no-case').hidden = !!c;
    $('no-case').textContent = t('no_case');
    if (!c) return;

    $('case-head').innerHTML = '<h2>' + esc(c.title) + '</h2><p><strong>' + esc(t('question')) +
      ':</strong> ' + esc(c.question) + '</p><p><strong>' + esc(t('authorized_target')) +
      ':</strong> ' + esc(c.authorizedTarget) + ' · ' + esc(t('status_' + c.status)) + '</p>';

    renderPivotLabels();
    renderGraph(c); renderEntities(c); renderLinks(c); renderEvidence(c); renderReport(c);
    fillForms(c);
  }

  function renderGraph(c) {
    $('graph-title').textContent = t('graph');
    $('graph-hint').textContent = t('graph_hint');
    var W = 640, H = 420, pos = {};
    layoutGraph(c.entities, W, H).forEach(function (p) { pos[p.id] = p; });
    var edges = c.links.map(function (l) {
      var a = pos[l.fromId], b = pos[l.toId]; if (!a || !b) return '';
      var conf = computeConfidence(l.signals);
      return '<line x1="' + a.x + '" y1="' + a.y + '" x2="' + b.x + '" y2="' + b.y +
        '" stroke="' + bandColor(conf.band) + '" stroke-width="2.5"><title>' +
        esc(l.relation) + ' · ' + conf.score + '%</title></line>';
    }).join('');
    var nodes = c.entities.map(function (e) {
      var p = pos[e.id];
      var selCls = e.id === selectedEntityId ? ' class="node selected"' : ' class="node"';
      return '<g' + selCls + ' data-entity="' + esc(e.id) + '" tabindex="0" role="button" aria-label="' +
        esc(e.label) + '"><circle cx="' + p.x + '" cy="' + p.y + '" r="26"></circle>' +
        '<text x="' + p.x + '" y="' + (p.y + 42) + '" text-anchor="middle"><title>' + esc(e.label) + '</title>' +
        esc(e.label.length > 24 ? e.label.slice(0, 23) + '…' : e.label) + '</text>' +
        '<text class="ntype" x="' + p.x + '" y="' + (p.y + 4) + '" text-anchor="middle">' +
        esc(t('type_' + e.type)) + '</text></g>';
    }).join('');
    $('graph').innerHTML = c.entities.length
      ? '<svg viewBox="0 0 ' + W + ' ' + H + '" dir="ltr" role="img">' + edges + nodes + '</svg>'
      : '<p>' + esc(t('empty')) + '</p>';
    Array.prototype.forEach.call(document.querySelectorAll('#graph .node'), function (g) {
      g.addEventListener('click', function () { selectedEntityId = g.getAttribute('data-entity'); render(); });
      g.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault(); selectedEntityId = g.getAttribute('data-entity'); render();
        }
      });
    });
  }

  function renderEntities(c) {
    $('entities-title').textContent = t('entities');
    $('entity-list').innerHTML = c.entities.length ? c.entities.map(function (e) {
      return '<li' + (e.id === selectedEntityId ? ' class="selected"' : '') + '><strong>' + esc(e.label) +
        '</strong> · ' + esc(t('type_' + e.type)) +
        (e.notes ? '<br>' + esc(e.notes) : '') +
        ' <button data-del-entity="' + esc(e.id) + '">' + esc(t('delete')) + '</button></li>';
    }).join('') : '<li>' + esc(t('empty')) + '</li>';
    bindDeletes('data-del-entity', function (id) {
      c.entities = c.entities.filter(function (e) { return e.id !== id; });
      c.links = c.links.filter(function (l) { return l.fromId !== id && l.toId !== id; });
      if (selectedEntityId === id) selectedEntityId = null;
    });
  }
  function renderLinks(c) {
    $('links-title').textContent = t('links');
    var byId = {}; c.entities.forEach(function (e) { byId[e.id] = e; });
    $('link-list').innerHTML = c.links.length ? c.links.map(function (l) {
      return '<li><strong>' + esc(byId[l.fromId].label) + '</strong> — ' + esc(l.relation) +
        ' → <strong>' + esc(byId[l.toId].label) + '</strong><br>' + esc(t('source')) + ': ' + esc(l.source) +
        '<br>' + confidenceHtml(l.signals) +
        ' <button data-del-link="' + esc(l.id) + '">' + esc(t('delete')) + '</button></li>';
    }).join('') : '<li>' + esc(t('empty')) + '</li>';
    bindDeletes('data-del-link', function (id) {
      c.links = c.links.filter(function (l) { return l.id !== id; });
    });
  }
  function renderEvidence(c) {
    $('evidence-title').textContent = t('evidence');
    $('evidence-list').innerHTML = c.evidence.length ? c.evidence.map(function (ev) {
      return '<li>' + (ev.url.indexOf('local-file:') === 0
        ? '<span dir="ltr">' + esc(ev.url) + '</span>'
        : '<a href="' + esc(ev.url) + '" target="_blank" rel="noopener noreferrer">' + esc(ev.url) + '</a>') + '<br>' +
        esc(t('captured_at')) + ': <span dir="ltr">' + esc(ev.capturedAt) + '</span> · ' + esc(t('method_' + ev.method)) +
        '<br><strong>' + esc(t('observation')) + ':</strong> ' + esc(ev.observation) +
        '<br><strong>' + esc(t('interpretation')) + ':</strong> ' + esc(ev.interpretation) +
        '<br><strong>' + esc(t('limitation')) + ':</strong> ' + esc(ev.limitation) +
        '<br><code dir="ltr">' + esc(ev.hash) + '</code> ' +
        '<button data-verify="' + esc(ev.id) + '">' + esc(t('verify')) + '</button> ' +
        '<span id="verify-' + esc(ev.id) + '"></span> ' +
        '<button data-del-evidence="' + esc(ev.id) + '">' + esc(t('delete')) + '</button></li>';
    }).join('') : '<li>' + esc(t('empty')) + '</li>';
    bindDeletes('data-del-evidence', function (id) {
      c.evidence = c.evidence.filter(function (e) { return e.id !== id; });
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-verify]'), function (btn) {
      btn.addEventListener('click', function () {
        var ev = c.evidence.filter(function (e) { return e.id === btn.getAttribute('data-verify'); })[0];
        sha256Hex(canonicalEvidence(ev)).then(function (h) {
          $('verify-' + ev.id).textContent = h === ev.hash ? t('hash_ok') : t('hash_bad');
        });
      });
    });
  }
  function renderReport(c) {
    $('report-title').textContent = t('report');
    var r = buildReport(c);
    $('report-body').innerHTML =
      '<h3>' + esc(r.title) + '</h3><p><strong>' + esc(t('question')) + ':</strong> ' + esc(r.question) +
      '</p><p><strong>' + esc(t('authorized_target')) + ':</strong> ' + esc(r.authorizedTarget) + '</p>' +
      '<h4>' + esc(t('claims')) + '</h4>' +
      (r.claims.length ? '<ol>' + r.claims.map(function (cl) {
        return '<li><strong>' + esc(cl.from) + '</strong> — ' + esc(cl.relation) + ' → <strong>' + esc(cl.to) +
          '</strong><br>' + confidenceHtml(cl.reasons.map(function (x) { return x.key; })) +
          '<br>' + esc(t('source')) + ': ' + esc(cl.source) + '</li>';
      }).join('') + '</ol>' : '<p>' + esc(t('empty')) + '</p>') +
      '<h4>' + esc(t('evidence_list')) + '</h4>' +
      (r.evidence.length ? '<ol>' + r.evidence.map(function (ev) {
        return '<li><span dir="ltr">' + esc(ev.url) + '</span> · <span dir="ltr">' + esc(ev.capturedAt) +
          '</span><br>' + esc(ev.observation) + '<br><em>' + esc(t('limitation')) + ':</em> ' + esc(ev.limitation) +
          '<br><code dir="ltr">' + esc(ev.hash) + '</code></li>';
      }).join('') + '</ol>' : '<p>' + esc(t('empty')) + '</p>') +
      '<p class="disclaimer">' + esc(t('disclaimer')) + '</p>';
  }
  function bindDeletes(attr, fn) {
    Array.prototype.forEach.call(document.querySelectorAll('[' + attr + ']'), function (btn) {
      btn.addEventListener('click', function () { fn(btn.getAttribute(attr)); save(); render(); });
    });
  }
  function fillForms(c) {
    /* Preserve in-progress form state across re-renders (e.g. node selection). */
    var prevSignals = Array.prototype.map.call(
      document.querySelectorAll('#signal-boxes input:checked'), function (i) { return i.value; });
    var prevFrom = $('link-from').value, prevTo = $('link-to').value, prevType = $('entity-type').value;
    $('add-entity-title').textContent = t('add_entity');
    $('entity-type-label').textContent = t('entity_type');
    $('entity-label-label').textContent = t('label');
    $('entity-notes-label').textContent = t('notes');
    $('entity-type').innerHTML = ENTITY_TYPES.map(function (x) {
      return '<option value="' + x + '">' + esc(t('type_' + x)) + '</option>';
    }).join('');
    $('add-link-title').textContent = t('add_link');
    $('link-from-label').textContent = t('from'); $('link-to-label').textContent = t('to');
    $('link-relation-label').textContent = t('relation'); $('link-source-label').textContent = t('source');
    $('signals-label').textContent = t('signals');
    var opts = c.entities.map(function (e) {
      return '<option value="' + esc(e.id) + '">' + esc(e.label) + '</option>';
    }).join('');
    $('link-from').innerHTML = opts; $('link-to').innerHTML = opts;
    $('signal-boxes').innerHTML = Object.keys(SIGNALS).map(function (k) {
      return '<label class="signal"><input type="checkbox" value="' + k + '"> ' + esc(t('sig_' + k)) +
        ' (' + (SIGNALS[k].weight > 0 ? '+' : '') + SIGNALS[k].weight.toFixed(1) + ')</label>';
    }).join('');
    $('add-evidence-title').textContent = t('add_evidence');
    $('ev-url-label').textContent = t('url'); $('ev-method-label').textContent = t('method');
    $('ev-obs-label').textContent = t('observation'); $('ev-int-label').textContent = t('interpretation');
    $('ev-lim-label').textContent = t('limitation');
    $('ev-method').innerHTML = EVIDENCE_METHODS.map(function (x) {
      return '<option value="' + x + '">' + esc(t('method_' + x)) + '</option>';
    }).join('');
    Array.prototype.forEach.call(document.querySelectorAll('.add-btn'), function (b) { b.textContent = t('add'); });
    Array.prototype.forEach.call(document.querySelectorAll('#signal-boxes input'), function (i) {
      i.checked = prevSignals.indexOf(i.value) >= 0;
    });
    if (prevFrom) $('link-from').value = prevFrom;
    if (prevTo) $('link-to').value = prevTo;
    if (prevType) $('entity-type').value = prevType;
  }

  /* ---------- pivot UI ---------- */
  var lastPivot = {}; /* kind -> {summary, source, limitation, apply(case)} */
  function pivotMetaHtml(source, limitation) {
    return '<p class="hint">' + esc(t('source_label')) + ': ' + esc(source) + ' · ' +
      esc(t('captured_label')) + ': <span dir="ltr">' + new Date().toISOString() + '</span><br>' +
      esc(t('limitation_label')) + ': ' + esc(limitation) + '</p>';
  }
  function addEvidenceToCase(c, url, method, observation, limitation, capturedAt) {
    var ev = { id: uid(), url: url, capturedAt: capturedAt || new Date().toISOString(), method: method,
               observation: observation.slice(0, 2000), interpretation: t('interp_lead'),
               limitation: limitation.slice(0, 2000), hash: '' };
    return sha256Hex(canonicalEvidence(ev)).then(function (h) {
      ev.hash = h; c.evidence.push(ev); return ev;
    });
  }
  function ensureEntity(c, type, label, notes) {
    var found = c.entities.filter(function (e) {
      return e.type === type && e.label.toLowerCase() === label.toLowerCase();
    })[0];
    if (found) return found;
    var e = { id: uid(), type: type, label: label.slice(0, 200), notes: (notes || '').slice(0, 2000) };
    c.entities.push(e); return e;
  }
  function ensureLink(c, fromId, toId, relation, source, signals) {
    if (fromId === toId) return;
    var dup = c.links.some(function (l) {
      return l.fromId === fromId && l.toId === toId && l.relation === relation;
    });
    if (!dup) c.links.push({ id: uid(), fromId: fromId, toId: toId, relation: relation,
                             source: source.slice(0, 2000), signals: signals });
  }
  function pivotResultHtml(kind, bodyHtml, source, limitation) {
    return bodyHtml + pivotMetaHtml(source, limitation) +
      '<button type="button" data-add-pivot="' + kind + '">' + esc(t('add_to_case')) + '</button> ' +
      '<span id="added-' + kind + '"></span>';
  }
  function bindAddPivot(kind) {
    var btn = document.querySelector('[data-add-pivot="' + kind + '"]');
    if (!btn) return;
    btn.addEventListener('click', function () {
      var c = activeCase(), p = lastPivot[kind];
      if (!c || !p) return;
      btn.disabled = true;
      Promise.resolve(p.apply(c)).then(function () {
        if (!save()) { btn.disabled = false; return; }
        render();
        var el = $('added-' + kind); if (el) el.textContent = t('added_to_case');
      });
    });
  }
  function renderPivotLabels() {
    $('pivots-title').textContent = t('pivots');
    $('pivots-hint').textContent = t('pivots_hint');
    $('pivot-username-title').textContent = t('pivot_username');
    $('pivot-domain-title').textContent = t('pivot_domain');
    $('pivot-email-title').textContent = t('pivot_email');
    $('pivot-file-title').textContent = t('pivot_file');
    $('pv-username-label').textContent = t('username');
    $('pv-domain-label').textContent = t('domain');
    $('pv-email-label').textContent = t('email');
    $('password-title').textContent = t('password_check');
    $('password-hint').textContent = t('password_hint');
    $('pv-password-label').textContent = t('password');
    $('pv-file-label').textContent = t('file_choose');
    Array.prototype.forEach.call(document.querySelectorAll('.run-btn'), function (b) {
      b.textContent = t('run');
    });
  }

  function runUsernamePivot() {
    var u = $('pv-username').value.trim(), box = $('pv-username-results');
    if (!validateUsername(u)) { box.innerHTML = '<p>' + esc(t('invalid_username')) + '</p>'; return; }
    box.innerHTML = '<p>' + esc(t('checking')) + '</p>';
    var capturedAt = new Date().toISOString();
    var sites = usernameProfileUrls(u);
    Promise.all(sites.map(function (s) {
      return fetchWithTimeout(s.checkUrl, { method: 'GET', redirect: 'follow' }, 8000)
        .then(function (r) { return { site: s, status: classifyProfileStatus(r.status) }; })
        .catch(function () { return { site: s, status: 'unknown' }; });
    })).then(function (results) {
      var lines = results.map(function (r) {
        return r.site.name + ': ' + r.status + ' ' + r.site.url;
      });
      var html = '<h4>' + esc(t('profile_links')) + '</h4><ul class="items">' + results.map(function (r) {
        var key = r.status === 'found' ? 'found' : r.status === 'not_found' ? 'not_found' : 'unknown';
        return '<li><a href="' + esc(r.site.url) + '" target="_blank" rel="noopener noreferrer">' +
          esc(r.site.name) + '</a> — ' + esc(t(key)) + '</li>';
      }).join('') + '</ul>';
      lastPivot.username = {
        apply: function (c) {
          var seed = ensureEntity(c, 'username', u, '');
          results.filter(function (r) { return r.status === 'found'; }).forEach(function (r) {
            var prof = ensureEntity(c, 'url', r.site.url, r.site.name);
            ensureLink(c, seed.id, prof.id, t('relation_profile_candidate'),
                       r.site.name + ' public profile check', ['same_username']);
          });
          var firstFound = results.filter(function (r) { return r.status === 'found'; })[0];
          return addEvidenceToCase(c,
            firstFound ? firstFound.site.url
              : 'https://github.com/search?q=' + encodeURIComponent(u) + '&type=users',
            'manual_note',
            t('obs_username') + ' "' + u + '": ' + lines.join(' | '), t('username_limitation'),
            capturedAt);
        }
      };
      box.innerHTML = pivotResultHtml('username', html,
        'Public profile pages (GitHub API + direct fetch)', t('username_limitation'));
      bindAddPivot('username');
    });
  }

  function dohQuery(name, type) {
    var url = 'https://cloudflare-dns.com/dns-query?name=' + encodeURIComponent(name) +
      '&type=' + encodeURIComponent(type);
    return fetchWithTimeout(url, { headers: { accept: 'application/dns-json' } }, 8000)
      .then(function (r) { if (!r.ok) throw new Error('doh ' + r.status); return r.json(); })
      .then(parseDohResponse).catch(function () { return null; });
  }
  function runDomainPivot() {
    var d = normalizeDomain($('pv-domain').value), box = $('pv-domain-results');
    if (!d) { box.innerHTML = '<p>' + esc(t('invalid_domain')) + '</p>'; return; }
    box.innerHTML = '<p>' + esc(t('checking')) + '</p>';
    var types = ['A', 'AAAA', 'MX', 'TXT', 'NS'];
    Promise.all(types.map(function (ty) { return dohQuery(d, ty); }).concat([
      fetchWithTimeout('https://rdap.org/domain/' + encodeURIComponent(d), {}, 10000)
        .then(function (r) { if (!r.ok) throw new Error('rdap'); return r.json(); })
        .then(parseRdap).catch(function () { return null; }),
      fetchWithTimeout('https://crt.sh/?q=' + encodeURIComponent('%.' + d) + '&output=json', {}, 15000)
        .then(function (r) { if (!r.ok) throw new Error('crt'); return r.json(); })
        .then(function (j) { return parseCrtSh(j, d); }).catch(function () { return null; })
    ])).then(function (res) {
      var dns = [], i, dnsFailed = false;
      for (i = 0; i < types.length; i++) {
        if (res[i]) dns = dns.concat(res[i]); else dnsFailed = true;
      }
      var rdap = res[5], subs = res[6];
      var dnsHtml = dns.length ? '<ul class="items">' + dns.map(function (r) {
        return '<li dir="ltr"><strong>' + esc(r.type) + '</strong> ' + esc(r.data) + '</li>';
      }).join('') + '</ul>' : '<p>' + esc(t(dnsFailed ? 'lookup_failed' : 'no_records')) + '</p>';
      var rdapHtml = rdap ? '<ul class="items">' +
        (rdap.registrar ? '<li>' + esc(t('registrar')) + ': ' + esc(rdap.registrar) + '</li>' : '') +
        (rdap.created ? '<li>' + esc(t('created')) + ': <span dir="ltr">' + esc(rdap.created) + '</span></li>' : '') +
        (rdap.expires ? '<li>' + esc(t('expires')) + ': <span dir="ltr">' + esc(rdap.expires) + '</span></li>' : '') +
        (rdap.status.length ? '<li>' + esc(t('status_label')) + ': ' + esc(rdap.status.join(', ')) + '</li>' : '') +
        (rdap.nameservers.length ? '<li>' + esc(t('nameservers')) + ': <span dir="ltr">' +
          esc(rdap.nameservers.join(', ')) + '</span></li>' : '') + '</ul>'
        : '<p>' + esc(t('lookup_failed')) + '</p>';
      var subHtml = subs && subs.length ? '<ul class="items">' + subs.slice(0, 50).map(function (s) {
        return '<li dir="ltr">' + esc(s) + '</li>';
      }).join('') + '</ul>' + (subs.length > 50
        ? '<p class="hint">' + esc(t('truncated_note')) + ' (' + fmtNum(subs.length) + ')</p>' : '')
        : '<p>' + esc(t(subs === null ? 'lookup_failed' : 'no_records')) + '</p>';
      var summary = t('obs_domain') + ' ' + d + ': DNS[' +
        dns.map(function (r) { return r.type + ' ' + r.data; }).join('; ') + '] RDAP[' +
        (rdap ? [rdap.registrar, rdap.created, rdap.expires].filter(Boolean).join(', ') : 'none') +
        '] subdomains[' + (subs ? subs.slice(0, 50).join(', ') : 'none') + ']';
      lastPivot.domain = {
        apply: function (c) {
          var dom = ensureEntity(c, 'domain', d, '');
          (subs || []).slice(0, 20).forEach(function (s) {
            if (s === d) return;
            var sub = ensureEntity(c, 'domain', s, 'crt.sh');
            ensureLink(c, sub.id, dom.id, t('relation_subdomain'), 'crt.sh certificate transparency', []);
          });
          return addEvidenceToCase(c, rdap
              ? 'https://rdap.org/domain/' + encodeURIComponent(d)
              : 'https://crt.sh/?q=' + encodeURIComponent('%.' + d),
            'manual_note', summary, t('domain_limitation'));
        }
      };
      box.innerHTML = pivotResultHtml('domain',
        '<h4>' + esc(t('dns_records')) + '</h4>' + dnsHtml +
        '<h4>' + esc(t('rdap')) + '</h4>' + rdapHtml +
        '<h4>' + esc(t('subdomains')) + '</h4>' + subHtml,
        'Cloudflare DNS over HTTPS, rdap.org, crt.sh', t('domain_limitation'));
      bindAddPivot('domain');
    }).catch(function () { box.innerHTML = '<p>' + esc(t('pivot_failed')) + '</p>'; });
  }

  function runEmailPivot() {
    var v = validateEmail($('pv-email').value), box = $('pv-email-results');
    if (!v) { box.innerHTML = '<p>' + esc(t('invalid_email')) + '</p>'; return; }
    box.innerHTML = '<p>' + esc(t('checking')) + '</p>';
    sha256Hex(v.email).then(function (hash) {
      var gravUrl = 'https://www.gravatar.com/avatar/' + hash + '?d=404&s=80';
      return Promise.all([
        dohQuery(v.domain, 'MX'),
        fetchWithTimeout(gravUrl, { method: 'GET' }, 8000)
          .then(function (r) { return r.status === 200 ? 'found' : r.status === 404 ? 'not_found' : 'unknown'; })
          .catch(function () { return 'unknown'; })
      ]).then(function (res) {
        var mxFailed = res[0] === null, mx = res[0] || [], grav = res[1];
        var gravKey = grav === 'found' ? 'gravatar_found' :
          grav === 'not_found' ? 'gravatar_not_found' : 'gravatar_unknown';
        var html = '<h4>' + esc(t('mx_records')) + '</h4>' +
          (mx.length ? '<ul class="items">' + mx.map(function (r) {
            return '<li dir="ltr">' + esc(r.data) + '</li>';
          }).join('') + '</ul>' : '<p>' + esc(t(mxFailed ? 'lookup_failed' : 'no_records')) + '</p>') +
          '<h4>' + esc(t('gravatar')) + '</h4><p>' + esc(t(gravKey)) + '</p>' +
          (grav === 'found' ? '<img src="' + esc(gravUrl) + '" alt="Gravatar" width="80" height="80">' : '');
        var summary = t('obs_email') + ' ' + v.email + ': MX[' +
          mx.map(function (r) { return r.data; }).join('; ') + '] Gravatar: ' + grav;
        lastPivot.email = {
          apply: function (c) {
            var em = ensureEntity(c, 'email', v.email, '');
            var dom = ensureEntity(c, 'domain', v.domain, '');
            ensureLink(c, em.id, dom.id, t('relation_email_domain'),
                       'Email structure + MX lookup', []);
            return addEvidenceToCase(c, grav === 'found'
                ? 'https://www.gravatar.com/avatar/' + hash
                : 'https://cloudflare-dns.com/dns-query?name=' + encodeURIComponent(v.domain) + '&type=MX',
              'manual_note', summary, t('email_limitation'));
          }
        };
        box.innerHTML = pivotResultHtml('email', html,
          'Cloudflare DNS over HTTPS (MX), Gravatar public avatar', t('email_limitation'));
        bindAddPivot('email');
      });
    }).catch(function () { box.innerHTML = '<p>' + esc(t('pivot_failed')) + '</p>'; });
  }

  function runPasswordCheck() {
    var pw = $('pv-password').value, box = $('pv-password-results');
    if (!pw) { box.innerHTML = '<p>' + esc(t('required')) + '</p>'; return; }
    box.innerHTML = '<p>' + esc(t('checking')) + '</p>';
    $('pv-password').value = ''; /* never keep or store the password */
    Promise.resolve().then(function () { return sha1Hex(pw); }).then(function (hash) {
      var prefix = hash.slice(0, 5), suffix = hash.slice(5);
      return fetchWithTimeout('https://api.pwnedpasswords.com/range/' + prefix, {}, 10000)
        .then(function (r) { if (!r.ok) throw new Error('hibp'); return r.text(); })
        .then(function (text) {
          var count = parsePwnedRange(text, suffix);
          box.innerHTML = '<p>' + (count > 0
            ? esc(t('password_found')) + ': ' + fmtNum(count) + ' ' + esc(t('times')) + '.'
            : esc(t('password_not_found'))) + '</p>' +
            pivotMetaHtml('Have I Been Pwned — Pwned Passwords (k-anonymity, prefix only)',
                          t('password_limitation'));
        });
    }).catch(function () { box.innerHTML = '<p>' + esc(t('pivot_failed')) + '</p>'; });
  }

  function runFilePivot(file) {
    var box = $('pv-file-results');
    if (!file) return;
    if (file.size > 50000000) { box.innerHTML = '<p>' + esc(t('pivot_failed')) + '</p>'; return; }
    box.innerHTML = '<p>' + esc(t('checking')) + '</p>';
    file.arrayBuffer().then(function (buf) {
      return sha256BytesHex(buf).then(function (hash) {
        var meta = parseExif(buf);
        var keys = Object.keys(meta.tags);
        var html = '<p dir="ltr">' + esc(file.name) + '</p><p>' + esc(t('file_size')) + ': ' +
          fmtNum(file.size) + '</p><p>' + esc(t('file_hash')) + ': <code dir="ltr">' + esc(hash) + '</code></p>' +
          (meta.gpsPartial && !meta.gps ? '<p class="gps-warning"><strong>' + esc(t('gps_partial')) + '</strong></p>' : '') +
          (meta.gps ? '<p class="gps-warning"><strong>' + esc(t('gps_warning')) + '</strong> ' +
            '<span dir="ltr">' + meta.gps.lat + ', ' + meta.gps.lon + '</span></p>' : '') +
          '<h4>' + esc(t('metadata')) + '</h4>' +
          (keys.length ? '<ul class="items">' + keys.map(function (k) {
            return '<li><strong>' + esc(k) + '</strong>: ' + esc(meta.tags[k]) + '</li>';
          }).join('') + '</ul>' : '<p>' + esc(t('no_metadata')) + '</p>');
        var summary = t('obs_file') + ' ' + file.name + ' (' + file.size + ' bytes) SHA-256 ' + hash +
          (keys.length ? ' | ' + keys.map(function (k) { return k + '=' + meta.tags[k]; }).join('; ') : ' | no metadata');
        lastPivot.file = {
          apply: function (c) {
            return addEvidenceToCase(c, 'local-file:' + encodeURIComponent(file.name).slice(0, 200),
              'file', summary, t('file_limitation'));
          }
        };
        box.innerHTML = pivotResultHtml('file', html,
          'Local browser parsing (EXIF/PNG text), no upload', t('file_limitation'));
        bindAddPivot('file');
      });
    }).catch(function () { box.innerHTML = '<p>' + esc(t('pivot_failed')) + '</p>'; });
  }

  Array.prototype.forEach.call(document.querySelectorAll('form'), function (f) {
    f.addEventListener('submit', function (ev) { ev.preventDefault(); });
  });
  /* events */
  $('lang-en').addEventListener('click', function () { setLang('en'); });
  $('lang-fa').addEventListener('click', function () { setLang('fa'); });
  function setLang(l) {
    lang = l;
    try { localStorage.setItem(LANG_KEY, l); } catch (e) {}
    render(); /* user data untouched: only labels re-render */
  }
  $('case-select').addEventListener('change', function () {
    state.activeCaseId = this.value; selectedEntityId = null; save(); render();
  });
  $('new-case-btn').addEventListener('click', function () {
    $('case-form').hidden = false;
    $('cf-title-label').textContent = t('case_title');
    $('cf-question-label').textContent = t('question');
    $('cf-target-label').textContent = t('authorized_target');
    $('cf-status-label').textContent = t('status');
    $('cf-create').textContent = t('create');
    $('cf-status').innerHTML = CASE_STATUSES.map(function (s) {
      return '<option value="' + s + '">' + esc(t('status_' + s)) + '</option>';
    }).join('');
  });
  $('cf-create').addEventListener('click', function () {
    var title = $('cf-title').value.trim(), q = $('cf-question').value.trim(), target = $('cf-target').value.trim();
    if (!title || !q || !target) { alert(t('required')); return; }
    var c = { id: uid(), title: title, question: q, authorizedTarget: target,
              status: $('cf-status').value, createdAt: new Date().toISOString(),
              entities: [], links: [], evidence: [] };
    state.cases.push(c); state.activeCaseId = c.id;
    $('case-form').hidden = true;
    save(); render();
  });
  $('delete-case-btn').addEventListener('click', function () {
    var c = activeCase(); if (!c) return;
    if (!confirm(t('confirm_delete_case'))) return;
    state.cases = state.cases.filter(function (x) { return x.id !== c.id; });
    state.activeCaseId = state.cases.length ? state.cases[0].id : null;
    save(); render();
  });
  $('entity-add').addEventListener('click', function () {
    var c = activeCase(); if (!c) return;
    var label = $('entity-label').value.trim();
    if (!label) { alert(t('required')); return; }
    c.entities.push({ id: uid(), type: $('entity-type').value, label: label,
                      notes: $('entity-notes').value.trim() });
    $('entity-label').value = ''; $('entity-notes').value = '';
    save(); render();
  });
  $('link-add').addEventListener('click', function () {
    var c = activeCase(); if (!c) return;
    var from = $('link-from').value, to = $('link-to').value;
    var relation = $('link-relation').value.trim(), source = $('link-source').value.trim();
    if (!from || !to || from === to || !relation || !source) { alert(t('required')); return; }
    var signals = Array.prototype.map.call(
      document.querySelectorAll('#signal-boxes input:checked'), function (i) { return i.value; });
    c.links.push({ id: uid(), fromId: from, toId: to, relation: relation, source: source, signals: signals });
    $('link-relation').value = ''; $('link-source').value = '';
    save(); render();
  });
  $('evidence-add').addEventListener('click', function () {
    var c = activeCase(); if (!c) return;
    var ev = { id: uid(), url: $('ev-url').value.trim(), capturedAt: new Date().toISOString(),
               method: $('ev-method').value, observation: $('ev-obs').value.trim(),
               interpretation: $('ev-int').value.trim(), limitation: $('ev-lim').value.trim(), hash: '' };
    if (!ev.observation || !ev.limitation) { alert(t('required')); return; }
    if (!isValidUrl(ev.url)) { alert(t('invalid_url')); return; }
    sha256Hex(canonicalEvidence(ev)).then(function (h) {
      ev.hash = h; c.evidence.push(ev);
      $('ev-url').value = ''; $('ev-obs').value = ''; $('ev-int').value = ''; $('ev-lim').value = '';
      save(); render();
    });
  });
  $('export-btn').addEventListener('click', function () {
    var c = activeCase(); if (!c) return;
    var blob = new Blob([JSON.stringify({ schemaVersion: SCHEMA_VERSION, case: c }, null, 2)],
                        { type: 'application/json' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'osint-case-' + c.id + '.json';
    a.click(); URL.revokeObjectURL(a.href);
  });
  $('import-file').addEventListener('change', function () {
    var file = this.files[0]; this.value = '';
    if (!file) return;
    if (file.size > MAX_IMPORT_BYTES) { alert(t('import_failed')); return; }
    file.text().then(function (text) {
      var v = validateImportText(text);
      if (!v.ok) { alert(t('import_failed') + '\n' + v.errors.join('\n')); return; }
      verifyCaseHashes(v.cases).then(function (ok) {
        if (!ok) { alert(t('import_failed')); return; }
        if (state.cases.length + v.cases.length > 50) { alert(t('import_failed')); return; }
        v.cases.forEach(function (c) {
          if (state.cases.some(function (x) { return x.id === c.id; })) c.id = uid();
          state.cases.push(c);
        });
        state.activeCaseId = v.cases[0].id;
        if (save()) { render(); alert(t('import_ok')); }
      });
    });
  });
  $('print-btn').addEventListener('click', function () { window.print(); });

  $('pv-username-run').addEventListener('click', runUsernamePivot);
  $('pv-domain-run').addEventListener('click', runDomainPivot);
  $('pv-email-run').addEventListener('click', runEmailPivot);
  $('pv-password-run').addEventListener('click', runPasswordCheck);
  $('pv-file').addEventListener('change', function () { runFilePivot(this.files[0]); this.value = ''; });

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('sw.js').catch(function () { /* offline is best-effort */ });
  }
  render();
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    STRINGS: STRINGS, SIGNALS: SIGNALS, PRIOR: PRIOR, ENTITY_TYPES: ENTITY_TYPES,
    CASE_STATUSES: CASE_STATUSES, EVIDENCE_METHODS: EVIDENCE_METHODS,
    computeConfidence: computeConfidence, canonicalEvidence: canonicalEvidence,
    sha256Hex: sha256Hex, layoutGraph: layoutGraph, buildReport: buildReport,
    validateImportText: validateImportText, verifyCaseHashes: verifyCaseHashes,
    isValidUrl: isValidUrl, MAX_IMPORT_BYTES: MAX_IMPORT_BYTES,
    USERNAME_SITES: USERNAME_SITES, validateUsername: validateUsername,
    usernameProfileUrls: usernameProfileUrls, classifyProfileStatus: classifyProfileStatus,
    normalizeDomain: normalizeDomain, parseDohResponse: parseDohResponse,
    parseRdap: parseRdap, parseCrtSh: parseCrtSh, validateEmail: validateEmail,
    parsePwnedRange: parsePwnedRange, sha1Hex: sha1Hex, sha256BytesHex: sha256BytesHex,
    fetchWithTimeout: fetchWithTimeout, parseExif: parseExif
  };
}
})();
