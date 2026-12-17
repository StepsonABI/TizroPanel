# نکسوس‌پنل (NexusPanel) — مرکز فرمان Xray

NexusPanel یک پنل وب سبک برای مدیریت سرور **Xray-core** است: اینباند می‌سازید،
کلاینت اضافه می‌کنید، برای هر کلاینت لینک اشتراک (Subscription) می‌گیرید و
مصرف ترافیک و تاریخ انقضا را کنترل می‌کنید. همه‌چیز با یک دستور روی سرور
نصب می‌شود و با دستور `nexus` مدیریت می‌شود.

> نکسوس‌پنل یک پروژه مستقل با طراحی و تجربه کاربری اورجینال است:
> «رصدخانه» برای داشبورد، «گذرگاه» برای اینباند، «کاربران» برای کلاینت‌ها،
> «گره» برای سرورهای دیگر و «آزمایشگاه» برای ابزارهای پیشرفته؛
> بخش‌ها پشت دکمه «☰ منو» بالای صفحه باز می‌شوند و هویت بصری کهربایی/آلویی روی پس‌زمینه آلویی تیره دارد.

## امکانات

نکسوس‌پنل همه ابزارهای مدیریت یک سرور Xray را در یک مرکز فرمان جمع می‌کند:

- **ساخت اینباند قدم‌به‌قدم (تب‌بندی):** پایه (Basics) ← پروتکل
  (Protocol) ← انتقال (Stream) ← امنیت (Security) ← اسنیفینگ
  (Sniffing) ← پیشرفته (Advanced)، با فیلدهای اختصاصی هر
  پروتکل/ترنسپورت/امنیت و دکمه مرحله قبل/بعد — با ظاهر و هویت
  خود نکسوس‌پنل.
- **اینباندها:** VLESS، VMess، Trojan، Shadowsocks (قدیمی و 2022
  چندکاربره)، WireGuard، Hysteria2، SOCKS/Mixed، HTTP،
  Dokodemo-door/Tunnel، TUN و MTProto؛ ترنسپورت‌های TCP، WebSocket،
  gRPC، HTTPUpgrade، XHTTP و mKCP؛ امنیت None/TLS/Reality و
  XTLS-Vision (Flow)؛ Fallback، Sniffing، تنظیمات پیشرفته JSON
  (Protocol/Stream/Sockopt/FinalMask/XMUX)، حجم و انقضای خود اینباند،
  ریست ماهانه ترافیک، کپی (Clone) اینباند و ساخت خودکار کلید Reality و
  WireGuard.
- **کاربران:** حجم، انقضا (از جمله «از اولین استفاده» با روز منفی)،
  محدودیت IP و HWID، Flow، ریست دوره‌ای ترافیک، گروه‌بندی، Telegram
  ID، توضیح، ساخت گروهی، عملیات گروهی (فعال/غیرفعال/صفرکردن/حذف
  تمام‌شده‌ها)، وضعیت آنلاین، جستجو، QR و لینک تکی هر کانفیگ.
- **اشتراک:** لینک Subscription مشترک بین چند اینباند با فرمت‌های
  Base64، Plain، JSON (کانفیگ Xray)، Clash/Mihomo و صفحه HTML؛
  تشخیص خودکار فرمت از User-Agent؛ هدرهای حجم/انقضا، عنوان، اطلاعیه و
  لینک پشتیبانی.
- **ترافیک:** آمار هر کاربر، هر اینباند و هر خروجی از API آمار Xray،
  تاریخچه ساعتی و نمودار داشبورد، صفرکردن مصرف کاربر/اینباند.
- **کانفیگ Xray:** ویرایش قالب کامل (Log/DNS/Routing/Outbounds/
  Policy/Observatory/Reverse/FakeDNS)، مدیریت خروجی‌ها با فرم
  Basics/JSON (Protocol/Tag/Send Through/Target Strategy/Address/Port/
  ID/Encryption/Reverse Tag/Transmission/HTTP Obfuscation/Security
  None-TLS-Reality/Sockopts/TCP Masks/Mux و اعتبار هر پروتکل)،
  مسیریابی و Balancer، افزودن خروجی از لینک اشتراک، نمایش کانفیگ تولیدشده.
- **قطب‌نمای نکسوس (مسیریابی):** چهار تب مستقل **مسیریابی پایه / قوانین
  مسیریابی / آزمایش مسیر / بالانسرها** با طراحی اختصاصی خود نکسوس‌پنل. در پایه، خروجی
  پیش‌فرض (Default Outbound)، مسدودسازی BitTorrent، مسدود کردن IPها و
  دامنه‌ها (از جمله دسته‌های کشوری مثل `geoip:ir` و IPهای خصوصی)،
  IPها و دامنه‌های مستقیم، مسیریابی IPv4 و Domain Strategy تنظیم
  می‌شود و به قوانین واقعی Xray تبدیل می‌گردد. در قوانین، قانون
  سفارشی با دامنه/IP/پورت/شبکه/پروتکل/اینباند/کاربر ساخته، ویرایش،
  حذف و مرتب می‌شود و Routing JSON خام و Balancerها هم در دسترس‌اند.
  آزمایش مسیر نشان می‌دهد یک دامنه یا IP از کدام خروجی می‌رود؛
  دسته‌های Geo کشورها بدون فایل Geo به‌صورت «احتمالی» گزارش می‌شوند.
  ترتیب اجرا: مسدودها، قوانین سفارشی، مستقیم‌ها، IPv4، پیش‌فرض.
  در تب **بالانسرها (Balancer)** با تگ منحصربه‌فرد (Tag)، استراتژی
  (Strategy: Random / Round Robin / Least Ping / Least Load)،
  انتخاب‌گر (Selector: تیک خروجی‌ها یا پیشوند تگ آن‌ها) و Fallback
  (خروجی یا بالانسر پشتیبان، یا هیچ) بالانسر ساخته، ویرایش و حذف
  می‌شود؛ بالانسر در قوانین و خروجی پیش‌فرض قابل انتخاب است،
  تغییر نامش همه ارجاع‌ها را به‌روز می‌کند، حذف بالانسرِ در حال
  استفاده ممکن نیست و برای Least Ping/Least Load بخش
  Observatory/Burst Observatory خودکار تنظیم می‌شود.
- **مرکز فرمان تنظیمات:** شش تب مستقل **General / Notifications /
  Certificates / External Traffic / Date and Time / LDAP** با طراحی
  اختصاصی خود نکسوس‌پنل. در General نشانی Listen IP/Domain/Port، URI Path،
  مدت نشست، شناسایی و Override آی‌پی عمومی IPv4/IPv6، Trusted Proxy
  CIDRs، Reality Scan Candidates و IP Limit Allowlist؛ در Notifications
  رویدادها و آستانه هشدار انقضا/حجم، تلگرام/دیسکورد/Webhook امضاشده و ایمیل SMTP (گزارش روزانه ندارد)؛
  در Certificates گواهی HTTPS خود پنل، صدور Let's Encrypt با certbot،
  ساخت Self-Signed، حداقل TLS، HSTS و هشدار انقضا؛ در External Traffic
  دریافت JSON ترافیک بیرونی با توکن و سقف ماهانه؛ در Date and Time
  منطقه زمانی، قالب تاریخ/ساعت و NTP؛ و در LDAP اتصال StartTLS/LDAPS،
  Bind DN، Base DN، فیلتر کاربر و گروه مدیر. تغییر نشانی/پورت/مسیر/گواهی
  ذخیره و با دکمه ری‌استارت پنل اعمال می‌شود و رمزهای LDAP/SMTP/Webhook/
  ترافیک خارجی در API ماسک می‌شوند.
- **عملیات:** داشبورد وضعیت سیستم (CPU/RAM/دیسک/آپتایم/نسخه Xray)،
  لاگ پنل و Access/Error لاگ Xray، بکاپ و بازیابی دیتابیس از داخل
  پنل، خروجی/ورودی JSON، اعلان تلگرام و دیسکورد، ثبت چند گره (سرور دیگر NexusPanel) با نام/برچسب، پروتکل و نشانی و
  درگاه و مسیر پایه، فعال/غیرفعال، اجازه نشانی خصوصی، بررسی گواهی TLS،
  کلید API، مسیر خروجی اتصال، دریافت همه/هیچ اینباند، آزمون اتصال پیش از
  ذخیره، ویرایش گره و کپی اینباند روی گره، تم روشن/تیره.
- **API:** REST کامل با توکن Bearer، به‌علاوه توکن‌های محدود
  (فقط‌خواندن/نوشتن/مدیر) با تاریخ انقضا، برای اتصال ربات فروش.
- **تب پیشرفته:** ورود دومرحله‌ای مدیر (2FA/TOTP با QR)، عیب‌یابی
  خودکار پنل (Doctor) با امتیاز سلامت و راه‌حل هر مشکل، تحلیل مصرف و
  پیش‌بینی زمان اتمام حجم هر کاربر، قالب‌های آماده یک‌کلیکی اینباند
  (Reality، WS+TLS، SS2022، WireGuard، Hysteria2 و…)، قالب کاربر
  (پلن آماده مثل ۵۰ گیگ یک‌ماهه)، بکاپ خودکار زمان‌بندی‌شده با
  نگه‌داری نسخه‌ها و ارسال فایل بکاپ به تلگرام (با توکن ربات و Chat ID
  تنظیمات اعلان‌ها)، زنگ هشدار جمع‌وجور انقضا/اتمام حجم بالای پنل
  (فقط دکمه «کلاینت» برای هر کاربر) و هشدار پرشدن دیسک (تلگرام، دیسکورد و
  Webhook عمومی)، گزارش حسابرسی اقدامات مدیر (Audit)، ثبت دسترسی‌های
  لینک اشتراک، ورود/خروجی CSV کاربران، بررسی سلامت و تأخیر همه
  نودها با یک کلیک و فرمت اشتراک **sing-box** (تشخیص خودکار از
  User-Agent برنامه‌های sing-box/Hiddify).

- **پروتکل‌ها و امنیت بیشتر:** اینباند **AmneziaWG** و **TUIC v5**
  با کانفیگ سایدکار آماده (`data/sidecars/`، لینک اشتراک و Clash/sing-box)،
  **MTProto FakeTLS** با سکرت `ee…` و AdTag، **بخش مستقل هاست‌ها**
  با آمار همه/فعال/غیرفعال و فرم چهارتبی **Basic / Security /
  Advanced / Clash (mihomo)**: در Basic نام (Remark)، توضیح، انتخاب
  چند اینباند، چند نشانی با ویرگول و پورت جدا، برچسب‌ها، انتخاب
  گره‌ها و فعال/غیرفعال؛ در Security امنیت/SNI/ALPN/Fingerprint و
  Allow insecure؛ در Advanced مسیر، هدر Host، سرویس gRPC، Network و
  Flow جایگزین؛ و در Clash گزینه‌های UDP، skip-cert-verify،
  fingerprint و JSON اضافی مخصوص mihomo. هر هاست برای هر اینباند و
  هر نشانی، کانفیگ جدا در اشتراک plain/JSON/Clash/sing-box می‌سازد
  و اگر نشانی خالی باشد از نشانی گره‌های انتخابی استفاده می‌کند، اعمال واقعی **HWID** در اشتراک (هدر `X-HWID`، سقف دستگاه،
  ریست و وضعیت اسلات)، **IPهای مورد اعتماد** مستثنا از محدودیت IP،
  **Fail2ban** (لاگ + بن مستقیم با `fail2ban-client` و فایل jail/filter)،
  **ربات تلگرام دستوری** (`/status` `/inbounds` `/clients` `/online`
  `/traffic` `/usage` `/backup` `/restart`)، همگام‌سازی زنده کاربر روی
  نودها و واردکردن اینباند از نود، خروجی آماده **WARP/NordVPN/PIA** و
  زنجیره خروجی، مرور دسته‌های GeoIP/GeoSite و به‌روزرسانی فایل‌های Geo،
  اسکن مقصد Reality و بررسی پورت، قالب سفارشی صفحه اشتراک، نود اطلاعاتی
  ساختگی (Dummy Info)، انقضای پایان ماه در هدر اشتراک، DNS و پریست
  مسیریابی در اشتراک JSON، مسیر قدیمی `/clash/<id>`، **PWA** قابل نصب،
  **مسیر مخفی پنل** (`NEXUS_BASE_PATH`)، **HTTPS مستقیم پنل**
  (`NEXUS_SSL_CERT/KEY`)، مرجع API داخل پنل، جستجوی سریع **Ctrl+K**،
  زبان فارسی/English، مانیتور سلامت تونل و تمدید کاربر با یک درخواست.
- نصب و مدیریت با یک اسکریپت و دستور `nexus`: نصب، آپدیت، بکاپ،
  تغییر پورت/رمز، لاگ، حذف. اجرا با کاربر محدود و سندباکس systemd.
- فایل `demo.html` نمونه تستی رابط پنل با داده ساختگی است.

## پیش‌نیازها

- سرور Ubuntu 20.04 / 22.04 / 24.04 یا Debian با systemd
- دسترسی root یا sudo
- معماری amd64، arm64 یا armv7
- اینترنت برای دانلود Xray-core و پیش‌نیازها (Python 3، curl و… خودکار
  نصب می‌شوند)

## نصب

```bash
git clone https://github.com/StepsonABI/NexusPanel.git
cd NexusPanel
sudo bash install.sh
```

با اجرای اسکریپت، اول **جدول منوی مدیریت سرور (Server Management Menu)** با گزینه‌های گروه‌بندی‌شده
۰ تا ۲۸ نمایش داده می‌شود. بعد از نصب هم با زدن دستور `nexus` همین جدول
دوباره باز می‌شود و پایین آن وضعیت پنل، شروع خودکار و Xray دیده می‌شود.

```text
  ╭──────────────────────────────────────────────────────────────╮
  │                   ✦  N E X U S P A N E L  ✦                   │
  │                     Xray Panel Manager                     │
  │                    Server Management Menu                    │
  ╰──────────────────────────────────────────────────────────────╯
      [ 0 ]  🚪  Exit

    ◆ Panel Lifecycle ──────────────────────────────────────────
      [ 1 ]  📥  Install / Repair NexusPanel
      [ 2 ]  🔄  Update (Stable)
      [ 3 ]  🧪  Update to Dev Channel
      [ 4 ]  🧭  Update Management Menu
      [ 5 ]  🕰  Legacy Version (Panel / Xray)
      [ 6 ]  🗑   Uninstall NexusPanel

    ◆ Identity & Panel Address ────────────────────────────────────────
      [ 7 ]  👤  Reset Admin Username & Password
      [ 8 ]  🛣   Reset Web Base Path
      [ 9 ]  ♻️   Reset Panel Settings
      [10 ]  🔌  Change Panel Port
      [11 ]  🧭  View Current Settings

    ◆ Services ───────────────────────────────────────────
      [12 ]  ▶️   Start Panel & Xray
      [13 ]  ⏹   Stop Panel & Xray
      [14 ]  🔁  Restart Panel & Xray
      [15 ]  🧠  Restart Xray Only
      [16 ]  🩺  Check Status & Health
      [17 ]  📜  Logs Management

    ◆ Autostart ─────────────────────────────────────────────
      [18 ]  ⏰  Enable Autostart
      [19 ]  🌙  Disable Autostart

    ◆ Network & Data Protection ──────────────────────────────────────────
      [20 ]  🔐  SSL Certificate Management
      [21 ]  ☁️   Cloudflare SSL Certificate
      [22 ]  🛡   IP Limit Management
      [23 ]  🧱  Firewall Management
      [24 ]  🔀  SSH Port Forwarding Management
      [25 ]  🐘  PostgreSQL Management

    ◆ Performance & Testing ────────────────────────────────────────────
      [26 ]  🚀  Enable BBR
      [27 ]  🌍  Update Geo Files
      [28 ]  ⚡  Server Speedtest (Ookla)
    ────────────────────────────────────────────────────────────
    ● Panel state: Running   ·   Port: 2087
    ● Autostart: Enabled   ·   Xray state: Running

  ❯ Please enter your selection [0-28]:
```

روی ترمینال واقعی، منو با رنگ ملایم (قاب آبی، عنوان و شماره‌های سبز
نعنایی، سرگروه‌های کهربایی و نشان وضعیت) نمایش داده می‌شود؛ با
`NO_COLOR=1` کاملاً ساده و بدون رنگ چاپ می‌شود.

نکته‌های مهم منو:

- به‌روزرسانی پایدار، کانال توسعه (`dev` یا `NEXUS_DEV_BRANCH`) و نسخه
  قدیمی‌تر، قبل از نصب بکاپ می‌گیرند. تازه‌سازی منو فقط `install.sh` و
  دستور `nexus` را به‌روز می‌کند.
- بازنشانی تنظیمات، اینباندها، کلاینت‌ها، مدیر و 2FA را حذف نمی‌کند؛
  حالت کامل شبکه پورت را 2087، مسیر مخفی را تصادفی و SSL را خاموش می‌کند.
- گواهی Cloudflare دو راه دارد: گواهی معتبر Let's Encrypt با چالش DNS
  و API Token دارای دسترسی `Zone → DNS → Edit`، یا نصب گواهی Origin CA
  موجود. توکن تمدید فقط در فایل `600` مخصوص root ذخیره می‌شود.
- محدودیت IP با Fail2ban، فایروال با ufw/firewalld (و قانون موقت
  iptables)، فورواردینگ SSH با اعتبارسنجی `sshd -t` و بکاپ کانفیگ،
  BBR با تنظیم دائمی sysctl و تست سرعت با Speedtest رسمی Ookla انجام
  می‌شود.
- PostgreSQL در این منو یک سرویس اختیاری جدا برای کاربردهای دیگر است؛
  دیتابیس خود نکسوس‌پنل SQLite می‌ماند و با این گزینه جابه‌جا نمی‌شود.
- بکاپ، اطلاعات ورود، نسخه Xray و سرویس‌های جانبی از زیرمنوی «مشاهده
  تنظیمات فعلی» و «بررسی وضعیت و سلامت» هم در دسترس‌اند.

در گزینه نصب، نصب‌کننده از شما این‌ها را می‌پرسد:

1. **پورت پنل** (پیش‌فرض `2087`)
2. **نام کاربری مدیر** (پیش‌فرض `admin`)
3. **رمز مدیر** — خالی بگذارید تا رمز تصادفی ساخته و یک بار نمایش داده شود
4. **دامنه یا IP عمومی** برای لینک‌های اشتراک (پیش‌فرض: IP سرور)

بعد آخرین نسخه Xray-core را از مخزن رسمی XTLS دانلود می‌کند، پنل را در
`/opt/nexus` نصب می‌کند، سرویس‌های systemd را فعال می‌کند و در پایان آدرس
پنل (مثل `http://IP:2087`)، نام کاربری، رمز و توکن API را نشان می‌دهد.
اگر فایروال ufw فعال باشد، پورت پنل خودکار باز می‌شود.

برای نصب مستقیم و بدون نمایش جدول منو (مثلاً در اسکریپت خودکار) می‌توانید
بنویسید:

```bash
sudo bash install.sh install
```

### بهینه‌سازی سرور اوبونتو

نصب و اجرا برای سرورهای کوچک Ubuntu 20.04/22.04/24.04 تنظیم شده است:

- اگر پیش‌نیازها (Python 3، curl، openssl و…) روی سرور باشند، apt اصلاً
  صدا زده نمی‌شود؛ در غیر این صورت نصب کاملاً غیرتعاملی است
  (`needrestart` در حالت فقط‌فهرست، نگه‌داشتن کانفیگ‌های موجود، صبر
  برای قفل dpkg و تلاش مجدد دانلود)، فهرست بسته‌ها اگر تازه باشد
  دوباره به‌روز نمی‌شود و بسته‌های پایه بدون Recommends اضافی نصب
  می‌شوند تا حجم و زمان نصب کم شود.
- بایت‌کد پایتون پنل هنگام نصب/آپدیت پیش‌ساخته می‌شود
  (`PYTHONOPTIMIZE=1`) تا هر ری‌استارت سریع بالا بیاید.
- رابط پنل با gzip و ETag سرو می‌شود (صفحه ~۲۰۵KB به چند ده KB
  می‌رسد و بازدید بعدی با `304` جواب می‌گیرد)؛ تنظیمات پنل کش
  کوتاه‌مدت دارند و SQLite با WAL و `synchronous=NORMAL` کار می‌کند.
- لاگ درخواست‌های موفق به journald نوشته نمی‌شود (در لاگ حسابرسی خود
  پنل هست)؛ برای لاگ کامل `NEXUS_ACCESS_LOG=1` را در `.env` بگذارید.
- در systemd، Xray اولویت زمان‌بندی بالاتری از پنل دارد، سقف فایل باز
  و نرخ لاگ مشخص است و کرش‌لوپ سرویس‌ها محدود می‌شود.

## دستور nexus

بعد از نصب، دستور `nexus` روی سرور در دسترس است:

| دستور | کار |
|---|---|
| `nexus` | منوی تعاملی مدیریت ۰ تا ۲۸ |
| `nexus install` | نصب / تعمیر نصب موجود (داده حفظ می‌شود) |
| `nexus update` | به‌روزرسانی پایدار پنل و Xray (قبلش بکاپ) |
| `nexus update-dev [شاخه]` | به‌روزرسانی از کانال توسعه |
| `nexus update-menu` | تازه‌سازی خود منوی مدیریت و دستور `nexus` |
| `nexus legacy [برچسب]` | نسخه قدیمی‌تر پنل یا انتخاب نسخه Xray |
| `nexus uninstall` | حذف پنل (درباره نگه‌داشتن داده سؤال می‌شود) |
| `nexus credentials-menu` | تغییر/بازنشانی/مشاهده اطلاعات ورود مدیر |
| `nexus reset-base-path` | بازنشانی مسیر مخفی وب |
| `nexus reset-settings [panel\|full]` | بازنشانی تنظیمات پنل |
| `nexus change-port [پورت]` | تغییر پورت پنل |
| `nexus current-settings` | تنظیمات فعلی + بکاپ/جانبی/نسخه Xray |
| `nexus start` / `nexus stop` | روشن / خاموش‌کردن پنل و Xray |
| `nexus restart` | ری‌استارت پنل و Xray |
| `nexus restart-xray` | ری‌استارت فقط هسته Xray |
| `nexus status` | وضعیت و سلامت پنل، هسته، SSL و کانفیگ |
| `nexus logs [all\|follow\|panel\|xray\|fail2ban]` | مدیریت لاگ‌ها |
| `nexus autostart [enable\|disable\|status]` | شروع خودکار |
| `nexus ssl` | گواهی SSL: certbot / self-signed / فایل موجود / خاموش |
| `nexus cloudflare-ssl` | گواهی Cloudflare با DNS یا Origin CA |
| `nexus ip-limit` | محدودیت IP و Fail2ban |
| `nexus firewall` | مدیریت فایروال |
| `nexus ssh-forwarding` | مدیریت فورواردینگ SSH |
| `nexus postgres` | مدیریت PostgreSQL اختیاری |
| `nexus bbr` | وضعیت/فعال/غیرفعال‌کردن BBR |
| `nexus geo` | به‌روزرسانی فایل‌های Geo |
| `nexus speedtest` | تست سرعت رسمی Ookla |
| `nexus backup` | بکاپ داده و تنظیمات در `/root/nexus-backups` |
| `nexus change-credentials` | تغییر دستی نام کاربری و رمز عبور مدیر |
| `nexus change` | تغییر یکجای پورت/نام کاربری/رمز/مسیر پایه |
| `nexus help` | راهنما |

## قدم‌های اول

1. آدرس پنل را در مرورگر باز کنید و با نام کاربری و رمزی که نصب‌کننده داد
   وارد شوید.
2. یک **اینباند** بسازید (مثلاً VLESS + Reality یا VLESS + WebSocket + TLS)
   و پورتش را انتخاب کنید. یادتان باشد پورت اینباند را در فایروال سرور
   (و پنل ابری، اگر دارید) باز کنید.
3. در بخش **کاربران** فقط یک دکمهٔ «➕ افزودن کلاینت» بالای صفحه
   هست. فرم سه تب **Basics / Credentials / Links** دارد: در Basics
   (Email، حجم، IP/HWID Limit، انقضا و Start After First Use، ریست
   ترافیک، Auto renewal، Comment، Group و Host Rule Override) در بخش
   **Attached inbounds** می‌توانید چند اینباند — مثلاً هر چهار اینباند —
   را با **Select all** یا انتخاب دستی به یک کلاینت وصل کنید؛ لینک
   اشتراک همان کلاینت همه اینباندهای متصل را شامل می‌شود. در
   Credentials شناسه‌ها (UUID/رمز/Flow/Sub ID) و در Links لینک اشتراک
   و لینک تک‌تک کانفیگ‌ها هست. ساخت گروهی هم همان بالای صفحه است.
   روی «👥 کلاینت‌ها»ی هر اینباند هم فهرست کلاینت‌های متصل به همان
   اینباند را می‌بینید.
4. **لینک اشتراک** کلاینت را کپی کنید و در اپلیکیشن کاربر وارد کنید.

## پروتکل‌ها و ترنسپورت‌ها

پنل کانفیگ استاندارد Xray-core تولید می‌کند: **VLESS، VMess، Trojan،
Shadowsocks (قدیمی و 2022)، WireGuard، Hysteria2، SOCKS/Mixed، HTTP،
Dokodemo-door/Tunnel، TUN و MTProto** با ترنسپورت‌های **TCP، WebSocket،
gRPC، HTTPUpgrade، XHTTP و mKCP** و امنیت **TLS/Reality** و
**XTLS-Vision**. هر پروتکل/ترنسپورت فقط وقتی روی سرور کار می‌کند که
نسخه نصب‌شده Xray-core آن را پشتیبانی کند؛ پنل بعد از هر تغییر کانفیگ
را با خود Xray تست می‌کند و خطا را در داشبورد نشان می‌دهد.

## API

پنل یک API HTTP دارد که با توکن Bearer احراز هویت می‌شود. توکن هنگام نصب
ساخته و نمایش داده می‌شود و در `/opt/nexus/.env` با کلید `NEXUS_API_TOKEN`
ذخیره است:

```bash
curl -H "Authorization: Bearer <NEXUS_API_TOKEN>" http://IP:2087/api/status
```

مسیرهای اصلی API (همه با همان هدر Bearer):

| مسیر | کار |
|---|---|
| `GET /api/status` / `GET /api/server/status` | وضعیت پنل، سیستم و Xray |
| `GET/POST /api/inbounds`، `GET/PUT/DELETE /api/inbounds/<id>` | اینباندها |
| `POST /api/inbounds/<id>/clone` / `reset-traffic` / `clone-to-node` | کپی، صفرکردن، کپی روی نود |
| `GET/POST /api/clients`، `GET/PUT/DELETE /api/clients/<id>` | کاربران |
| `POST /api/clients/bulk` / `bulk-action`، `GET /api/clients/online` | ساخت/عملیات گروهی، آنلاین‌ها |
| `GET /api/clients/<id>/traffic` / `links` | مصرف و لینک‌های کاربر |
| `GET/PUT /api/settings` | تنظیمات پنل و اشتراک |
| `POST /api/settings/restart-panel` | ری‌استارت پنل و اعمال نشانی/مسیر/گواهی ذخیره‌شده |
| `POST /api/settings/public-ip/refresh` | شناسایی دوباره IP عمومی |
| `POST /api/settings/external-traffic/sync` | همگام‌سازی ترافیک خارجی |
| `POST /api/settings/ldap/test` | آزمون اتصال LDAP |
| `POST /api/settings/certificate/issue` / `self-signed` | صدور گواهی پنل |
| `GET/PUT /api/server/xray-template` / `outbounds` / `routing` | قالب، خروجی‌ها، مسیریابی |
| `GET/PUT /api/server/routing/basic` / `rules` | مسیریابی پایه و قوانین سفارشی |
| `POST /api/server/routing/test` | آزمایش مسیر یک دامنه/IP |
| `GET /api/server/xray-config` / `logs` / `history` | کانفیگ، لاگ، تاریخچه ترافیک |
| `GET /api/backup`، `POST /api/server/restore` | بکاپ و بازیابی |
| `GET /api/server/export`، `POST /api/server/import` | خروجی/ورودی JSON |
| `GET/POST /api/tokens`، `GET/POST /api/groups`، `GET/POST/PUT/DELETE /api/nodes` | توکن‌ها، گروه‌ها، گره‌ها |
| `POST /api/nodes/test` | آزمون اتصال گره پیش از ذخیره |
| `GET /api/search?q=`، `GET /api/qr?text=` | جستجو و QR |
| `POST /api/restart-xray` | ری‌استارت Xray |
| `GET /api/server/doctor` / `analytics?days=30` | عیب‌یابی خودکار و تحلیل/پیش‌بینی مصرف |
| `GET /api/server/presets`، `POST /api/server/presets/<key>` | قالب‌های آماده اینباند |
| `GET/POST /api/templates`، `POST /api/templates/<id>/apply` | قالب‌های کاربر (پلن آماده) |
| `GET /api/server/alerts`، `POST /api/server/automation/run`، `GET /api/server/backups` | هشدار انقضا/حجم، بکاپ خودکار (با ارسال به تلگرام) و فهرست بکاپ‌ها |
| `GET /api/server/totp`، `POST …/totp/setup|enable|disable` | ورود دومرحله‌ای مدیر |
| `GET /api/server/audit` / `sub-access` | گزارش حسابرسی و دسترسی‌های اشتراک |
| `GET /api/clients/export.csv`، `POST /api/clients/import-csv` | خروجی/ورودی CSV کاربران |
| `POST /api/nodes/check-all` | بررسی سلامت و تأخیر همه نودها |
| `GET/POST /api/hosts`، `PUT/DELETE /api/hosts/<id>` | هاست‌ها: چند اینباند/نشانی/برچسب/گره و تنظیمات Security/Advanced/Clash |
| `POST /api/clients/<id>/renew`، `GET/DELETE /api/clients/<id>/hwid` | تمدید و HWID |
| `POST /api/server/outbounds/preset` | خروجی WARP/Nord/PIA و زنجیره |
| `GET/POST/PUT /api/server/outbounds`، `PUT/DELETE …/outbounds/<tag>` | ساخت/ویرایش/حذف خروجی با فرم Basics یا JSON |
| `GET /api/server/geo-categories`، `POST …/update-geo` | Geo |
| `POST /api/server/reality-scan` / `port-check` / `tunnel-health` | ابزارها |
| `GET /api/server/fail2ban` / `sidecars`، `GET /api/docs` | Fail2ban، سایدکار، مرجع API |
| `POST /api/nodes/<id>/pull-inbounds` | واردکردن اینباند از نود |
| `GET /sub/<token>` (`?format=plain/json/clash/singbox/html`) | اشتراک کاربر |

برای اتصال ربات فروش یا سیستم خارجی همین توکن کافی است. توکن را مثل رمز
عبور نگه دارید و در چت یا مخزن عمومی نگذارید.

## دامنه و HTTPS

پنل به‌صورت پیش‌فرض روی HTTP و پورت انتخابی شما بالا می‌آید. برای استفاده
جدی، یک دامنه روی سرور بگذارید و پنل را پشت ریورس‌پروکسی (مثلاً nginx با
گواهی Let's Encrypt) قرار دهید تا ورود به پنل رمزنگاری شود؛ بعد پورت پنل
را در فایروال فقط برای localhost باز بگذارید. نمونه ساده nginx:

```nginx
server {
    listen 443 ssl;
    server_name panel.example.com;
    # ssl_certificate / ssl_certificate_key از certbot

    location / {
        proxy_pass http://127.0.0.1:2087;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

اگر دامنه دارید، همان را به‌عنوان «دامنه یا IP عمومی» هنگام نصب بدهید تا
لینک‌های اشتراک با دامنه ساخته شوند (بعداً در `/opt/nexus/.env` با کلید
`NEXUS_PUBLIC_HOST` هم قابل تغییر است؛ بعد از تغییر `nexus restart` بزنید).

## بکاپ، آپدیت و حذف

- **بکاپ:** `nexus backup` از پوشه داده و فایل تنظیمات یک فایل
  `tar.gz` با تاریخ در `/root/nexus-backups` می‌سازد (دسترسی 600).
  برای برگرداندن: `tar -xzf <فایل بکاپ> -C /opt/nexus` و بعد
  `nexus restart`.
- **آپدیت:** `nexus update` اول بکاپ می‌گیرد، فایل‌های جدید پنل را
  می‌آورد (تنظیمات و داده دست نمی‌خورند)، Xray را به آخرین نسخه می‌رساند
  و سرویس‌ها را ری‌استارت می‌کند. اگر سرویس بالا نیامد، باینری قبلی Xray
  (`/usr/local/bin/xray.bak`) برگردانده می‌شود و مسیر بکاپ برای بازیابی
  دستی چاپ می‌شود.
- **حذف:** `nexus uninstall` سرویس‌ها و دستور `nexus` را برمی‌دارد و
  جداگانه می‌پرسد داده‌ها و باینری Xray هم حذف شوند یا بمانند.

## Docker و توزیع‌های دیگر

نصب‌کننده علاوه بر Ubuntu/Debian روی Fedora/CentOS/RHEL/Alma/Rocky
(dnf/yum)، Arch (pacman) و Alpine (apk + OpenRC) هم کار می‌کند؛ منوی
`nexus` گزینه‌های SSL (certbot/خودامضا)، Fail2ban، به‌روزرسانی Geo،
انتخاب نسخه Xray با بررسی sha256، نصب سایدکار TUIC/AmneziaWG و
نمایش/ریست رمز مدیر دارد. نصب می‌تواند نام کاربری/رمز تصادفی و مسیر
مخفی تصادفی بسازد و نتیجه در `/opt/nexus/install-result.env` ذخیره
می‌شود. با Docker هم می‌شود:

```bash
docker compose up -d
```

## نکته‌های امنیتی

- رمز مدیر و توکن API را قوی و محرمانه نگه دارید؛ فایل
  `/opt/nexus/.env` شامل هر دو است و با دسترسی 600 ذخیره می‌شود.
- پنل را بدون HTTPS روی اینترنت رها نکنید؛ یا پشت ریورس‌پروکسی با گواهی
  بگذارید یا دسترسی پورت پنل را در فایروال به IP خودتان محدود کنید.
- سرویس‌ها با کاربر محدود `nexus` اجرا می‌شوند، نه root. پنل فقط اجازه
  ری‌استارت سرویس `xray` را دارد (قانون polkit که نصب‌کننده می‌گذارد).
- بکاپ‌ها شامل داده کلاینت‌ها و تنظیمات‌اند؛ آن‌ها را جای امن نگه دارید.

## محدودیت‌ها

- **Shadowsocks قدیمی** تک‌رمزی است (رمز اولین کاربر فعال)؛ برای
  چندکاربره واقعی از روش‌های **2022** استفاده کنید که پنل برای هر کاربر
  کلید جدا می‌سازد.
- کلیدهای **Reality** و **WireGuard** را پنل خودش تولید می‌کند
  (دکمه ساخت کلید یا خالی‌گذاشتن فیلدها).
- **محدودیت IP** از روی Access Log Xray ردیابی می‌شود و می‌تواند کاربر
  را غیرفعال کند، ولی  با Fail2ban آی‌پی را در فایروال بن
  نمی‌کند. **HWID** ذخیره می‌شود ولی اعمالش به کلاینت/اشتراک وابسته است.
- **AmneziaWG** و **TUIC v5** پروتکل Xray-core نیستند؛ نکسوس‌پنل آن‌ها را
  داخل خود برنامه (Go) اجرا می‌کند. NexusPanel اینباند، کاربر، لینک اشتراک
  و کانفیگ بومی آن‌ها را می‌سازد و اگر باینری سایدکار
  (`awg-quick`/`tuic-server`) و یونیت systemd آن روی سرور باشد ری‌استارتش
  می‌کند، ولی موتور آن‌ها داخل خود پنل نیست و آمار ترافیک سایدکار مثل
  Xray خوانده نمی‌شود. **MTProto** به‌صورت کانفیگ Xray با سکرت FakeTLS
  هر کاربر و AdTag ساخته می‌شود، نه فرایند جداگانه mtg با اعمال زنده
  بدون قطع اتصال. ربات **Discord** فقط Webhook اعلان است، نه ربات
  دستوری Gateway. دیتابیس فقط **SQLite** است (PostgreSQL ندارد؛ برای
  جابه‌جایی از Export/Import JSON و بکاپ استفاده کنید). رابط کاربری
  فارسی/English است.
- آمار ترافیک از **API آمار Xray** خوانده می‌شود و هر
  `NEXUS_STATS_INTERVAL` ثانیه (پیش‌فرض 60) به‌روز می‌شود؛ پس مصرف
  لحظه‌ای نیست و با ری‌استارت Xray شمارنده‌های خام آن صفر می‌شوند
  (پنل مجموع مصرف را خودش نگه می‌دارد).

## ساختار نصب روی سرور

| مسیر | توضیح |
|---|---|
| `/opt/nexus` | فایل‌های پنل |
| `/opt/nexus/data` | داده‌ها و کانفیگ تولیدشده `xray.json` |
| `/opt/nexus/.env` | تنظیمات و کلیدها (600) |
| `/usr/local/bin/xray` | باینری Xray-core |
| `/usr/local/share/xray` | فایل‌های geoip/geosite |
| `/usr/local/bin/nexus` | دستور مدیریت |
| `/root/nexus-backups` | بکاپ‌ها |

## نصب غیرتعاملی

برای نصب خودکار می‌توانید مقادیر را با متغیر محیطی بدهید:

```bash
sudo NEXUS_PORT=2087 NEXUS_ADMIN_USER=admin \
     NEXUS_ADMIN_PASSWORD='رمز-قوی' NEXUS_PUBLIC_HOST=panel.example.com \
     bash install.sh install
```

`NEXUS_REPO` آدرس مخزنی است که وقتی اسکریپت بدون فایل‌های محلی اجرا شود
(مثلاً از pipe) از آن clone می‌شود و `NEXUS_ASSUME_YES=1` تأییدهای معمول
را خودکار می‌کند (حذف داده همیشه تأیید دستی می‌خواهد).


---

## English summary

NexusPanel is a self-hosted web panel for managing Xray-core servers: create inbounds and clients, issue subscription links, and control traffic quotas and expiry dates. It supports VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC and WireGuard, multi-node sync, and a Telegram bot.

## Demo & screenshots

- **Try the UI without a server:** open [`demo.html`](demo.html) in a browser — it renders the panel interface with fake data only, so it is safe for screenshots and walkthroughs.
- **Screenshots:** no screenshot images are committed yet. To add them, capture the dashboard, inbounds and clients pages from `demo.html` (fake data, no real server details), save them under `docs/screenshots/` (for example `docs/screenshots/dashboard.png`), and uncomment the line below.

<!-- ![NexusPanel dashboard](docs/screenshots/dashboard.png) -->
