# سند مرجع: هسته WireGuard اختصاصی + Chain Relay + DNS Chain/Fragment روی v2rayNG

پایه این نسخه: v2rayNG **2.4.9** (versionCode 769)، AGP 9.5.3، minSdk 24.

## ۰. روش پورت روی نسخه جدید (از اینجا شروع کن)
1. به AI بده: ZIP سورس **نسخه جدید** و ZIP سورس ریپوی خودت (که این پوشه `docs/wireguard-core` را دارد).
2. فایل‌های «جدید» (بخش ۳) را عیناً کپی کن. کد Kotlin دوباره تبدیل **نمی‌شود**.
3. از ریشه ریپوی جدید: `git apply --3way docs/wireguard-core/changes.patch`
   (فایل‌های جدید داخل patch هم هست؛ پس اگر patch تمیز اعمال شد، مرحله ۲ لازم نیست.)
4. هر hunk ناموفق را دستی با بخش ۴ اعمال کن.
5. `docs/wireguard-core/tests/run.sh` را اجرا کن، بعد build در GitHub Actions.
6. changes.patch و این سند را با نسخه جدید به‌روز کن.

**فقط وقتی wgcore.py عوض شد:** تفاوت آن با `reference/wgcore.py` را بگیر، همان تفاوت را روی Kotlin اعمال کن (جدول بخش ۲)، تست بگیر و نسخه مرجع را جایگزین کن.

## ۱. خواسته‌ها و تصمیم‌ها
- تنظیمات: منوی **WireGuard Core** با `WireGuard` (هسته ما، پیش‌فرض) و `Xray`.
- صفحه کانفیگ WireGuard (فقط وقتی هسته ما انتخاب است): بخش‌های Decoy، FastConnect، AmneziaWG با چک‌باکس، پیش‌فرض روشن. TV فقط سه سوییچ دارد.
- تبدیل به Kotlin (نه Chaquopy). هسته هیچ لاگی ندارد. MASQUE با Xray می‌ماند.
- TTL طعمه حیاتی است: اگر تنظیم نشود طعمه فرستاده **نمی‌شود**.
- آپلود بدون BBR بسیار ضعیف بود؛ پس پشته TCP کاربرفضا لازم است (روش مستقیم TUN رد شد).
- پیش‌فرض‌ها (`WgOptions.defaults`): jc=4 jmin=10 jmax=30، S=0، H=1..4، sni=www.google.com، alpn=h3، count=1، ttl=3، fallback=3000، max_time=0.3، attempts=150، pings=5، **max_ping=200**، max_loss=0، keepalive=25، upload_cc=bbr.

## ۲. معماری و نگاشت پایتون به Kotlin
برنامه‌ها ← VPN ← Xray ← SOCKS5 روی 127.0.0.1 (پورت و رمز تصادفی) ← TCP/UDP ما ← WireGuard ← سرور

| wgcore.py | Kotlin (`java/com/v2ray/ang/wgcore/`) |
|---|---|
| Noise/WireGuard، Amnezia، Decoy، FastConnect | WgEngine.kt |
| class TCP | Tcp.kt |
| class Stack، DNS، SOCKS5 | Stack.kt |
| config.json | WgOptions.kt + فیلدهای ProfileItem |
| (جدید) اتصال به اپ | WgCore.kt |
| TTL | Ttl.kt، AndroidTtl.kt، `src/main/jni/wgttl.c` |

تفاوت‌های عمدی با پایتون: UDP ASSOCIATE و رمز SOCKS5 اضافه شده؛ پروکسی HTTP و MASQUE حذف؛ کش DNS سقف ۵۱۲؛ fragment های IP و UDP بزرگ‌تر از MTU دور ریخته می‌شوند؛ رمزنگاری با BouncyCastle.
رشته‌بندی: همه وضعیت TCP/UDP روی ترد `Stack.loop` است (معادل asyncio)؛ WgEngine قفل خودش را دارد و هرگز منتظر loop نمی‌ماند (خطر deadlock؛ این قانون را حفظ کن).

## ۳. فایل‌های جدید
- `wgcore/{WgEngine,Tcp,Stack,WgOptions,WgCore,Ttl,AndroidTtl}.kt`
- `src/main/jni/{wgttl.c,Android.mk,Application.mk}`
- `ui/mobile/server/WgOptionsSection.kt`
- `res/values{,-fa}/strings_wgcore.xml`
- `test/.../wgcore/WgOptionsTest.kt`
- Chain: فهرست کامل و رفتار در `CHAIN_PORT_GUIDE.md`.

## ۴. تغییرات فایل‌های موجود
### هسته WireGuard
| فایل | تغییر |
|---|---|
| dto/entities/ProfileItem.kt | فیلد `wgOptions` |
| core/CoreOutboundBuilder.kt `toOutboundWireguard` | اگر `WgCore.proxyFor` مقدار داد، outbound از نوع SOCKS برگردان |
| core/CoreConfigManager.kt `handleProxyChainResolvedOutbound` | فقط آخرین entry (hop اول) با هسته ما؛ بقیه و اعضای Policy Group داخل `WgCore.xrayOnly` |
| core/CoreServiceManager.kt | `wgSession`؛ ساخت config همیشه داخل `WgCore.collect`؛ توقف در stop/خطا/reload |
| service/RealPingWorkerService.kt | هسته موقت برای تست پینگ |
| fmt/WireguardFmt.kt | پارامتر `wgc` در لینک اشتراک |
| ServerUiState.kt، ServerWireguardActivity.kt | فیلدها (موبایل) |
| TvOutboundDraft.kt، TvOutboundProtocolFields.kt | سوییچ‌ها (TV) |
| SettingsActivity.kt، TvSettingsForm.kt | منوی WireGuard Core |
| gradle/libs.versions.toml، app/build.gradle.kts | BouncyCastle 1.78.1، ndkBuild، حذف META-INF/versions |

### Chain (پورت روی ساختار جدید UI)
راهنمای قدیمی مسیر `ui/main/` را دارد؛ در 2.4.9:
- `ChainDialog.kt`، `ChainRelayViewModel.kt` در `ui/mobile/main/`؛ BaseViewModel در `com.v2ray.ang.vm`.
- ViewModel داخل `ui/mobile/main/component/MainScreen.kt` با `viewModel()` ساخته می‌شود؛ MainActivity تغییر نمی‌کند.
- دکمه در `component/MainTopBar.kt`. صفحه TV دکمه Chain ندارد.
- AppConfig، Manifest، CoreServiceManager طبق راهنما.
- تست `readsEveryAddressOfAnAnswerWithTheSmallestTtl` داده غلط داشت (ANCOUNT=1 برای دو رکورد)؛ اصلاح شد.

## ۵. محدودیت‌ها
- هسته ما برای WireGuard تنها، یا WireGuard به‌عنوان **hop اول** زنجیره استفاده می‌شود (Prev proxy در subscription، یا عضو اول Proxy Chain)، حتی وقتی پروفایل انتخابی نوع دیگری است.
- WireGuard در hop دوم به بعد، Policy Group، کانفیگ Custom و export کامل: Xray.
- hop بعدی مبتنی بر UDP: بسته بزرگ‌تر از 1252 بایت دور ریخته می‌شود؛ WireGuard داخلی باید MTU=1200 داشته باشد.
- finalMask پروفایل توسط هسته ما نادیده گرفته می‌شود.
- حالت root جداگانه بررسی نشده است.

## ۶. وضعیت تست
انجام‌شده (لینوکس): ۳۱ تست واحد؛ مسیر WgCore با رمز SOCKS، S1/S2/S4/H/I، DNS داخل تونل، rekey بعد از ۱۲۰ ثانیه؛ UDP؛ TTL=3 اندازه‌گیری‌شده (IPv4)؛ مقایسه سرعت با پایتون (BBR با ۲٪ اتلاف: آپلود پایتون حدود 2.45 و Kotlin حدود 2.2 MB/s).

**تست‌نشده:** کامپایل Android (فایل‌های UI و سرویس)، ndkBuild، اجرای روی گوشی، IPv6، تغییر شبکه، باتری.

## ۷. چک‌لیست تست روی گوشی
1. اتصال با پروفایل WireGuard و باز شدن سایت.
2. ضبط روی روتر: بسته UDP ۱۲۰۰ بایتی اول با TTL=3 (یا 2).
3. سرعت دانلود/آپلود در هسته ما و Xray.
4. تست پینگ لیست، تغییر Wi-Fi به داده همراه، قطع و وصل پشت‌سرهم.
5. دکمه Chain و DNS Chain.
6. برای نصب قبلی: Outbound Domain Resolution را دستی روی Do not resolve بگذار.

## ۸. تاریخچه
- نسخه اول روی گوشی کاربر تأیید شد (سرعت عالی).
- اصلاح چین: هسته ما همراه پروفایل انتخابی روشن نمی‌شد (روی گوشی هنوز تأیید نشده).
- build.yml: رمزهای امضا از طریق env و داخل کوتیشن خوانده می‌شوند (خطای exit 127).
