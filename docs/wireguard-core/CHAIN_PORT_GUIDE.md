# راهنمای پورت Chain Proxy + DNS Chain + Fragment برای v2rayNG

این سند، نقشه‌ی کامل تغییرات اعمال‌شده روی v2rayNG اندروید است. هدف: هر AI یا توسعه‌دهنده‌ای که نسخه‌ی جدیدی از ریپوی v2rayNG را دریافت کرد، بتواند دقیقاً همین قابلیت‌ها را روی آن نسخه پیاده کند و به کد نهایی فعلی برسد.

**سه قابلیت اصلی که پورت شده‌اند:**

1. **Chain Relay** — اجرای یک پروفایل Custom جداگانه به‌عنوان هسته‌ی زنجیره، در پروسه‌ی مستقل `:chainproxy`، موازی با هسته‌ی پروفایل اصلی.
2. **DNS Chain** — پورت کامل پروکسی پایتون (`main.py` + `dns_chain.ini`) به کاتلین: یک SOCKS5/HTTP-CONNECT لوکال با حل DNS از طریق DoH (race چند سرور)، کش DNS با TTL، حل همه‌ی IPهای A/AAAA و تلاش connect روی تک‌تک آن‌ها، و **برش TCP (fragment) روی ClientHello**.
3. **دایرکت بودن همیشگی کد چین** — ترافیک پروسه‌ی `:chainproxy` هرگز وارد تونل VPN نمی‌شود.

---

## ۱. معماری کلی

```
پروسه :daemon (VpnService + هسته‌ی پروفایل اصلی)
   │  bind با BIND_AUTO_CREATE
   ▼
پروسه :chainproxy  (ChainProxyService — سرویس غیر foreground، بدون نوتیفیکیشن)
   ├─ MODE_RELAY  → ChainProxyCore  (libv2ray CoreController با پروفایل Custom)
   └─ MODE_DNS    → DnsChainRunner  → DnsChainProxy (سوکت JVM خام)
   └─ DnsChainNetwork: bindProcessToNetwork به شبکه‌ی فیزیکی (NOT_VPN)
```

- Relay و DNS Chain **متقابلاً انحصاری** هستند؛ اگر DNS Chain فعال باشد relay استارت نمی‌شود.
- Relay فقط به عمر هسته‌ی پروفایل اصلی گره خورده: استارت با هسته، توقف با توقف هسته.
- هر دو مود قبل از استارت هسته، `DnsChainNetwork.start()` را صدا می‌زنند.

---

## ۲. فایل‌های جدید (افزودنی — در ریپوی مستر وجود ندارند)

### `app/src/main/java/com/v2ray/ang/core/ChainProxyConfig.kt`
اعتبارسنج/تصمیم‌گیر خالص JVM برای کانفیگ relay (JSON ذخیره‌شده به‌صورت پروفایل Custom):
- `sealed interface Validation { Valid, Empty, NotJson, NoInbound, NoOutbound }`
- `fun validate(content: String?): Validation` — JSON با `inbounds` و `outbounds` غیرخالی.
- `fun shouldStartRelay(enabled: Boolean, content: String?): Boolean`
- `fun isMainProfile(sourceGuid: String?, mainGuid: String?): Boolean` — relay نباید همان پروفایلی باشد که هسته‌ی اصلی اجرا می‌کند (تداخل پورت).

### `core/ChainProxyCore.kt`
نگه‌دارنده‌ی هسته‌ی native relay در پروسه‌ی `:chainproxy`:
- از `CoreNativeManager.newCoreController(callback)` یک `libv2ray.CoreController` می‌سازد.
- `start(content)` → `core.startLoop(content, 0)` — **tunFd = 0** چون tun ندارد.
- `stop()`، `isRunning()`؛ همه‌ی فراخوانی‌ها روی یک `lock` متوالی می‌شوند.
- `RelayCallback : CoreCallbackHandler` فقط لاگ می‌کند.

### `core/ChainProxyLauncher.kt`
بایندر سمت daemon به سرویس چین:
- `start(context, sourceGuid)` → bind `ChainProxyService` با `EXTRA_MODE = MODE_RELAY` و `EXTRA_GUID`.
- `startDnsChain(context)` → bind با `EXTRA_MODE = MODE_DNS`.
- `stop()` → `unbindService` (سرویس با unbind نابود می‌شود).
- `Context.BIND_AUTO_CREATE` روی application context؛ شروع relay جدید اول اتصال قبلی را unbind می‌کند.
- **فقط** از `CoreServiceManager` صدا زده می‌شود.

### `core/DnsChainDefaults.kt`
فقط یک ثابت: `const val DEFAULT_INI: String` — متن ini پیش‌فرض، عیناً برابر با `dns_chain.ini` پروژه‌ی پایتون:

```ini
[proxy]
listen_ip = 127.0.0.1
listen_port = 18081
Domain = pages.dev
DOH_01 = https://1.1.1.1/dns-query
DOH_02 = https://[2606:4700:4700::1001]/dns-query
idle_timeout = 300
connect_timeout = 10
handshake_timeout = 15
doh_timeout = 5
doh_cooldown = 30
system_dns_timeout = 5
log_level = INFO

[fragment]
Enable = 1
length = 5, 1
interval = 1 ms
max_split = 16
```

> این مقادیر `[fragment]` (Enable=1، length=5,1، interval=1ms، max_split=16) **پیش‌فرض نهایی** است و باید دقیقاً همین بماند.

### `core/DnsChainNetwork.kt`
**مکانیزم دایرکت بودن همیشگی از تونل** — مهم‌ترین نکته‌ی این پورت:
- `object DnsChainNetwork` با شمارش مرجع (`users += 1` در `start`، آخرین مصرف‌کننده در `stop` callback را unregister و `bindProcessToNetwork(null)` می‌زند).
- `NetworkRequest` با `NET_CAPABILITY_INTERNET` **و** `NET_CAPABILITY_NOT_VPN`؛ callbackهای `onAvailable/onLost/onCapabilitiesChanged → refresh()`.
- `refresh()` همه‌ی شبکه‌ها را امتیاز می‌دهد: +100 VALIDATED، +30 ETHERNET، +20 WIFI، +10 CELLULAR؛ فقط شبکه‌هایی با INTERNET و NOT_VPN؛ بهترین را با `cm.bindProcessToNetwork(best)` به کل پروسه می‌بندد.
- **حالت مرزی حیاتی:** اگر `best == null` بود، بایندینگ قبلی **حفظ می‌شود** و هرگز `bindProcessToNetwork(null)` زده نمی‌شود — چون unbind یعنی سوکت‌های جدید به شبکه‌ی پیش‌فرض (تونل VPN) می‌روند. در این حالت هشدار بلند لاگ می‌شود: `"no physical network, chain is NOT bound (traffic may enter the tunnel)"`.
- دو لایه‌ی دفاع: (۱) اپ خودش از قبل در `CoreVpnService` (متد `configurePerAppProxy` با `addDisallowedApplication(packageName)`) از تونل مستثناست؛ (۲) این بایندینگ سطح پروسه به‌عنوان گارد دوم و مستقل از آن تنظیم کار می‌کند. هر دو باید باقی بمانند.
- `ChainProxyService.onBind` برای **هر دو مود** (نه فقط DNS) قبل از استارت هسته `DnsChainNetwork.start(this)` را صدا می‌زند؛ چون سوکت‌های native هسته‌ی relay هم از شبکه‌ی پیش‌فرض پروسه ارث می‌برند.

### `core/DnsChainProxy.kt`
پورت مستقیم `main.py` پایتون — پروکسی SOCKS5/HTTP-CONNECT با DoH و fragment. هیچ وابستگی Android ندارد (به‌جز `androidTune` اختیاری):
- سازنده: `DnsChainProxy(cfg: DnsChainSettings, log: DnsChainLog, tuneSocket: (Socket) -> Unit = ::defaultTune)`.
- ثابت‌ها: `READ_SIZE = 16384`، `MAX_TLS_RECORD = 5 + 16384 + 2048`، `DNS_CACHE_MAX = 2048`.
- سرور: `ServerSocket` روی `listenIp:listenPort`، thread pool با daemon threads، `start()/stop()`.
- **DoH race**: `raceDoh(domain, qtype)` — برای هر سرور یک task، جمع‌آوری از `LinkedBlockingQueue` تا اولین موفقیت یا ددلاین `dohTimeout`؛ سلامت هر سرور با `Health(fails, until)` و cooldown با ضریب تا سقف `DOH_COOLDOWN_MAX = 300.0`؛ `warmUpDoh()` در استارت همه‌ی سرورها را probe می‌کند؛ `activeServers()` فقط سرورهای سالم را وارد رقابت می‌کند (اگر همه cooldown داشته باشند، همه امتحان می‌شوند).
- `resolveDohUncached` — رقابت‌های **A(1) و AAAA(28) هم‌زمان** اجرا می‌شوند (دو task روی pool) و پاسخ‌ها **یکی‌درمیان با اولویت IPv6** ترکیب می‌شوند (Happy Eyeballs + prioritizeIPv6)؛ TTL = کوچک‌ترین TTL دو پاسخ.
- **Happy Eyeballs connect (منطق جدید پایتون):** `happyEyeballsConnect(ips, port): Pair<Socket, String>` — سقف `CONNECT_CANDIDATES_MAX = 20` کاندید؛ هر `CONNECT_STAGGER = 0.3` ثانیه یک تلاش connect جدید روی pool شروع می‌شود (اگر تلاش قبلی تا آن موقع تمام نشده باشد)؛ اولین connect موفق برنده است و در `finally` همه‌ی تلاش‌های غیربرنده cancel و بسته می‌شوند (سوکت برنده `winnerSocket` مستثناست)؛ اگر همه‌ی تلاش‌های در جریان شکست خورده باشند، کاندید بعدی فوراً شروع می‌شود؛ ددلاین کل = `connectTimeout` و در انقضا آخرین استثنا یا `SocketTimeoutException("connect timeout")` پرتاب می‌شود.
- **حل همه‌ی IPها + اولویت‌بندی:**
  - `resolveHost(host): List<String>` — ip literal مستقیم؛ کش؛ DoH؛ fallback به `InetAddress.getAllByName` (system DNS) با مرتب‌سازی **IPv6 اول** (Happy Eyeballs) و dedup.
- **کش‌ها**: `dnsCache: ConcurrentHashMap<String, Pair<List<String>, Double>>` (IPها + زمان انقضا؛ TTL = clamp(ttl, 30..3600))، `negCache` (TTL = `NEG_CACHE_TTL = 20.0`)، `dohIpCache` (۶۰۰ ثانیه)، `inflight: ConcurrentHashMap<String, CompletableFuture<List<String>?>>` (dedup حل‌های هم‌زمان).
- `pruneCache(cache)` فقط وقتی size ≥ `DNS_CACHE_MAX` اجرا می‌شود: حذف منقضی‌ها، سپس حذف ۲۵٪ قدیمی‌ترین‌ها (مثل پایتون).
- **Fragment**: در `forwardStream(..., isClient: Boolean)` — فقط دیتای client برش می‌خورد: `val frag = if (isClient && cfg.fragment != null) DnsChainWire.Fragmenter(cfg.fragment!!) else null`؛ ارسال با `sendFragmented(out, data, frag)` و `Thread.sleep(frag.nextDelay())` بعد از pieceهایی که `pauseAfter` دارند. بلاک لاگ قدیمی «First packet is not a TLS ClientHello» حذف شده.
- `verifyHost(host, session)` — TLS با بررسی SAN (IP literal → ورودی IP، وگرنه DNS با wildcard `*.name`).
- کدهای reply SOCKS: `0x00` OK، `0x01` general، `0x04` unreachable، `0x05` refused، `0x07` unsupported.

### `core/DnsChainRunner.kt`
نگه‌دارنده‌ی `DnsChainProxy` در پروسه‌ی چین: `start(settings)` / `stop()` / `isRunning()`؛ نگاشت `log_level` ini به اولویت logcat؛ `tuneSocket = { DnsChainProxy.androidTune(it) }` (keepalive با `TCP_KEEPIDLE=4, TCP_KEEPINTVL=5, TCP_KEEPCNT=6`).

### `core/DnsChainSettings.kt`
پارسر خالص ini سازگار با configparser پایتون:
- `data class DnsChainSettings(listenIp, listenPort: Int, idleTimeout: Int, connectTimeout: Double, handshakeTimeout: Double, dohTimeout: Double, testDomain, dohCooldown: Double, systemDnsTimeout: Double, logLevel, dohServers: List<String>, fragment: DnsChainFragment?, warnings: List<String>)`.
- `DnsChainFragment(lengths: List<Pair<Int,Int>>, interval: Pair<Double,Double> /* ثانیه */, maxSplit: Int)`.
- `DnsChainIni` — خواندن `key = value` یا `key: value`، کامنت `;`/`#`، خطوط ادامه‌دار تورفته، خطای section/option تکراری، کلیدهای lowercase.
- `DnsChainRanges.parse` — پورت `_parse_range` پایتون (`"10"`, `"10-20"`, `"5-10 ms"`).
- `DnsChainIniLoader.load` — پیش‌فرض‌های `[proxy]` (listen_port=40443 و ...)؛ کلیدهای DoH با `Regex("doh(?:_?(\\d+))?")` شماره‌دار و de-dup؛ هشدار برای URL غیر `https://`.
- `loadFragment` — فقط با `Enable == 1` فعال؛ `length` باید بایت صحیح ≥1 باشد (ms مردود)؛ `interval` ms→ثانیه؛ `max_split` پیش‌فرض `"0"` = نامحدود؛ سکشن نامعتبر با هشدار نادیده گرفته می‌شود.
- `fun parse(text: String)` و `fun defaults() = parse(DnsChainDefaults.DEFAULT_INI)`.

### `core/DnsChainStore.kt`
ذخیره‌سازی MMKV (کلیدها عمداً در AppConfig نیستند چون بین پروسه‌ها مشترک‌اند و پروسه‌ی چین متن را خودش می‌خواند):
- `PREF_ENABLED = "pref_dns_chain_enabled"`، `PREF_INI = "pref_dns_chain_ini"`.
- `isEnabled()/setEnabled()`، `loadIni()` (متن خالی → `DEFAULT_INI`)، `saveIni(text)`، `loadSettings()`.
- همه از طریق `MmkvManager.decodeSettingsBool/decodeSettingsString/encodeSettings`.

### `core/DnsChainWire.kt`
کمکی‌های سطح بایت، بدون Android:
- DNS: `buildDnsQuery(domain, qtype = 1)` (id=0، flags=0x0100، IDN برای لیبل غیرASCII)؛ `parseDnsResponse(data, qtype): Pair<List<String>, Long>?` — **همه‌ی** رکوردهای A (rdlen=4) و AAAA (rdlen=16) + **کوچک‌ترین TTL**؛ null اگر IP نبود یا RCODE صفر نبود.
- `decodeHttpBody` (فقط 200، plain + chunked)، `httpComplete` (content-length یا `0\r\n\r\n`)، `base64Url`، `parseDohUrl` (سمانتیک urlparse پایتون، براکت IPv6، path پیش‌فرض `/dns-query`)، `isIpLiteral`.
- Fragment: `isTlsClientHello(data)` = `size >= 6 && d[0]==0x16 && d[1]==0x03 && d[5]==0x01`؛
  `class Fragmenter(cfg)` با `idx` (چرخش روی لیست lengthها)، `count` با **`private set` + `internal fun advance() { count += 1 }`** (نوشتن مستقیم `count` از بیرون کامپایل نمی‌شود)، `active = maxSplit == 0 || count < maxSplit`، `nextLength()` (تصادفی در `[lo,hi]` بسته)، `nextDelay()` (تصادفی در `[lo,hi)` ثانیه)؛
  `class FragmentPiece(bytes, pauseAfter)`؛ `fun fragmentPlan(data, frag): List<FragmentPiece>` — پورت خالص `send_fragmented` پایتون: برش بر اساس لیست چرخشی lengthها؛ پس از اتمام سهمیه‌ی `maxSplit` باقی‌مانده در یک piece بدون pause؛ `pauseAfter` pieceهایی که پراکسی بعدشان sleep می‌کند.

### `service/ChainProxyService.kt`
- `class ChainProxyService : Service()` در پروسه‌ی `:chainproxy`، **غیر foreground** (بدون نوتیفیکیشن)، عمرش = عمر بایندینگ daemon.
- `EXTRA_GUID`, `EXTRA_MODE`, `MODE_RELAY = "relay"`, `MODE_DNS = "dns"`؛ `core = ChainProxyCore()`, `dns = DnsChainRunner()` (per-process)، dispatcher تک‌نخ `"chain-proxy-core"`.
- `onBind` — بدون شرط مود، همیشه شبکه را نگه می‌دارد:
  ```kotlin
  override fun onBind(intent: Intent?): IBinder {
      val guid = intent?.getStringExtra(EXTRA_GUID).orEmpty()
      val mode = intent?.getStringExtra(EXTRA_MODE) ?: MODE_RELAY
      if (!networkHeld) { DnsChainNetwork.start(this); networkHeld = true }
      startJob = if (mode == MODE_DNS) scope.launch { startDnsChain() }
                 else scope.launch { startRelay(guid) }
      return Binder()
  }
  ```
- `startRelay(guid)`: `CoreNativeManager.initCoreEnv(this)` → `MmkvManager.decodeServerRaw(guid)` → validate → `core.start(raw!!)`. `startDnsChain()`: `DnsChainStore.loadSettings()` → `dns.start(settings)`. خطاها → toast `toast_dns_chain_start_failed` / `toast_chain_proxy_start_failed` (کانفیگ هرگز لاگ نمی‌شود — ممکن است credential داشته باشد).
- `onDestroy`: لغو start در جریان، `core.stop()` + `dns.stop()` روی worker، `DnsChainNetwork.stop()`.

### `ui/main/ChainDialog.kt`
دیالوگ Compose/Material3 با دو تب:
- **RelayTab**: سوییچ (`title_pref_chain_proxy_enabled`)، یادداشت انحصار با DNS (`dns_chain_exclusive_note`)، رادیو لیست پروفایل‌های Custom + گزینه‌ی «هیچ‌کدام» (`chain_relay_none`)؛ فعال‌کردن یکی، دیگری را خاموش می‌کند.
- **DnsTab**: سوییچ (`dns_chain_title_enabled`)، `OutlinedTextField` مونو 11sp برای متن ini؛ دکمه‌ی **Default** (`iniText = DnsChainDefaults.DEFAULT_INI`) و **Save** (اعتبارسنجی با `DnsChainSettings.parse` → `DnsChainStore.saveIni` → اگر فعال بود `LauncherManager.restartService`).
- Confirm نهایی: ذخیره‌ی ini/فعال‌سازی DNS، سپس `onConfirm(relayEnabled, guid)`؛ restart اگر فقط DNS تغییر کرده باشد.

### `ui/main/ChainRelayViewModel.kt`
- `data class ChainRelayOption(guid, remarks)`؛ StateFlowهای `enabled` (`PREF_CHAIN_PROXY_ENABLED`)، `selectedGuid` (`PREF_CHAIN_PROXY_SOURCE_GUID`)، `dnsEnabled` (`DnsChainStore.isEnabled()`)، `options`.
- `refreshOptions()` — فقط پروفایل‌های `EConfigType.CUSTOM` به‌عنوان کاندید relay.
- `apply(enabled, guid): Boolean` — هنگام فعال‌سازی پروفایل انتخابی را با `ChainProxyConfig.validate` اعتبارسنجی می‌کند؛ ذخیره با `MmkvManager.encodeSettings`؛ return true یعنی سرویس در حال اجرا باید restart شود.

### ریسورس‌های string (۲۰ فایل)
- `res/values/strings_chain_proxy.xml` — **۱۰ کلید**: `title_chain_proxy_settings, title_pref_chain_proxy_enabled, summary_pref_chain_proxy_enabled, title_chain_relay_dialog, chain_relay_none, menu_item_chain, toast_chain_proxy_config_invalid, toast_chain_proxy_profile_none, toast_chain_proxy_same_profile, toast_chain_proxy_start_failed`.
- `res/values/strings_dns_chain.xml` — **۱۳ کلید**: `dns_chain_tab_relay, dns_chain_tab_dns, dns_chain_title_enabled, dns_chain_summary_enabled, dns_chain_title_settings, dns_chain_hint, dns_chain_action_default, dns_chain_action_save, dns_chain_toast_saved, dns_chain_toast_default, dns_chain_toast_invalid, toast_dns_chain_start_failed, dns_chain_exclusive_note`.
- کپی همین دو فایل در `values-fa, values-ar, values-az, values-bn, values-bqi-rIR, values-ru, values-vi, values-zh-rCN, values-zh-rTW` (مترجم‌شده).

### تست‌ها (JVM)
- `app/src/test/java/com/v2ray/ang/core/ChainProxyConfigTest.kt` — `validate` (JSON سالم/خالی/NotJson/NoInbound/NoOutbound)، `shouldStartRelay`، `isMainProfile`.
- `app/src/test/java/com/v2ray/ang/core/DnsChainWireTest.kt` — مقادیر موردانتظار از خروجی پایتون اصلی تولید شده: پارس `[fragment]` (رنج‌ها، لیست `20, 5-9, 1`، `max_split` ناموجود=0، `Enable=0`/سکشن ناموجود→null، سکشن نامعتبر+هشدار)، `fragmentPlan` (pieces برابر، wrap-around لیست، سهمیه‌ی max_split سپس passthrough، bounds طول و interval)، `isTlsClientHello`، `buildDnsQuery` (hex برای A و AAAA)، `parseDnsResponse` (تک IP با TTL؛ **دو رکورد A → `listOf("104.18.1.2","104.18.1.3") to 60L`**)، `decodeHttpBody`/`httpComplete`، `parseDohUrl`، `isIpLiteral`، `base64Url`.

---

## ۳. فایل‌های مشترکِ ویرایش‌شده (روی نسخه‌ی مستر باید این تغییرات اعمال شود)

### `AndroidManifest.xml`
تنها افزودنی:
```xml
<!-- Chain proxy relay core. It runs in its own process so its native core shares nothing with the
     profile core in :daemon, and it is bound by :daemon so it never outlives it. -->
<service
    android:name=".service.ChainProxyService"
    android:exported="false"
    android:process=":chainproxy" />
```
هیچ permission جدیدی لازم نیست.

### `AppConfig.kt` — ثابت‌های افزودنی
```kotlin
const val PREF_CHAIN_PROXY_ENABLED = "pref_chain_proxy_enabled"
const val PREF_CHAIN_PROXY_SOURCE_GUID = "pref_chain_proxy_source_guid"
const val DEFAULT_OUTBOUND_DOMAIN_RESOLVE_METHOD = "0"   // <-- تغییر پیش‌فرض از "1" به "0"
```
- `DEFAULT_OUTBOUND_DOMAIN_RESOLVE_METHOD = "0"` یعنی گزینه‌ی **Outbound Domain Resolution در Settings به «Do not resolve» تغییر کرده** (۰ = resolve نکن / همان‌طور که هست استفاده کن). این تغییر برای کارکرد درست گزینه‌ی fragment الزامی است.
- کلیدهای `pref_fragment_*` قدیمیِ Xray به کانفیگ این فیچر مربوط نیستند و مصرف‌کننده ندارند — دورشان نگران نباشید.

### `core/CoreServiceManager.kt` — بلوک‌های افزودنی
- در `launchCore(...)` بعد از گرفتن کانفیگ: `startChainProxy(service, guid)`؛ در مسیر خطای استارت هسته: `stopChainProxy()` (کامنت: «The chain core only exists for the profile core, it must not outlive a failed start.»).
- `startChainProxy(service, profileGuid)`:
  1. `val mode = chainProxyMode()`
  2. اگر `DnsChainStore.isEnabled()` → `startDnsChain(service, mode); return` (انحصار relay/DNS).
  3. اگر `PREF_CHAIN_PROXY_ENABLED` خاموش → `stopChainProxy()`.
  4. خواندن `PREF_CHAIN_PROXY_SOURCE_GUID`؛ خالی → toast `toast_chain_proxy_config_invalid`؛
     `isMainProfile(sourceGuid, profileGuid)` → toast `toast_chain_proxy_same_profile`؛
     `!shouldStartRelay(true, relayContent)` → رد؛
     وگرنه `ChainProxyLauncher.start(service, sourceGuid)`؛ شکست bind → toast `toast_chain_proxy_start_failed`.
- `startDnsChain(service, mode)`: `DnsChainStore.loadSettings()` (گرفتن `DnsChainConfigException` → toast `toast_dns_chain_start_failed`) سپس `ChainProxyLauncher.startDnsChain(service)`.
- `stopCoreLoop()` **اول از همه** `stopChainProxy()` را صدا می‌زند (relay با هسته‌ی پروفایل می‌میرد حتی وقتی reference سرویس از بین رفته).

### `ui/main/MainActivity.kt`
```kotlin
protected val chainRelayViewModel: ChainRelayViewModel by viewModels()
```
و پاس‌دادن به `MainScreen`:
```kotlin
onChainApply = { enabled, guid ->
    // A running service restarts so the chain change applies to the current connection.
    if (chainRelayViewModel.apply(enabled, guid)) LauncherManager.restartService(this)
},
```

### `ui/main/MainScreen.kt`
- پارامترهای جدید: `chainRelayViewModel` و `onChainApply: (Boolean, String) -> Unit`.
- stateها: `showChainDialog`, `chainRelayGuid`, `chainEnabled`, `dnsChainEnabled`, `chainRelayOptions`.
- رندر دیالوگ:
  ```kotlin
  if (showChainDialog) {
      ChainDialog(
          options = chainRelayOptions,
          initialEnabled = chainEnabled, initialGuid = chainRelayGuid,
          onConfirm = { enabled, guid -> showChainDialog = false; onChainApply(enabled, guid); chainRelayViewModel.syncState() },
          onDismiss = { showChainDialog = false })
  }
  ```
- به TopBar: `chainActive = (chainEnabled && chainRelayGuid.isNotEmpty()) || dnsChainEnabled` و `onChainClick = { scope.launch { chainRelayViewModel.refreshOptions(); showChainDialog = true } }`.

### `ui/main/MainTopBar.kt`
- پارامترهای جدید `chainActive: Boolean, onChainClick: () -> Unit` و دکمه‌ی تاپ‌بار:
  ```kotlin
  TextButton(onClick = onChainClick) {
      Text(text = stringResource(R.string.menu_item_chain),
           color = if (chainActive) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
  }
  ```

---

## ۴. چک‌لیست پورت روی نسخه‌ی جدید (ترتیب اجرا)

1. کلیدهای `PREF_CHAIN_PROXY_*` و `DEFAULT_OUTBOUND_DOMAIN_RESOLVE_METHOD = "0"` را به `AppConfig.kt` اضافه/اصلاح کن.
2. سرویس `<service android:name=".service.ChainProxyService" android:exported="false" android:process=":chainproxy" />` را به manifest اضافه کن.
3. هر ۱۱ فایل core/service جدید را عیناً کپی کن (`ChainProxyConfig/Core/Launcher`، `DnsChain{Defaults,Network,Proxy,Runner,Settings,Store,Wire}`، `service/ChainProxyService.kt`).
4. دو فایل UI جدید (`ChainDialog.kt`, `ChainRelayViewModel.kt`) را اضافه کن.
5. بلوک‌های `CoreServiceManager` را (startChainProxy/startDnsChain/stopChainProxy + call-siteها) اعمال کن — اگر امضای متدها در نسخه‌ی جدید عوض شده فقط call-siteها را تطبیق بده، منطق را عوض نکن.
6. اتصال UI در `MainActivity/MainScreen/MainTopBar` طبق بخش ۳.
7. هر ۲۰ فایل string را اضافه کن (کلیدهای `values/` انگلیسی باید دقیقاً همان نام‌ها باشند).
8. دو فایل تست را اضافه کن؛ `./gradlew :app:testReleaseUnitTest` باید سبز شود.
9. اگر نسخه‌ی جدید `CoreVpnService` را بازنویسی کرده، مطمئن شو `addDisallowedApplication(packageName)` برای خود اپ در همه‌ی حالت‌ها برقرار است (در مستر موجود است).
10. **مقاومت در برابر تغییر نسخه**: `DnsChainProxy/DnsChainWire/DnsChainSettings/DnsChainIni` عمداً هیچ وابستگی به Android یا به کلاس‌های v2rayNG جز `LogUtil`/`AppConfig.TAG` ندارند — در پورت جدید همین جداسازی را حفظ کن.

## ۵. نکات رفتاری که نباید فراموش شوند

- **دایرکت بودن همیشگی**: بایندینگ پروسه با `NET_CAPABILITY_NOT_VPN` + حفظ بایندینگ قبلی وقتی شبکه‌ی فیزیکی موقتاً گم می‌شود (`best == null` → return، نه unbind). اگر این حفظِ بایندینگ حذف شود، ترافیک چین برمی‌گردد داخل تونل.
- **انحصار relay/DNS** در `CoreServiceManager.startChainProxy` و در UI (سوییچ‌های دو تب دیالوگ).
- **ODR پیش‌فرض جدید فقط روی نصب تازه اثر می‌گذارد**: MMKV مقدار ذخیره‌شده‌ی قبلی را نگه می‌دارد؛ برای نصب‌های موجود کاربر باید دستی در Settings روی «Do not resolve» بگذارد یا Default+Save بزند.
- متن ini ذخیره‌شده‌ی کاربر (`pref_dns_chain_ini`) همیشه بر `DEFAULT_INI` مقدم است؛ دکمه‌ی Default در دیالوگ متن را به پیش‌فرض جدید بازمی‌گرداند.
- کانفیگ relay هرگز لاگ نمی‌شود (ممکن است credential داشته باشد).
- اعداد ini با فرمت پایتون سازگارند: `interval = 1 ms` یعنی بازه‌ی ثانیه‌ای `(0.001, 0.001)`؛ `max_split = 0` یعنی نامحدود.
