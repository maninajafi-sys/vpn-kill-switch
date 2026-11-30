# V2rayN Kill Switch Manager — سند تحلیل و طراحی (فاز صفر)

> وضعیت: پیش‌نویس طراحی. هیچ ادعای امنیتی تا قبل از اجرای کامل طرح تست (بخش ۱۰) معتبر نیست.
>
> **سیاست Fail-Closed قطعی در [SECURITY-POLICY.md](SECURITY-POLICY.md) است و بر این سند مقدم است.** خلاصه: Blockها همیشه Persistent هستند؛ خاتمه یا کرش سرویس یا GUI هرگز به معنای OFF نیست؛ اینترنت مستقیم فقط با OFF دستی یا Recovery دستی برمی‌گردد.

---

## ۱. تحلیل معماری v2rayN (نسخه‌های 7.x)

| موضوع | واقعیت | پیامد برای Kill Switch |
|---|---|---|
| ساختار پوشه | `v2rayN.exe` + `bin\xray\xray.exe` + `bin\sing_box\sing-box.exe` + `guiConfigs\` + `binConfigs\` | مسیر نصب از Registry/پروسس در حال اجرا/مسیرهای رایج پیدا می‌شود. |
| تنظیمات GUI | `guiConfigs\guiNConfig.json` و پروفایل‌ها در `guiConfigs\guiNDB.db` (SQLite) | فقط **خواندنی** باز می‌شوند (`Mode=ReadOnly`). هرگز نوشته نمی‌شوند. |
| کانفیگ در حال اجرا | v2rayN برای Core یک کانفیگ تولید می‌کند (`binConfigs\config.json` و در حالت TUN معمولاً `configPre.json` برای sing-box) | منبع اصلی endpoint: کانفیگ **تولیدشده** نه دیتابیس (چون routing/balancer را منعکس می‌کند). |
| حالت TUN | TUN در v2rayN با **sing-box** پیاده می‌شود (wintun). در حالت ترکیبی، sing-box آداپتر TUN را می‌سازد و ترافیک را به Xray (inbound socks محلی) می‌دهد و **Xray** به سرور وصل می‌شود. در Xray جدید TUN بومی هم وجود دارد. | ممکن است **دو پروسس** درگیر باشند. فقط پروسسی که واقعاً از آداپتر فیزیکی به سرور وصل می‌شود استثنا می‌گیرد. |
| نام آداپتر | پیش‌فرض‌هایی مثل `singbox_tun` / `xray_tun` (قابل تغییر) | تشخیص بر اساس Description=`Wintun`/نام + `IfType` + مقایسه با کانفیگ؛ نه فقط نام. |
| `auto_route` / `strict_route` | sing-box مسیر پیش‌فرض را به TUN می‌برد و ترافیک خودش را با bind به اینترفیس فیزیکی خارج می‌کند | ترافیک Core روی اینترفیس فیزیکی دیده می‌شود ← دقیقاً همان چیزی که Permit محدود باید پوشش دهد. |

### روش قابل‌اعتماد شناسایی endpoint
اعتماد به یک منبع کافی نیست؛ سه منبع تطبیق داده می‌شوند:
1. **کانفیگ تولیدشده**: `outbounds[].settings.vnext[].address/port` (Xray) یا `outbounds[].server/server_port` (sing-box) + نوع transport (tcp/ws/grpc ⇒ TCP، kcp/quic/hysteria2/tuic ⇒ UDP).
2. **مشاهده زنده**: `GetExtendedTcpTable`/`GetExtendedUdpTable` با PID پروسس Core ⇒ IP:Port واقعی اتصال‌های Established روی اینترفیس فیزیکی.
3. **تأیید فایل اجرایی**: مسیر کامل + هش SHA-256 + (در صورت وجود) امضای Authenticode. AppId در WFP از مسیر NT ساخته می‌شود.

اگر (1) و (2) متناقض باشند ⇒ فقط اشتراک آن‌ها مجاز می‌شود و رخداد Warning ثبت می‌شود.

### دامنه به‌جای IP
- Resolve فقط توسط **سرویس** و فقط به یک Resolver بوت‌استرپ مشخص (مثلاً DoH روی `1.1.1.1:443` یا `9.9.9.9:443`) با یک Permit اختصاصی: `AppId=Service.exe ∧ RemoteIP=ResolverIP ∧ Port=443 ∧ TCP`.
- IPهای حل‌شده با TTL کش و روی دیسک (DPAPI-Machine) ذخیره می‌شوند تا بعد از ریبوت بدون DNS هم Permit وجود داشته باشد.
- Core اگر خودش دامنه را resolve کند، یا باید در کانفیگ IP بگذارد (پیشنهاد به کاربر) یا یک Permit محدود `AppId=Core ∧ RemoteIP=BootstrapDNS ∧ 53/853/443` داده می‌شود — نه DNS آزاد.

---

## ۲. شناسایی TUN و اعتبارسنجی واقعی تونل

وجود آداپتر ≠ کار کردن VPN. معیار PROTECTED ترکیبی است:

1. آداپتر TUN با `OperStatus=Up` و LUID معتبر (`GetIfTable2`).
2. Route پیش‌فرض (یا `0.0.0.0/1` + `128.0.0.0/1`) به آن LUID اشاره کند (`GetIpForwardTable2`).
3. پروسس Core زنده و اتصال به endpoint مجاز Established باشد.
4. **Probe فعال**: اتصال HTTP به یک URL «204» از طریق سوکتی که به IP آداپتر TUN bind شده و دریافت پاسخ در مهلت (مثلاً 3s، 2 تلاش از 3).
5. (اختیاری) مقایسه IP خروجی با IP عمومی فیزیکی کش‌شده ⇒ نباید برابر باشند.

رویدادها بلادرنگ (نه polling) از:
`NotifyIpInterfaceChange`، `NotifyRouteChange2`، `NotifyUnicastIpAddressChange`، WMI `Win32_ProcessStopTrace` برای Core، و یک heartbeat کم‌هزینه برای Probe دوره‌ای (هر 10s) — Probe فقط **تأیید** است؛ امنیت به آن وابسته نیست چون Block همیشه فعال است.

---

## ۳. سیاست فایروال (WFP)

### اصل طراحی
**Block همیشه فعال است؛ فقط Permitها عوض می‌شوند.** قطع VPN هیچ «عملی» برای مسدودسازی لازم ندارد؛ فقط Permit مربوط به TUN بی‌اثر می‌شود (LUID دیگر وجود ندارد). این ذاتاً Fail-Closed است و race condition بین «تشخیص قطعی» و «اعمال Block» را حذف می‌کند.

### اجزای WFP
- **Provider** با GUID ثابت `KillSwitchProvider` (persistent).
- **Sublayer** با GUID ثابت و Weight = `0xFFFF` (بالاترین).
- لایه‌ها: `ALE_AUTH_CONNECT_V4/V6`، `ALE_AUTH_RECV_ACCEPT_V4/V6`، `ALE_RESOURCE_ASSIGNMENT_V4/V6` (اختیاری برای UDP bind).

### جدول فیلترها (به ترتیب Weight نزولی)

| # | نوع | شرط | طول عمر |
|---|---|---|---|
| P1 | Permit | Loopback (`FWP_CONDITION_FLAG_IS_LOOPBACK`) | Persistent |
| P2 | Permit | DHCPv4 (UDP 67↔68) و DHCPv6 (546↔547) روی اینترفیس فیزیکی | Persistent |
| P3 | Permit | ICMPv6 NDP (133–137) فقط link-local | Persistent |
| P4 | Permit | `LocalInterface = TUN LUID` | **Dynamic** (session سرویس) |
| P5 | Permit | `AppId=Core ∧ RemoteIP∈Endpoints ∧ RemotePort ∧ Protocol ∧ LocalInterface=Physical LUID` | **Dynamic** |
| P6 | Permit | `AppId=Service ∧ RemoteIP=BootstrapResolver ∧ 443/TCP` | **Dynamic** |
| P7 | Permit (اختیاری، پیش‌فرض خاموش) | LAN (RFC1918، `fe80::/10`) | Dynamic |
| B1 | Block | تمام IPv4 خروجی/ورودی ALE | Persistent + `CLEAR_ACTION_RIGHT` |
| B2 | Block | تمام IPv6 | Persistent + `CLEAR_ACTION_RIGHT` |
| BT | Block | نسخه Boot-time از B1/B2 (`FWPM_FILTER_FLAG_BOOTTIME`) | تا شروع BFE |

### چرا ترکیب Persistent + Dynamic؟
خواسته‌ها با هم تعارض دارند: «Dynamic session ترجیح داده شود» و «اگر سرویس کرش کرد حفاظت باقی بماند». Dynamic sessionها با مرگ پروسس **خودکار حذف می‌شوند** ⇒ اگر Blockها dynamic باشند، کرش = **Fail-Open**. راه‌حل:
- **Blockها Persistent** ⇒ بعد از کرش/ریبوت می‌مانند.
- **Permitها Dynamic** ⇒ کرش سرویس آن‌ها را پاک می‌کند ⇒ نتیجه: همه‌چیز بسته (Fail-Closed). وقتی سرویس (با Recovery Actions در SCM) بالا می‌آید Permitها را از نو و فقط بعد از اعتبارسنجی می‌سازد.
- **OFF عمدی**: سرویس تمام فیلترهای Provider خودش را enumerate و در یک تراکنش حذف می‌کند، سپس با enumerate دوباره **حذف را تأیید** می‌کند. هیچ فیلتری بیرون از Provider ما لمس نمی‌شود.

### به‌روزرسانی اتمیک
تغییر LUID (ساخت دوباره wintun) یا endpoint: `FwpmTransactionBegin` ⇒ افزودن Permit جدید ⇒ حذف Permit قدیم ⇒ `Commit`. هیچ لحظه‌ای که Block غیرفعال باشد وجود ندارد.

### پوشش نشت‌ها
| نشت | پوشش |
|---|---|
| DNS کلاسیک 53 | روی فیزیکی Block (B1/B2)؛ روی TUN مجاز و به DNS سمت VPN می‌رود. |
| DoH / DoT | قابل تشخیص با پورت نیست ⇒ اصلاً لازم نیست: **همه** ترافیک غیر-Core روی فیزیکی بسته است. |
| Smart Multi-Homed Name Resolution ویندوز | پرس‌وجو روی همه آداپترها ⇒ روی فیزیکی Block. (اختیاری: غیرفعال‌سازی با Policy — فقط با اجازه کاربر.) |
| IPv6 | B2 مستقل؛ حتی اگر ISP ناگهان IPv6 بدهد، فقط NDP/DHCPv6 مجاز است. |
| WebRTC / STUN | UDP روی فیزیکی بسته؛ روی TUN فقط IP سمت VPN افشا می‌شود. IP محلی LAN در ICE candidates با P7 خاموش قابل دسترسی نیست (افشای IP خصوصی در مرورگر سطح‌اپلیکیشن است، نه شبکه — در README ذکر می‌شود). |
| Teredo / 6to4 / ISATAP | تونل‌ها از اینترفیس فیزیکی رد می‌شوند ⇒ بسته. |
| خود Core | فقط به endpointهای مجاز روی فیزیکی؛ اتصال دیگر Core (مثلاً DNS مستقیم) بسته است. |

### لاگ اتصالات مسدود
`FwpmNetEventSubscribe` با فیلتر روی FilterIdهای Provider ما ⇒ رخداد «Blocked direct connection» با AppId، IP مقصد و پورت (با rate-limit برای جلوگیری از سیل لاگ).

---

## ۴. ماشین حالت

```
            Enable                  tunnel verified
DISABLED ───────────► INITIALIZING ───────────────► PROTECTED
   ▲                     │  (Blocks first!)            │
   │ Disable             │ fail                        │ TUN lost / probe fail / core died
   │ (from any state)    ▼                             ▼
   └────────────────── ERROR ◄──── RECONNECTING ◄── VPN_DISCONNECTED
                          (Blocks remain)   └──► PROTECTED (after re-verify)
```

قواعد:
- پیاده‌سازی به‌صورت **Actor تک‌نخی** (یک `Channel<Event>`)؛ همه رخدادها سریال پردازش می‌شوند ⇒ هیچ race بین Notify callbackها.
- INITIALIZING: اول B1/B2 نصب و تأیید می‌شوند، **بعد** هر Permit.
- در VPN_DISCONNECTED/RECONNECTING/ERROR، Blockها دست نمی‌خورند؛ فقط Permit TUN برداشته می‌شود.
- هر استثنای مدیریت‌نشده در Monitor ⇒ ERROR (نه DISABLED).
- فقط فرمان صریح کاربر (IPC احراز‌شده) به DISABLED می‌رود. حالت مطلوب (`DesiredState`) جدا از حالت فعلی ذخیره می‌شود تا پس از OFF عمدی، هرگز خودکار روشن نشود.
- هر Transition با timestamp، علت و severity لاگ می‌شود.

---

## ۵. معماری نرم‌افزار

```
KillSwitch.sln
├─ src/KillSwitch.Core            // مدل‌ها، ماشین حالت، اینترفیس‌ها (بدون وابستگی ویندوزی)
├─ src/KillSwitch.Wfp             // P/Invoke به fwpuclnt.dll، Provider/Sublayer/Filter، تراکنش، NetEvent
├─ src/KillSwitch.Network         // IP Helper: اینترفیس‌ها، Route، TCP/UDP table، Notifyها، Probe
├─ src/KillSwitch.V2rayN          // کشف نصب، پارس کانفیگ Xray/sing-box (Read-only)
├─ src/KillSwitch.Service         // Worker Service (.NET 8)، LocalSystem، IPC سرور Named Pipe
├─ src/KillSwitch.Ipc             // قرارداد پیام‌ها (JSON) مشترک
├─ src/KillSwitch.App             // WPF (MVVM، CommunityToolkit.Mvvm)، Tray، بدون نیاز به Admin
├─ src/KillSwitch.Recovery        // CLI اضطراری: حذف همه فیلترهای Provider ما
├─ tests/KillSwitch.Core.Tests    // xUnit: ماشین حالت، پارسر کانفیگ، سیاست
├─ tests/KillSwitch.Wfp.IntegrationTests // نیاز به Admin؛ نصب/حذف واقعی فیلتر در VM
└─ scripts/ install.ps1, uninstall.ps1, verify-leaks.ps1
```

- DI با `Microsoft.Extensions.Hosting`؛ لاگ ساختاریافته با Serilog (فایل JSON + Event Log).
- **حداقل دسترسی**: فقط سرویس (LocalSystem یا حساب مجازی با `SeSecurityPrivilege` لازم نیست؛ WFP به Admin/BFE access نیاز دارد) فیلتر می‌سازد. GUI بدون elevation؛ Pipe با ACL: `SYSTEM` + `Administrators` کامل، `Interactive Users` فقط فرمان‌های Enable/Disable/Status (قابل تنظیم به Admin-only).
- **محافظت از فیلترها**: Security Descriptor روی Provider/Sublayer/Filterها ⇒ فقط SYSTEM و Administrators بتوانند حذف کنند. (Admin همیشه قادر به حذف است — محدودیت ذاتی.)
- سرویس: StartType=`Automatic`، Recovery = Restart (0s, 5s, 30s)، `ServiceSidType=Unrestricted`.

---

## ۶. محدودیت‌های شبکه ویندوز (صادقانه)

1. **فاصله قبل از BFE در بوت**: فیلترهای Persistent فقط بعد از شروع BFE بارگذاری می‌شوند. فیلترهای Boot-time پیش از آن توسط tcpip.sys اعمال می‌شوند و با شروع BFE جایگزین می‌شوند. این «زودترین ممکن» بدون درایور کرنل است.
2. **Admin همه‌کاره است**: کاربر/بدافزار با Admin می‌تواند فیلترها را حذف کند یا BFE را مختل کند. Kill Switch در برابر Admin متخاصم امن نیست.
3. **سایر درایورهای WFP / VPNهای دیگر**: callout driverها یا sublayerهای با Weight بالاتر می‌توانند رفتار را تغییر دهند. `CLEAR_ACTION_RIGHT` جلوی override نرم را می‌گیرد ولی Callout با Veto همچنان ممکن است. هم‌زمانی با VPN دیگر پشتیبانی نمی‌شود.
4. **ترافیک زیر لایه ALE**: پروتکل‌های لایه ۲ (ARP، LLDP) و درایورهای NDIS خام (مثل Npcap در حالت ارسال خام) از ALE عبور نمی‌کنند. برای پوشش، فیلتر در لایه‌های `OUTBOUND_IPPACKET` افزوده می‌شود؛ L2 خالص قابل فیلتر با WFP user-mode نیست (و اینترنت را هم نمی‌دهد).
5. **AppId بر اساس مسیر است**: اگر کسی `sing-box.exe` را با فایل دیگری جایگزین کند همان AppId را می‌گیرد. جبران: محدودیت شدید IP/Port/Interface + بررسی هش در هر بار ساخت Permit + ACL روی پوشه bin (پیشنهاد، با اجازه کاربر).
6. **endpoint مشترک CDN**: اگر سرور پشت Cloudflare است، IP مجاز Core یک IP CDN است؛ این Permit فقط برای پروسس Core است، پس سایر برنامه‌ها نمی‌توانند از آن استفاده کنند.
7. **Probe فعال** خودش ترافیک تولید می‌کند (فقط از طریق TUN).
8. **Captive portal** (هتل/فرودگاه) با Kill Switch فعال کار نمی‌کند — رفتار عمدی؛ کاربر باید موقتاً OFF کند.

---

## ۷. Race conditionها و نقاط ضعف شناسایی‌شده

| ریسک | راه‌حل |
|---|---|
| حذف/ساخت مجدد wintun با LUID جدید | Permit قدیم خودبه‌خود بی‌اثر؛ Permit جدید فقط پس از Probe ⇒ بازه بسته، نه باز. |
| v2rayN آداپتر را با همان نام ولی روی Core دیگر بالا بیاورد | Permit بر اساس LUID+Probe، نه نام. |
| تغییر Wi-Fi ⇒ Ethernet | LUID فیزیکی عوض می‌شود ⇒ P5 بی‌اثر تا بازسازی ⇒ Core موقتاً نمی‌تواند وصل شود (Fail-Closed). سرویس با `NotifyIpInterfaceChange` P5 را برای همه اینترفیس‌های فیزیکی Up بازسازی می‌کند. |
| callbackهای هم‌زمان IP Helper | همه به Channel actor هدایت می‌شوند. |
| کرش سرویس وسط تراکنش WFP | تراکنش WFP اتمیک است؛ Abort خودکار. |
| کرش سرویس | Dynamic session از بین می‌رود ⇒ فقط Blockها می‌مانند. |
| حذف سرویس بدون Disable | فیلترها می‌مانند (Fail-Closed). uninstall.ps1 از کاربر صریحاً می‌پرسد که آیا Kill Switch خاموش شود؛ Upgrade هرگز فیلتر حذف نمی‌کند. |
| GUI جعلی فرمان Disable بفرستد | ACL روی Pipe + بررسی SID کلاینت + (اختیاری) تأیید UAC برای Disable. |
| تزریق مسیر Core از کانفیگ | مسیر Core فقط از پوشه نصب v2rayN یا تنظیم دستی Admin پذیرفته می‌شود. |
| Probe مثبت کاذب (پاسخ از کش/پروکسی محلی) | URL با nonce و بررسی bind سوکت به IP TUN. |
| DNS بوت‌استرپ مسموم | فقط DoH با بررسی گواهی؛ نتیجه با کانفیگ مقایسه و لاگ می‌شود. |

---

## ۸. بازیابی اضطراری

1. `KillSwitch.Recovery.exe --purge` (Admin): حذف همه فیلترها/Sublayer/Provider با GUIDهای ما و تأیید.
2. اسکریپت `scripts\emergency-unblock.ps1` که فقط از `netsh wfp`/API برای همان GUIDها استفاده می‌کند.
3. ساخت میانبر «Emergency Unblock» در منوی Start.
4. Safe Mode: سرویس در Safe Mode اجرا نمی‌شود؛ Recovery قابل اجرا است.
5. آخرین راه: `netsh wfp show filters` برای بررسی دستی (فقط Provider ما).

---

## ۹. تطابق با بخش ۱۲ (ON/OFF)

- **ON**: DesiredState=On ⇒ INITIALIZING ⇒ Block ⇒ Monitor ⇒ PROTECTED/VPN_DISCONNECTED.
- **OFF**: DesiredState=Off ⇒ حذف تمام فیلترهای Provider ⇒ enumerate تأییدی ⇒ DISABLED. v2rayN لمس نمی‌شود.
- **بستن پنجره**: سیاست قابل تنظیم (`MinimizeToTray` پیش‌فرض / `ExitAndDisable`). `ExitAndDisable` فقط با انتخاب صریح کاربر در منوی Exit اجرا می‌شود؛ کرش یا kill شدن GUI هیچ اثری روی فیلترها ندارد.
- **اجرای مجدد**: وضعیت واقعی از enumerate فیلترها خوانده می‌شود. سرویس فقط در جهت «بستن» خودکار عمل می‌کند: بعد از OFF عمدی خودکار روشن نمی‌شود، و اگر Intent=Off ولی فیلترها موجود باشند **هیچ حذفی خودکار انجام نمی‌شود** (جدول حل تعارض در SECURITY-POLICY.md).

---

## ۱۰. طرح تست و راستی‌آزمایی (خلاصه)

برای هر ۱۲ سناریو: اجرا در VM ویندوز 10 و 11 با سه ابزار هم‌زمان:
- **Wireshark/pktmon** روی آداپتر فیزیکی: فیلتر `not (ip.dst == <server> && port == <port>) and not dhcp and not icmpv6.type in {133..137}` ⇒ باید **صفر** بسته خروجی باشد.
- **WFP net events**: `netsh wfp show netevents` ⇒ تلاش‌های مسدود با FilterId ما.
- **تست بیرونی**: `curl --interface <physical-ip> https://ifconfig.me` باید شکست بخورد؛ ipleak / dnsleaktest از طریق مرورگر.
- `scripts\verify-leaks.ps1` این بررسی‌ها را خودکار می‌کند و گزارش PASS/FAIL می‌دهد.

---

## ۱۱. برنامه پیاده‌سازی مرحله‌ای

| فاز | محتوا |
|---|---|
| 1 | Solution، `KillSwitch.Wfp` (Provider/Sublayer/Block/Permit/تراکنش/Purge) + `KillSwitch.Recovery` + تست یکپارچه |
| 2 | `KillSwitch.Network` (اینترفیس، Route، Notify، Probe) + `KillSwitch.V2rayN` (کشف و پارس) + تست واحد |
| 3 | ماشین حالت + سرویس + IPC + Persistence |
| 4 | WPF Dashboard + Tray + لاگ زنده |
| 5 | اسکریپت‌های نصب/حذف، verify-leaks، README، اجرای طرح تست |
