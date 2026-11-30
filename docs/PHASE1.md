# فاز ۱ — هسته WFP، Recovery و تست‌ها

این سند الزامات تکمیلی ۱ تا ۸ را به طراحی قطعی تبدیل می‌کند. طراحی کلی در [DESIGN.md](DESIGN.md) است. سیاست Fail-Closed، جدول رفتار در خرابی‌ها و طرح تست به‌روزشده در [SECURITY-POLICY.md](SECURITY-POLICY.md) است و بر این سند مقدم است.

---

## ۱. هویت اختصاصی WFP (الزام ۱)

| شیء | GUID | Flag |
|---|---|---|
| Provider | `6B1E3C51-9C1F-4E43-9A4D-2F1C7E5A0B01` | `FWPM_PROVIDER_FLAG_PERSISTENT` |
| Sublayer | `6B1E3C51-9C1F-4E43-9A4D-2F1C7E5A0B02` | `FWPM_SUBLAYER_FLAG_PERSISTENT`، Weight=`0xFFFF` |

- **همه** فیلترها با `providerKey = Provider` و `subLayerKey = Sublayer` ساخته می‌شوند.
- **کلید هر فیلتر قطعی است**: `GUID = SHA-256(Provider ‖ name)` (نسخه ۵ مانند). پس می‌شود بعد از هر عملیات دقیقاً بررسی کرد که کدام فیلترها وجود دارند.
- **قاعده حذف**: فقط فیلتری حذف می‌شود که `providerKey == Provider` **یا** `subLayerKey == Sublayer` باشد. هیچ کدی در پروژه با فیلتر بدون این دو شرط کار نمی‌کند. فایروال ویندوز (`netsh advfirewall`) هیچ‌جا صدا زده نمی‌شود.

## ۲. ON و OFF اتمیک و قابل تأیید (الزام ۲)

### ON (`EnableBaseline`)
1. Session **غیر-Dynamic** باز می‌شود.
2. `FwpmTransactionBegin0`
3. اطمینان از وجود Provider و Sublayer
4. حذف فیلترهای Persistent/Boot-time قبلی خودمان (در همان تراکنش)
5. افزودن کل Baseline
6. `FwpmTransactionCommit0` — هر خطا ⇒ `Abort` ⇒ سیستم دقیقاً به حالت قبل برمی‌گردد.
7. **تأیید**: enumerate ⇒ همه کلیدهای مورد انتظار Persistent باید موجود باشند؛ در غیر این صورت `VerificationFailedException`.

### OFF (`DisableAll`)
1. بستن Session Dynamic (Permitها حذف می‌شوند).
2. تراکنش: enumerate فیلترهای متعلق به ما ⇒ حذف تک‌تک ⇒ Commit.
3. تراکنش دوم (غیرحیاتی): حذف Sublayer و Provider.
4. **تأیید**: enumerate دوباره ⇒ باید **صفر** فیلتر متعلق به ما بماند.
5. فقط اگر مرحله ۴ موفق بود نتیجه `Verified=true` برمی‌گردد. لایه‌های بالاتر (سرویس/GUI) فقط با این نتیجه DISABLED نمایش می‌دهند؛ در غیر این صورت ERROR.

## ۳. تفاوت قطعی OFF عمدی و Crash (الزام ۳)

| رخداد | Persistent Blockها | Dynamic Permitها | Intent |
|---|---|---|---|
| OFF عمدی کاربر | حذف + تأیید | حذف | `Off` (ذخیره قبل از حذف) |
| Crash سرویس | **باقی می‌مانند** | خودکار توسط BFE حذف | بدون تغییر (`On`) |
| Stop عادی سرویس (SCM/Shutdown) | **باقی می‌مانند** | حذف | بدون تغییر |
| ریبوت | Boot-time ← سپس Persistent | وجود ندارد تا سرویس بالا بیاید | بدون تغییر |
| Recovery اضطراری | حذف + تأیید | حذف | `Off` |

تنها مسیر کد که `FwpmFilterDeleteById0` را روی فیلتر Persistent صدا می‌زند `DisableAll` / `Purge` است. `Dispose` شیء فایروال **فقط** Session Dynamic را می‌بندد. نتیجه: Crash ⇒ Fail-Closed.

فایل Intent: `%ProgramData%\V2rayNKillSwitch\intent.json` (`DesiredProtection`, `ChangedAtUtc`, `ChangedBy`, `Reason`)، با ACL: SYSTEM و Administrators کامل، Users فقط خواندن. نوشتن به‌صورت اتمیک (temp + replace).

## ۴. مجوز Core و جلوگیری از سوءاستفاده (الزام ۴)

هر Permit Core در لایه `ALE_AUTH_CONNECT_V4/V6` با **تمام** شرط‌های زیر (AND):

| شرط WFP | مقدار |
|---|---|
| `FWPM_CONDITION_ALE_APP_ID` | AppId از `FwpmGetAppIdFromFileName0` روی مسیر تأییدشده |
| `FWPM_CONDITION_IP_REMOTE_ADDRESS` | یک IP مشخص (هیچ‌وقت subnet) |
| `FWPM_CONDITION_IP_REMOTE_PORT` | پورت مشخص |
| `FWPM_CONDITION_IP_PROTOCOL` | TCP=6 یا UDP=17 |
| `FWPM_CONDITION_IP_LOCAL_INTERFACE` | LUID یک آداپتر فیزیکی |

### هویت پردازش
WFP نمی‌تواند بر اساس PID فیلتر کند؛ AppId را خود کرنل از image پروسس می‌سازد (جعل‌شدنی توسط پروسس دیگر نیست). کنترل‌های User-mode قبل از ساخت Permit (`ExecutableVerifier`):
- مسیر مطلق، محلی (نه UNC)، موجود.
- نه خود فایل و نه هیچ پوشه والد Reparse point (symlink/junction) نباشد.
- SHA-256 فایل محاسبه و با هش Pin‌شده مقایسه می‌شود؛ عدم تطابق ⇒ هیچ Permitی ساخته نمی‌شود (Fail-Closed) و رخداد Critical.
- فاز ۲: بررسی PID زنده و اتصال‌های واقعی آن با `GetExtendedTcpTable`.

### بردارهای سوءاستفاده و پاسخ

| بردار | پاسخ |
|---|---|
| Outbound `direct`/`freedom` در کانفیگ Core (مثلاً routing مستقیم سایت‌های داخلی) | فقط IP/Port سرور مجاز است ⇒ مسدود. (عمدی: Split-tunnel مستقیم با Kill Switch فعال کار نمی‌کند — در README.) |
| برنامه‌ها به inbound محلی Core (socks/http روی loopback) وصل شوند | مجاز است، ولی Core آن را فقط از طریق تونل به سرور می‌فرستد؛ ترافیک مستقیم ایجاد نمی‌شود. |
| Core به IP دیگری همان پورت | Permit بر اساس IP دقیق است. |
| endpoint با IP نامعتبر (`0.0.0.0`، `::`، multicast، broadcast، loopback) | `PolicyValidationException` |
| endpoint خصوصی (RFC1918/ULA) | پیش‌فرض رد؛ فقط با `AllowPrivateEndpoints=true`. |
| تعداد زیاد endpoint (پهن کردن سیاست) | سقف `MaxCoreEndpoints=32`. |
| LUID TUN برابر با LUID فیزیکی | رد. |
| جایگزینی فایل Core بعد از بررسی (TOCTOU) | محدودیت ذاتی AppId؛ جبران: هش در هر بازسازی Permit، IP/Port/Interface محدود، ACL پوشه (فاز ۵، با اجازه کاربر). |
| پروسس دیگر خود را `xray.exe` بنامد در مسیر دیگر | AppId شامل مسیر کامل دستگاه است ⇒ تطابق ندارد. |

## ۵. Recovery اضطراری (الزام ۵)

ابزار `KillSwitch.Recovery.exe` (نیاز به Admin):

```
KillSwitch.Recovery status          نمایش Provider، Sublayer و فیلترهای ما
KillSwitch.Recovery purge [--yes]   حذف کامل و تأییدشده
```

ترتیب `purge`:
1. نوشتن Intent=`Off` با Reason=`EmergencyRecovery` (تا سرویس پس از شروع مجدد دوباره فعال نکند).
2. توقف سرویس `V2rayNKillSwitch` (اگر نصب است) با `sc.exe stop`.
3. حذف فیلترهای ما ⇒ Sublayer ⇒ Provider.
4. enumerate تأییدی؛ کد خروج `0` فقط در صورت صفر بودن.

تضمین‌ها: فقط اشیاء با GUIDهای بخش ۱ لمس می‌شوند. هیچ تغییری در Windows Defender Firewall، قوانین `advfirewall` یا فیلترهای سایر نرم‌افزارها انجام نمی‌شود. مستندات کاربری: [RECOVERY.md](RECOVERY.md).

## ۶. Boot-time، BFE و WFP روی ویندوز 10/11 (الزام ۶)

### آنچه از مستندات Microsoft قطعی است
- **فیلتر Persistent** در Store سرویس BFE ذخیره و **وقتی BFE شروع شود** اعمال می‌شود. وابسته به سرویس ما نیست.
- **فیلتر Boot-time** (`FWPM_FILTER_FLAG_BOOTTIME`) از زمان راه‌اندازی tcpip.sys تا شروع BFE اعمال می‌شود؛ با شروع BFE کنار می‌رود و سیاست Persistent/Dynamic جای آن را می‌گیرد. Boot-time و Persistent هم‌زمان روی یک فیلتر ممکن نیست ⇒ هر فیلتر Baseline **دو نسخه** دارد.
- فیلتر Boot-time در Session Dynamic قابل افزودن نیست.
- BFE سرویس **Automatic** است و در گروه‌های اولیه SCM بالا می‌آید؛ اما tcpip.sys (درایور بوت) قبل از آن لود می‌شود ⇒ Boot-time همان پوشش این فاصله است.

### نتیجه طراحی
- حفاظت بعد از ریبوت **به سرویس ما وابسته نیست**. سرویس فقط Permitها (TUN/Core) را اضافه می‌کند. تا آن موقع همه‌چیز بسته است (Fail-Closed).
- شروع خودکار سرویس فقط «دسترسی» را برمی‌گرداند، نه «حفاظت» را.

### محدودیت‌ها و مواردی که **باید روی VM اندازه‌گیری شوند** (هنوز تأیید نشده)
| مورد | روش بررسی |
|---|---|
| آیا Boot-time filterهای ما بعد از ریبوت در enumerate دیده می‌شوند و در کدام لایه‌ها پذیرفته می‌شوند | `KillSwitch.Recovery status` بعد از ریبوت؛ اگر افزودن Boot-time در لایه‌ای رد شود کد آن را Warning ثبت می‌کند و Persistent همچنان نصب می‌شود. |
| رفتار وقتی BFE شروع نشود (Disabled/خراب) | تنظیم BFE به Disabled در VM و `pktmon` از بوت ⇒ انتظار: Boot-time همچنان مسدود می‌کند. |
| فاصله بین شروع BFE و اعمال Persistent | `pktmon start --etw -p 0 --trace` با `--boot`/ ETW boot trace و جستجوی بسته‌های خروجی غیر DHCP. |
| Fast Startup (Hybrid shutdown) | خاموش/روشن با Fast Startup فعال و تکرار تست. |
| آپدیت ویندوز / In-place upgrade | بعد از آپدیت فیچر، status. |
| تفاوت Win10 22H2 و Win11 23H2/24H2 | تکرار کل ماتریس روی هر دو. |
| درایورهایی که قبل از tcpip شبکه دارند (NDIS خام، کارت‌های مدیریت مثل Intel AMT/vPro) | خارج از دسترس WFP — محدودیت ذاتی. |

## ۷. ساختار پروژه فاز ۱

```
KillSwitch.sln
src/KillSwitch.Core/
  KillSwitchIds.cs            GUIDها و نام‌ها
  Intent/ProtectionIntent.cs  مدل
  Intent/IntentStore.cs       ذخیره اتمیک + ACL
src/KillSwitch.Wfp/
  Interop/NativeMethods.cs    P/Invoke fwpuclnt.dll
  Interop/NativeStructs.cs    ساختارهای FWPM_* (x64)
  Interop/WfpConstants.cs     Layer/Condition GUIDها و ثابت‌ها
  Interop/NativeAllocator.cs  مدیریت حافظه unmanaged
  Model/FilterSpec.cs         توصیف خالص فیلتر و شرط‌ها
  Model/DynamicPolicy.cs      ورودی Permitها
  Model/VerifiedExecutable.cs
  Engine/IWfpEngine.cs        انتزاع برای تست
  Engine/WfpNativeEngine.cs   پیاده‌سازی واقعی
  Engine/WfpException.cs
  Policy/PolicyPlanner.cs     ساخت فیلترها + اعتبارسنجی ضد سوءاستفاده
  Policy/ExecutableVerifier.cs
  KillSwitchFirewall.cs       API سطح بالا: EnableBaseline / ApplyDynamicPermits / DisableAll / GetStatus
  FirewallPurger.cs           حذف تأییدشده (مشترک بین OFF و Recovery)
src/KillSwitch.Recovery/      CLI اضطراری
tests/KillSwitch.Wfp.Tests/   واحد (Planner، Fake engine، اندازه ساختارها) + یکپارچه شرطی
```

APIهای WFP استفاده‌شده:
`FwpmEngineOpen0`، `FwpmEngineClose0`، `FwpmTransactionBegin0/Commit0/Abort0`، `FwpmProviderAdd0`، `FwpmProviderDeleteByKey0`، `FwpmSubLayerAdd0`، `FwpmSubLayerDeleteByKey0`، `FwpmFilterAdd0`، `FwpmFilterDeleteById0`، `FwpmFilterCreateEnumHandle0`، `FwpmFilterEnum0`، `FwpmFilterDestroyEnumHandle0`، `FwpmGetAppIdFromFileName0`، `FwpmFreeMemory0`.

## ۸. طرح تست (الزام ۷ و ۸)

### خودکار (بدون Admin، روی هر ماشین)
| تست | چه چیزی را ثابت می‌کند |
|---|---|
| Baseline شامل Block همه ۴ لایه با `CLEAR_ACTION_RIGHT` و Persistent | پوشش IPv4/IPv6 ورودی/خروجی |
| هر Permit حداقل یک شرط دارد؛ هیچ Permit بدون شرط | عدم وجود استثنای آزاد |
| Permit Core همه ۵ شرط را دارد | الزام ۴ |
| رد endpointهای نامعتبر/خصوصی/پورت صفر/LUID تکراری | ضد سوءاستفاده |
| Crash شبیه‌سازی‌شده (Dispose بدون OFF) ⇒ Blockها می‌مانند | الزام ۳ |
| OFF ⇒ صفر فیلتر و `Verified=true` | الزام ۲ |
| شکست WFP در وسط تراکنش ⇒ Abort و بدون تغییر | شکست عملیات WFP |
| شکست تأیید حذف ⇒ `Verified=false` (نه DISABLED) | الزام ۲ |
| اندازه ساختارهای Interop (`FWPM_FILTER0`=200 و...) | جلوگیری از خرابی حافظه |

### یکپارچه (Admin + `KILLSWITCH_WFP_IT=1`)
با Provider/Sublayer تستی جدا و فیلترهایی که فقط `192.0.2.1` (TEST-NET-1) را می‌بندند ⇒ اینترنت ماشین قطع نمی‌شود. چرخه کامل Add ⇒ Enumerate ⇒ Delete ⇒ Verify.

### دستی روی VM (فازهای بعدی، با `verify-leaks.ps1`)
Crash سرویس (`taskkill /f`)، قطع ناگهانی VPN (kill Core)، حذف TUN (`Disable-NetAdapter`)، Wi-Fi⇄Ethernet، ریبوت، OFF عمدی، شکست WFP (توقف BFE). در هر مورد: `pktmon` روی آداپتر فیزیکی ⇒ صفر بسته خروجی غیر از endpoint Core و DHCP/NDP.

**الزام ۸**: در فاز ۳، PROTECTED فقط پس از Probe موفق HTTP از طریق سوکت bind‌شده به IP آداپتر TUN اعلام می‌شود. وجود TUN یا زنده بودن Core به‌تنهایی فقط حالت `RECONNECTING` می‌دهد.

## ۹. موارد ناسازگار با سیاست Fail-Closed — اصلاح‌شده

| # | مشکل | اصلاح انجام‌شده |
|---|---|---|
| C1 | نبود فایل Intent ⇒ `Off` | `DesiredProtection.Unknown`؛ فایل خراب هم `Unknown`. `StartupPolicy.Decide` جدول حل تعارض را پیاده می‌کند و enum آن **هیچ** گزینه حذفی ندارد. |
| C2 | Recovery وابسته به DLLها و Runtime | Single-file + Self-contained (`artifacts\recovery\KillSwitch.Recovery.exe`، حدود ۶۵MB). |
| C3 | بدون راهنمای BFE/ریبوت | پیام‌های مشخص برای بدون Admin (۵)، BFE متوقف (۳)، فیلتر باقی‌مانده (۲) و موفقیت (۰). |
| C4 | تست Purge بی‌اثر | Fake شامل فیلترهای Windows Firewall/آنتی‌ویروس/VPN دیگر (T9)؛ تابع خالص `WfpIdentity.IsOwned` و تست آن (T10). |
| C5 | تست یکپارچه «Passed» کاذب | `WfpIntegrationFact` ⇒ Skipped. تست‌های I2 (کشتن واقعی پروسس با `CrashHelper`) و I3 (Provider خارجی) اضافه شد. |
| C6 | ضمانت مسیر حذف | تست‌های معماری T11 روی سورس، به‌اضافه تستی که خالی نبودن اسکن را بررسی می‌کند. |
| C7 (جدید) | `EnableBaseline` فیلترهای Persistent را حذف و دوباره اضافه می‌کرد (اتمیک، ولی حذف خارج از مسیر Purge بود) | ON اکنون **فقط افزودنی** است: فقط فیلترهای غایب اضافه می‌شوند. تنها مسیر حذف Persistent، `FirewallPurger` است. |

نتیجه: ۹۰ تست موفق، ۳ تست یکپارچه Skipped (نیاز به Admin).

## ۱۰. وضعیت

کد فاز ۱ نوشته و تست‌های واحد اجرا می‌شوند. **هیچ فیلتر واقعی روی این ماشین نصب نشده** و تست یکپارچه/دستی هنوز اجرا نشده است؛ بنابراین هیچ ادعای امنیتی هنوز معتبر نیست.
