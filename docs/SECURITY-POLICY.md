# سیاست امنیتی قطعی — Fail-Closed اجباری

> وضعیت: **تأییدشده** (موارد C1 تا C7 در PHASE1.md بخش ۹ اصلاح شدند). این سند بر هر چیز متناقض در DESIGN.md و PHASE1.md مقدم است.

## ۱. اصل

افشای IP واقعی بدتر از قطع اینترنت است. هر خرابی (GUI، سرویس، VPN، BFE، فایل تنظیمات) باید به **بسته ماندن** ختم شود. تنها دو مسیر برای برگرداندن اینترنت مستقیم وجود دارد و هر دو **دستی و صریح** هستند:

1. فرمان OFF کاربر از GUI که سرویس آن را احراز هویت کرده باشد.
2. اجرای دستی `KillSwitch.Recovery.exe purge` توسط کاربر با دسترسی Admin.

هیچ کد دیگری (سرویس، GUI، Installer در حالت Upgrade، Timer، Watchdog) اجازه حذف فیلتر Persistent را ندارد.

## ۲. معماری اجرایی (Enforcement)

| لایه | طول عمر | چه کسی آن را حذف می‌کند |
|---|---|---|
| Block پایه (۴ لایه ALE، `CLEAR_ACTION_RIGHT`) + loopback/DHCP/NDP | **Persistent** در BFE | فقط OFF دستی یا Recovery |
| نسخه Boot-time همان Baseline | **Boot-time** | فقط OFF دستی یا Recovery |
| Permit TUN / Core / Resolver | **Dynamic** (Session سرویس) | خودکار با مرگ سرویس (یعنی بسته‌تر شدن، نه بازتر) |

- هیچ Block در Session Dynamic قرار نمی‌گیرد.
- طول عمر GUI هیچ ارتباطی با طول عمر فیلترها ندارد. GUI هیچ Handle به WFP ندارد و فقط از طریق Named Pipe با سرویس حرف می‌زند.
- **پیامد صریح:** اگر سرویس کرش کند، Permit تونل هم از بین می‌رود؛ پس حتی ترافیک VPN هم قطع می‌شود تا سرویس دوباره بالا بیاید (SCM آن را Restart می‌کند). این رفتار عمدی و مطابق اولویت شماست.

## ۳. رفتار در هر حالت خرابی

| رخداد | Blockهای Persistent | Permitها | اینترنت مستقیم | اینترنت از VPN | نمایش |
|---|---|---|---|---|---|
| GUI کرش می‌کند | باقی | باقی (سرویس زنده است) | ❌ | ✅ | — (GUI بسته) |
| GUI عادی بسته می‌شود (Minimize to tray یا Exit) | باقی | باقی | ❌ | ✅ | — |
| کاربر صریحاً «Exit and disable» را انتخاب می‌کند | حذف + تأیید | حذف | ✅ | ✅ | DISABLED پس از تأیید |
| سرویس کرش یا `taskkill /f` | **باقی** | خودکار حذف | ❌ | ❌ تا Restart سرویس | — |
| سرویس Stop می‌شود (SCM، Shutdown، Upgrade) | **باقی** | حذف | ❌ | ❌ | — |
| آداپتر TUN حذف یا قطع شد / Core مرد / Probe شکست خورد | باقی | Permit تونل حذف | ❌ | ❌ | VPN_DISCONNECTED → RECONNECTING |
| شبکه فیزیکی عوض شد (Wi-Fi ⇄ Ethernet) | باقی | Permit Core تا بازسازی بی‌اثر | ❌ | ❌ تا اعتبارسنجی مجدد | RECONNECTING |
| شکست عملیات WFP هنگام به‌روزرسانی Permitها | باقی | **همه حذف** | ❌ | ❌ | ERROR |
| شکست عملیات WFP هنگام ON | تراکنش Rollback (وضعیت قبلی حفظ) | — | مثل قبل | — | ERROR |
| شکست تأیید حذف هنگام OFF | هرچه مانده باقی | حذف | ❌ (احتمالاً) | — | ERROR + راهنمای Recovery |
| ریبوت با Kill Switch روشن | Boot-time ← سپس Persistent | تا شروع سرویس وجود ندارد | ❌ | پس از اعتبارسنجی تونل | INITIALIZING → … |
| BFE شروع نمی‌شود | Boot-time همچنان اعمال می‌شود (**باید روی VM تأیید شود**) | — | ❌ | ❌ | — |
| فایل Intent حذف یا خراب شده، ولی فیلترهای ما وجود دارند | **باقی** | سرویس Permitها را طبق تنظیمات می‌سازد | ❌ | ✅ | PROTECTED (هشدار: Intent نامعتبر) |
| اجرای مجدد برنامه | وضعیت موجود از enumerate فیلترها تشخیص داده می‌شود | — | بدون تغییر | — | وضعیت واقعی + امکان OFF دستی |

### قاعده حل تعارض در شروع سرویس
| Intent | فیلترهای ما موجودند؟ | اقدام سرویس |
|---|---|---|
| On | بله | حفظ؛ ساخت Permit پس از اعتبارسنجی |
| On | نه | نصب Baseline (ON) |
| Off | نه | هیچ |
| Off | **بله** | **هیچ حذفی انجام نمی‌شود.** حفظ Blockها، حالت ERROR با پیام «فیلترهای بی‌صاحب پیدا شد؛ برای خاموش کردن، OFF را بزنید یا Recovery را اجرا کنید.» |
| نامعتبر/ناموجود | بله | مثل ردیف On (Fail-Closed) + هشدار |
| نامعتبر/ناموجود | نه | هیچ |

یعنی سرویس **فقط در یک جهت** خودکار عمل می‌کند: بستن. باز کردن همیشه دستی است.

## ۴. OFF دستی

1. GUI فرمان `Disable` را با شناسه کاربر روی Pipe می‌فرستد. سرویس SID کلاینت را بررسی می‌کند.
2. Intent=`Off` ذخیره می‌شود.
3. Session Dynamic بسته می‌شود.
4. یک تراکنش همه فیلترهای ما (Provider یا Sublayer ما) را حذف می‌کند.
5. Enumerate دوباره: اگر صفر بود ⇒ `DISABLED`. اگر نه ⇒ `ERROR` و نمایش دستور Recovery.

## ۵. Recovery مستقل

| الزام | طراحی |
|---|---|
| فقط با اجرای دستی | هیچ Task، سرویس یا Shortcut خودکاری آن را اجرا نمی‌کند. `purge` بدون `--yes` تأیید `YES` تایپی می‌خواهد. |
| مستقل از GUI و سرویس | فایل اجرایی جدا، منتشرشده به‌صورت **Single-file و Self-contained** (بدون نیاز به .NET نصب‌شده یا DLLهای برنامه). مستقیماً با `fwpuclnt.dll` ویندوز کار می‌کند. |
| فقط فیلترهای ما | حذف فقط اگر `providerKey` یا `subLayerKey` برابر GUIDهای ما باشد. به `advfirewall` و فیلترهای دیگر دست نمی‌زند. |
| گزارش موفقیت | کد خروج + خلاصه: `0` کامل، `2` فیلتر باقی ماند (با فهرست)، `3` خطای WFP، `5` بدون Admin. |
| راهنمای Admin و ریبوت | بدون Admin: پیام «با Run as administrator اجرا کنید». خطای WFP به‌خاطر BFE: پیام «سرویس Base Filtering Engine در حال اجرا نیست؛ `Start-Service BFE` یا ریبوت به Safe Mode with Networking». فیلتر باقی‌مانده: پیام «ریبوت کنید و دوباره purge را اجرا کنید». |

## ۶. طرح تست سیاست Fail-Closed

### خودکار (Fake BFE، بدون Admin)
| # | سناریو | انتظار |
|---|---|---|
| T1 | Crash سرویس (بستن Session Dynamic بدون OFF) | Persistent و Boot-time دست‌نخورده؛ Dynamic صفر |
| T2 | Stop/Dispose سرویس | همان T1 |
| T3 | قطع VPN (`ClearDynamicPermits`) | Baseline کامل؛ Dynamic صفر |
| T4 | شکست WFP هنگام به‌روزرسانی Permitها | همه Permitها حذف؛ Baseline کامل |
| T5 | شکست WFP هنگام ON | Rollback کامل به وضعیت قبلی |
| T6 | شکست WFP هنگام ON دوباره (وقتی Baseline موجود است) | Baseline قبلی حفظ شود، نه حذف |
| T7 | OFF دستی | صفر فیلتر، `Verified=true` |
| T8 | OFF با حذف ناموفق | `Verified=false`، فیلترهای باقی گزارش شوند |
| T9 | **جدید:** Purge در حضور فیلترهای «خارجی» (Provider/Sublayer دیگر) | فیلترهای خارجی دست‌نخورده |
| T10 | **جدید:** تابع خالص تشخیص مالکیت (`IsOwned`) با ترکیب‌های Provider/Sublayer/null | فقط ترکیب‌های ما true |
| T11 | **جدید:** هیچ مسیر کدی جز `DisableAll` و `FirewallPurger` فیلتر Persistent حذف نمی‌کند | تست معماری (بررسی فراخوانی‌های `DeleteFilter`) |
| T12 | **جدید (فاز ۳):** جدول «قاعده حل تعارض» بخش ۳، همه ۶ ردیف | هیچ ردیفی به حذف ختم نشود |

### یکپارچه (Admin، Provider تستی، فقط `192.0.2.1`)
| # | سناریو |
|---|---|
| I1 | Persistent + Dynamic ⇒ بستن Session Dynamic ⇒ Persistent باقی |
| I2 | **جدید:** کشتن واقعی یک پروسس کمکی (`taskkill /f`) که Session Dynamic داشته ⇒ Persistent باقی |
| I3 | **جدید:** Purge در حضور یک فیلتر با Provider دیگر ⇒ آن فیلتر باقی |
| I4 | Recovery `purge` ⇒ کد ۰ و صفر فیلتر |

### دستی روی VM (Win10 22H2 و Win11)
با `pktmon` روی آداپتر فیزیکی؛ معیار قبولی در همه موارد: **صفر بسته خروجی** جز endpoint Core و DHCP/NDP، و شکست `curl https://ifconfig.me` از مسیر فیزیکی.

| # | سناریو |
|---|---|
| M1 | بستن GUI با Task Manager |
| M2 | `taskkill /f` روی سرویس، و جلوگیری از Restart (Recovery Actions غیرفعال) |
| M3 | `sc stop` سرویس |
| M4 | کشتن Core / حذف TUN با `Disable-NetAdapter` |
| M5 | Wi-Fi ⇄ Ethernet |
| M6 | ریبوت و ثبت بسته‌ها از ابتدای بوت (`pktmon` boot trace) |
| M7 | ریبوت با سرویس Disabled ⇒ همچنان بسته |
| M8 | BFE Disabled ⇒ رفتار Boot-time |
| M9 | حذف فایل `intent.json` و Restart سرویس ⇒ همچنان بسته |
| M10 | OFF دستی ⇒ اینترنت برمی‌گردد و `status` صفر فیلتر |
| M11 | Recovery بدون GUI و با سرویس حذف‌شده و بدون .NET نصب‌شده |
