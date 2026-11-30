# فاز ۳ — ماشین حالت، سرویس ویندوز و IPC

## ۱. ساختار

```
src/KillSwitch.Engine/
  ProtectionEngine.cs     ماشین حالت (سریال‌شده با یک قفل)
  SystemObserver.cs       جمع‌آوری واقعیت‌ها: v2rayN، آداپترها، TUN، Route، Core، اتصال‌ها
  Dns/DohClient.cs        DoH با آدرس IP (بدون DNS متنی)
  Dns/EndpointResolver.cs تبدیل دامنه سرور به IP + کش ماندگار
  SecurityLog.cs          ژورنال امنیتی (حافظه + JSONL روزانه + ILogger)
  Settings.cs             تنظیمات سرویس در %ProgramData%
src/KillSwitch.Ipc/       قرارداد پیام‌ها و کلاینت Named Pipe (برای GUI)
src/KillSwitch.Service/   Windows Service: EngineHost، PipeServer، Program
tests/KillSwitch.Engine.Tests/
```

## ۲. حالت‌ها و Permitها در هر حالت

| حالت | Block پایه | Permit Core (IP/Port/App دقیق روی آداپتر فیزیکی) | دسترسی TUN | DNS بوت‌استرپ سرویس |
|---|---|---|---|---|
| DISABLED | ندارد (حذف و تأییدشده) | — | — | — |
| INITIALIZING | ✅ | در حال ساخت | ندارد | ✅ |
| VPN_DISCONNECTED | ✅ | ✅ (تا Core بتواند وصل شود) | **ندارد** | ✅ |
| RECONNECTING | ✅ | ✅ | **فقط سرویس** (برای Probe) | ✅ |
| PROTECTED | ✅ | ✅ | همه برنامه‌ها | ✅ |
| ERROR | ✅ | **همه Permitها حذف** | ندارد | ندارد |

### چرا «دسترسی TUN فقط برای سرویس»؟
برای الزام ۸ باید ترافیک واقعی از تونل رد شود، ولی تا تونل تأیید نشده نباید برنامه‌های دیگر از آن استفاده کنند. پس قبل از تأیید یک Permit با شرط `AppId = KillSwitch.Service.exe ∧ LocalInterface = TUN` ساخته می‌شود. چون DNS ویندوز در svchost اجرا می‌شود و در این مرحله مسدود است، Probe نام‌ها را با DoH از **داخل TUN** (سوکت bind‌شده به IP آداپتر TUN) resolve می‌کند.

## ۳. جریان ارزیابی (هر رخداد شبکه، خروج Core، یا تایمر)

1. اگر Block پایه ناقص باشد (دستکاری یا خطا) ⇒ دوباره نصب و رخداد Critical.
2. جمع‌آوری واقعیت‌ها.
3. به‌روزرسانی آداپترهای Uplink و Permit بوت‌استرپ DNS (قبل از resolve).
4. برای هر Core در حال اجرا: تأیید فایل اجرایی (مسیر، نبود reparse point، هش اختیاری) ⇐ resolve ⇐ تطبیق با اتصال‌های زنده ⇐ اعتبارسنجی هر endpoint.
5. ارزیابی بدون Probe: اگر `Down` (TUN نیست، TUN قطع است یا Core مرده) ⇒ VPN_DISCONNECTED بدون دسترسی TUN.
6. Probe با دسترسی «فقط سرویس». اگر قبلاً PROTECTED بوده و LUID تغییر نکرده، دسترسی همه حفظ می‌شود تا با هر بررسی دوره‌ای قطع و وصل نشود.
7. تأیید ⇒ PROTECTED و دسترسی همه. شکست ⇒ RECONNECTING و فقط سرویس.

Permit یکسان دوباره نصب نمی‌شود (مقایسه کلید فیلترها).

**نکته امنیتی:** اگر TUN حذف شود، Permit قبلی به LUIDی اشاره می‌کند که دیگر وجود ندارد و همان لحظه بی‌اثر می‌شود. Block به سرعت واکنش سرویس وابسته نیست. اگر Core بمیرد ولی آداپتر TUN بماند، ترافیک وارد TUN می‌شود ولی هیچ پروسسی آن را خارج نمی‌کند، پس نشتی رخ نمی‌دهد. بررسی دوره‌ای و رخداد خروج پروسس آن را به VPN_DISCONNECTED می‌برد.

تایمرها: PROTECTED هر ۳۰ ثانیه، RECONNECTING/VPN_DISCONNECTED هر ۵ ثانیه، ERROR هر ۱۰ ثانیه. رخدادهای شبکه با تأخیر ۴۰۰ میلی‌ثانیه تجمیع می‌شوند.

## ۴. شروع سرویس

دقیقاً مطابق جدول SECURITY-POLICY.md و `StartupPolicy`. هیچ مسیری در شروع سرویس فیلتری حذف نمی‌کند (تست برای هر ۶ ترکیب).

## ۵. OFF

ابتدا Intent=Off ذخیره می‌شود، سپس `DisableAll` اجرا می‌شود. DISABLED فقط با `Verified=true` نمایش داده می‌شود؛ در غیر این صورت ERROR با راهنمای Recovery. تست معماری تضمین می‌کند که در کل Engine فقط **یک** فراخوانی `DisableAll` وجود دارد و آن هم داخل `DisableAsync` است.

## ۶. خطا

هر استثنا در هر عملیات ⇒ `ClearDynamicPermits` (بسته‌تر) ⇒ ERROR ⇒ تلاش دوباره ۱۰ ثانیه بعد. Block پایه دست نمی‌خورد.

## ۷. IPC

- Named Pipe `V2rayNKillSwitch.Control`، پیام‌های JSON با پیشوند طول (حداکثر ۱ مگابایت).
- ACL: `NETWORK` ممنوع (دسترسی از راه دور)، SYSTEM و Administrators کامل، Interactive Users خواندن و نوشتن.
- هویت کلاینت برای هر درخواست با `RunAsClient` خوانده می‌شود و همراه هر ON/OFF ثبت می‌شود.
- با `RequireAdminForDisable=true` فقط Administrator می‌تواند OFF کند.
- فرمان‌ها: `GetStatus` (با رخدادهای جدید از یک شماره ترتیبی به بعد)، `Enable`، `Disable`.

## ۸. توقف سرویس

`StopAsync` فقط Session Dynamic را می‌بندد. Persistent Blockها می‌مانند و رخداد آن ثبت می‌شود.

## ۹. تست‌ها (۴۸ تست جدید)

| دسته | سناریو |
|---|---|
| شروع | هر ۶ ترکیب Intent × فیلتر؛ هیچ‌کدام حذف نمی‌کند |
| الزام ۸ | Probe با دسترسی فقط سرویس اجرا می‌شود؛ Probe ناموفق هرگز دسترسی همه نمی‌دهد؛ TUN و Core سالم ولی Route اشتباه ⇐ محافظت‌شده نیست |
| قطع VPN | حذف TUN، کرش Core، اتصال مجدد با تأیید دوباره |
| تغییر شبکه | Wi-Fi ⇐ Ethernet، Permit Core به LUID جدید منتقل می‌شود |
| شکست WFP | ERROR، حذف Permitها، Block باقی، بدون DisableAll |
| دستکاری | Block پایه پاک‌شده ⇐ ترمیم |
| DNS | دامنه حل‌نشده ⇐ بدون Permit؛ کش، TTL، کش قدیمی، ماندگاری بعد از ریبوت |
| OFF | ترتیب ذخیره Intent؛ حذف ناموفق ⇐ ERROR؛ بعد از OFF رخدادها کاری نمی‌کنند |
| هم‌زمانی | ۲۰ ارزیابی هم‌زمان + OFF ⇐ سریال و نتیجه درست |
| IPC | رفت‌وبرگشت، طول نامعتبر، پیام ناقص |

## ۱۰. هنوز انجام نشده / محدودیت‌ها

| مورد | وضعیت |
|---|---|
| اجرای واقعی سرویس روی ماشین | **انجام نشده.** نصب سرویس در فاز ۵ (اسکریپت نصب، Recovery Actions در SCM). |
| ثبت «تلاش‌های اتصال مستقیم مسدودشده» | نیاز به `FwpmNetEventSubscribe`؛ برنامه‌ریزی برای فاز ۴. |
| تغییر تنظیمات | فعلاً با ویرایش `settings.json` و Restart سرویس؛ GUI در فاز ۴. |
| «فعال شدن خودکار با شروع v2rayN» | فاز ۴، و فقط وقتی Intent=Off **صریح** نیست (OFF عمدی هرگز خودکار لغو نمی‌شود). |
| حالت ERROR به‌خاطر Intent=Off با فیلتر باقی‌مانده | عمداً Permit نمی‌سازد، یعنی اینترنت کاملاً قطع است تا کاربر تصمیم بگیرد. |
