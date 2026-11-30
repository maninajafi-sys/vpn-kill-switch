# V2rayN Kill Switch

Kill Switch سیستمی و **Fail-Closed** برای v2rayN روی Windows 10/11، مبتنی بر Windows Filtering Platform (WFP).

وقتی روشن است، هیچ برنامه، سرویس یا پروسس ویندوزی نمی‌تواند از آداپتر فیزیکی مستقیماً به اینترنت وصل شود. فقط هسته VPN (Xray یا sing-box) آن هم فقط به IP، پورت و پروتکل دقیق سرور خودش اجازه دارد. بقیه ترافیک فقط از تونل TUN عبور می‌کند، و آن هم بعد از اینکه عبور واقعی ترافیک از تونل تأیید شده باشد.

> ⚠️ **وضعیت:** کد کامل و تست‌های خودکار موفق‌اند، اما طرح تست روی ویندوز واقعی ([docs/TESTPLAN.md](docs/TESTPLAN.md)) هنوز اجرا نشده است. تا آن موقع این برنامه را «امن» فرض نکنید.

## اصول

- **Blockها Persistent هستند.** بعد از کرش GUI، کرش سرویس، Stop سرویس و ریبوت باقی می‌مانند.
- **Permitها Dynamic هستند.** با مرگ سرویس خودکار حذف می‌شوند، یعنی بسته‌تر می‌شود، نه بازتر.
- **اینترنت مستقیم فقط با دو کار دستی برمی‌گردد:** OFF در داشبورد، یا اجرای `KillSwitch.Recovery.exe purge`.
- **فقط اشیاء WFP خود برنامه** (Provider `6B1E3C51-9C1F-4E43-9A4D-2F1C7E5A0B01`) لمس می‌شوند؛ فایروال ویندوز و نرم‌افزارهای دیگر هرگز.
- **کانفیگ v2rayN فقط خوانده می‌شود** و هرگز تغییر نمی‌کند.

جزئیات: [SECURITY-POLICY.md](docs/SECURITY-POLICY.md) · [DESIGN.md](docs/DESIGN.md)

## اجزا

| فایل | نقش |
|---|---|
| `KillSwitch.Service.exe` | سرویس ویندوز (LocalSystem): ماشین حالت، WFP، تشخیص VPN/TUN، IPC |
| `KillSwitch.App.exe` | داشبورد WPF و Tray (بدون نیاز به Admin) |
| `KillSwitch.Recovery.exe` | ابزار اضطراری مستقل (بدون نیاز به سرویس، GUI یا .NET) |
| `install.ps1` / `uninstall.ps1` | نصب و حذف |
| `emergency-unblock.ps1` | میان‌بر Recovery |
| `verify-leaks.ps1` | بررسی خودکار نبود مسیر مستقیم |

## ساخت

پیش‌نیاز: .NET SDK 8 یا جدیدتر.

```powershell
dotnet test
```

```powershell
.\scripts\publish.ps1
```

خروجی: `artifacts\publish` (self-contained؛ روی ماشین مقصد .NET لازم نیست).

## نصب

در PowerShell با دسترسی Administrator، داخل پوشه `artifacts\publish`:

```powershell
.\install.ps1
```

- در `C:\Program Files\V2rayN Kill Switch` نصب می‌شود. سرویس `V2rayNKillSwitch` با شروع خودکار، وابسته به BFE و Restart خودکار هنگام خطا ثبت می‌شود.
- میان‌برها در منوی Start: **V2rayN Kill Switch** و **Emergency Recovery**.
- Kill Switch خودکار روشن **نمی‌شود**. داشبورد را باز کنید و سوئیچ را روشن کنید.

## استفاده

1. v2rayN را در حالت TUN اجرا کنید.
2. در داشبورد سوئیچ را **ON** کنید.
3. وضعیت‌ها:

| وضعیت | معنی |
|---|---|
| **PROTECTED** | تونل تأیید شد؛ اینترنت فقط از VPN |
| **RECONNECTING** | در حال تأیید تونل؛ اینترنت بسته |
| **VPN DISCONNECTED** | تونل نیست؛ اینترنت بسته |
| **ERROR** | خطا؛ اینترنت بسته (جزئیات در لاگ) |
| **DISABLED** | خاموش؛ ترافیک محافظت نمی‌شود |

بستن پنجره به‌طور پیش‌فرض آن را به Tray می‌برد و محافظت تغییری نمی‌کند. این رفتار در Settings قابل تغییر است.

### محدودیت‌های عمدی وقتی روشن است
- **Split tunneling** («direct» در routing v2rayN) کار نمی‌کند؛ آن ترافیک مسدود می‌شود.
- **Captive portal** (Wi-Fi هتل یا فرودگاه) باز نمی‌شود؛ موقتاً OFF کنید.
- **شبکه محلی** (پرینتر، NAS) در دسترس نیست.
- **port hopping** و outbound زنجیره‌ای مجوز خودکار نمی‌گیرند؛ endpoint را در Settings دستی وارد کنید.

## بازیابی اضطراری

اگر اینترنت برنمی‌گردد: منوی Start ⇐ **Emergency Recovery**، یا با دسترسی Admin:

```powershell
& "C:\Program Files\V2rayN Kill Switch\KillSwitch.Recovery.exe" purge
```

راهنمای کامل و کدهای خروج: [docs/RECOVERY.md](docs/RECOVERY.md)

## تست و راستی‌آزمایی

با Kill Switch روشن، در PowerShell با دسترسی Admin:

```powershell
.\verify-leaks.ps1 -RealIp <IP واقعی شما> -CaptureSeconds 30
```

کد خروج ۰ یعنی از هیچ آداپتر فیزیکی اتصال مستقیمی (TCP، IPv6، DNS، DoT، STUN) ممکن نیست. طرح کامل ۲۲ سناریو: [docs/TESTPLAN.md](docs/TESTPLAN.md)

## حذف

```powershell
& "C:\Program Files\V2rayN Kill Switch\uninstall.ps1"
```

اول فیلترها را با تأیید حذف می‌کند. اگر حذف تأیید نشود، هیچ فایلی (از جمله Recovery) پاک نمی‌شود. با `-RemoveData` تنظیمات و لاگ‌ها هم حذف می‌شوند.

## محدودیت‌های فنی (صادقانه)

- **قبل از شروع BFE:** فقط فیلترهای Boot-time محافظت می‌کنند. رفتار دقیق باید روی هر نسخه ویندوز تأیید شود.
- **Administrator:** کاربر یا بدافزار با دسترسی Admin می‌تواند فیلترها را حذف کند.
- **سایر درایورها:** درایورهای WFP دیگر یا VPN دوم می‌توانند تداخل کنند.
- **نشت‌هایی که از راه IP نیستند:** HTML5 Geolocation (از روی Wi-Fiهای اطراف)، اثر انگشت مرورگر و مغایرت منطقه زمانی با فایروال قابل بستن نیستند. طرح: [docs/PRIVACY-HARDENING.md](docs/PRIVACY-HARDENING.md).
- **پنهان بودن VPN** از سایت‌ها قابل تضمین نیست (اعتبار IP سرور، MTU، تأخیر شبکه).

## مستندات

| سند | محتوا |
|---|---|
| [SECURITY-POLICY.md](docs/SECURITY-POLICY.md) | سیاست Fail-Closed و رفتار در هر خرابی |
| [DESIGN.md](docs/DESIGN.md) | تحلیل v2rayN، سیاست WFP، محدودیت‌ها |
| [PHASE1.md](docs/PHASE1.md) … [PHASE4.md](docs/PHASE4.md) | طراحی و پیاده‌سازی هر فاز |
| [RECOVERY.md](docs/RECOVERY.md) | بازیابی اضطراری |
| [TESTPLAN.md](docs/TESTPLAN.md) | طرح تست نهایی |
| [PRIVACY-HARDENING.md](docs/PRIVACY-HARDENING.md) | طرح Geolocation و سایر نشت‌ها |
