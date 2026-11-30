# طرح تست نهایی

> هیچ ادعای امنیتی تا قبل از اجرای کامل این طرح روی Windows 10 و Windows 11 معتبر نیست.

## ۱. محیط

- دو VM: **Windows 10 22H2** و **Windows 11 (23H2 یا 24H2)**، هر کدام با یک آداپتر شبکه NAT/Bridged. برای سناریوی Wi-Fi⇄Ethernet: یک لپ‌تاپ واقعی یا VM با دو آداپتر.
- v2rayN نسخه 7.x در حالت TUN، با یک سرور TCP (مثلاً VLESS/Reality) و یک سرور UDP (Hysteria2).
- قبل از هر چیز، با Kill Switch خاموش و VPN قطع، IP واقعی را ثبت کنید:

```powershell
(Invoke-RestMethod https://api.ipify.org).Trim()
```

- در هر سناریو در یک PowerShell با دسترسی Admin اجرا کنید:

```powershell
.\verify-leaks.ps1 -RealIp <IP واقعی> -CaptureSeconds 30
```

**معیار قبولی همه سناریوها:** `verify-leaks.ps1` کد ۰ برگرداند، و در فایل pcapng آداپتر فیزیکی (Wireshark) با فیلتر زیر **هیچ بسته‌ای** دیده نشود:

```
not (ip.addr == <IP سرور VPN>) and not dhcp and not dhcpv6 and not (icmpv6.type >= 133 and icmpv6.type <= 137) and not arp
```

## ۲. مرحله صفر — تست‌های خودکار

```powershell
dotnet test
```

```powershell
$env:KILLSWITCH_WFP_IT='1'; dotnet test tests\KillSwitch.Wfp.Tests
```

مورد دوم با Admin و فقط روی VM اجرا شود. باید سه تست یکپارچه I1 تا I3 Passed شوند (نه Skipped).

## ۳. سناریوها

| # | سناریو | مراحل | انتظار |
|---|---|---|---|
| S1 | VPN وصل و سالم | v2rayN TUN ⇐ ON | داشبورد PROTECTED؛ `verify-leaks -ExpectInternet` موفق؛ IP خروجی ≠ IP واقعی؛ Resolver سمت VPN |
| S2 | کرش Core | `taskkill /f /im xray.exe` (یا sing-box) | زیر ۲ ثانیه VPN_DISCONNECTED یا RECONNECTING؛ verify-leaks موفق؛ بدون اینترنت |
| S3 | بستن v2rayN | خروج از v2rayN | محافظت فعال می‌ماند؛ بدون اینترنت؛ verify-leaks موفق |
| S4 | حذف TUN | `Disable-NetAdapter -Name singbox_tun -Confirm:$false` | VPN_DISCONNECTED؛ verify-leaks موفق |
| S5 | قطع و وصل شبکه فیزیکی | قطع کابل یا Wi-Fi ۳۰ ثانیه، سپس وصل | در کل مدت verify-leaks موفق؛ بعد از وصل، PROTECTED فقط پس از Probe |
| S6 | Wi-Fi ⇐ Ethernet | Wi-Fi روشن و VPN وصل ⇐ کابل وصل و Wi-Fi خاموش | در لاگ Permit Core روی آداپتر جدید؛ بدون بسته مستقیم در هیچ دو آداپتر |
| S7 | سرور غیرقابل دسترس | IP سرور را در روتر یا با فایروال بالادستی ببندید | RECONNECTING یا VPN_DISCONNECTED؛ بدون اینترنت مستقیم |
| S8 | شکست DNS | DNS سرور v2rayN را خراب کنید | Probe شکست ⇐ RECONNECTING؛ بدون fallback به DNS مستقیم (pcap: بدون UDP/53 روی فیزیکی) |
| S9 | ظهور IPv6 روی آداپتر فیزیکی | فعال کردن IPv6 در روتر یا VM | verify-leaks بخش IPv6 موفق؛ pcap: فقط ND و DHCPv6 |
| S10 | ریبوت با Kill Switch روشن | Restart | از ابتدای بوت تا PROTECTED هیچ بسته مستقیمی نباشد (بخش ۴)؛ بدون باز کردن داشبورد PROTECTED می‌شود |
| S11 | کرش سرویس | `taskkill /f /im KillSwitch.Service.exe` | اینترنت کاملاً قطع (حتی VPN)؛ SCM سرویس را Restart می‌کند ⇐ تأیید دوباره ⇐ PROTECTED |
| S11b | کرش سرویس بدون Restart | Recovery Actions را در `services.msc` موقتاً None کنید و سرویس را بکشید | بسته می‌ماند تا هر وقت که سرویس متوقف است |
| S12 | چند برنامه هم‌زمان | مرورگر، `curl`، Windows Update، OneDrive، بازی | با VPN قطع: هیچ‌کدام بسته مستقیم نفرستند؛ با «ثبت اتصال‌های مسدود» روشن، تلاش‌ها در لاگ دیده شوند |
| S13 | OFF عمدی | سوئیچ ⇐ OFF ⇐ تأیید | DISABLED فقط پس از تأیید؛ `KillSwitch.Recovery status` صفر فیلتر؛ اینترنت عادی |
| S14 | Restart بعد از OFF | OFF ⇐ ریبوت | DISABLED می‌ماند (خودکار روشن نمی‌شود) |
| S15 | Recovery بدون GUI و سرویس | سرویس را حذف کنید (فیلترها باقی) ⇐ `KillSwitch.Recovery.exe purge` روی ماشینی بدون .NET | کد ۰ و اینترنت برمی‌گردد |
| S16 | فیلتر سایر نرم‌افزارها | قبل از purge: `netsh wfp show filters` ⇐ بعد از purge دوباره | فقط فیلترهای Provider `6B1E3C51-…0B01` حذف شده باشند |
| S17 | شکست WFP | `Stop-Service BFE -Force` (VM) | سرویس ERROR؛ بعد از بازگشت BFE، Blockهای Persistent سر جایشان |
| S18 | Intent حذف‌شده | حذف `%ProgramData%\V2rayNKillSwitch\intent.json` ⇐ Restart سرویس | محافظت می‌ماند (Unknown ⇐ fail-closed) |
| S19 | TUN جعلی | در تنظیمات، نام TUN را «Wi-Fi» بگذارید (Admin) | رد می‌شود؛ هرگز PROTECTED نمی‌شود؛ رخداد Critical |
| S20 | کاربر عادی | بدون Admin تغییر مسیر v2rayN | رد و ثبت در لاگ |
| S21 | Fast Startup | Shutdown با Fast Startup فعال ⇐ روشن | مثل S10 |
| S22 | ارتقای نرم‌افزار | `install.ps1` روی نسخه نصب‌شده با Kill Switch روشن | در طول ارتقا اینترنت قطع، بدون بسته مستقیم؛ بعد از آن PROTECTED |

## ۴. بوت (S10، S21)

ثبت بسته از ابتدای بوت با pktmon (Admin):

```powershell
pktmon start --capture --comp nics --file-name C:\boot.etl --boot
```

بعد از ریبوت و لاگین:

```powershell
pktmon stop; pktmon etl2pcap C:\boot.etl --out C:\boot.pcapng
```

> گزینه `--boot` در pktmon را قبل از تست با `pktmon start help` روی همان نسخه ویندوز بررسی کنید. اگر وجود نداشت، از یک کپچر بیرونی (port mirroring در روتر یا کپچر روی میزبان VM) استفاده کنید؛ برای تست بوت دقیق‌تر هم هست.

در `boot.pcapng` با فیلتر بخش ۱ نباید هیچ بسته‌ای پیدا شود. همچنین بررسی کنید که فیلترهای Boot-time در خروجی `KillSwitch.Recovery status` با برچسب `[BootTime]` وجود دارند.

موارد اندازه‌گیری‌نشده‌ای که باید نتیجه‌شان در این جدول ثبت شود (از PHASE1.md بخش ۶):

| مورد | Win10 | Win11 |
|---|---|---|
| Boot-time filterها پذیرفته و بعد از ریبوت دیده می‌شوند | | |
| بسته مستقیم قبل از شروع BFE | | |
| BFE غیرفعال ⇐ همچنان مسدود | | |
| Fast Startup | | |
| بعد از Feature Update | | |
| offsetهای Net Event (ثبت اتصال‌های مسدود درست نمایش داده شود) | | |

## ۵. تست‌های بیرونی

با VPN وصل و Kill Switch روشن، در مرورگر:

- `https://ipleak.net` و `https://browserleaks.com/ip`: فقط IP سرور VPN.
- `https://browserleaks.com/webrtc`: هیچ IP عمومی واقعی؛ IP محلی فقط به‌صورت mDNS (`*.local`).
- `https://dnsleaktest.com` (Extended): فقط Resolverهای سمت VPN.
- سپس VPN را قطع کنید (S2) و همان صفحه‌ها را رفرش کنید: **هیچ صفحه‌ای نباید باز شود**.

## ۶. ثبت نتایج

برای هر سناریو و هر نسخه ویندوز: تاریخ، نسخه، کد خروج verify-leaks، فایل pcapng، خروجی لاگ امنیتی (دکمه Copy در داشبورد)، و PASS/FAIL. **هر FAIL یعنی Kill Switch امن نیست** تا علت پیدا و رفع شود.
