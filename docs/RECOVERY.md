# بازیابی اضطراری (Emergency Recovery)

اگر Kill Switch فعال است و اینترنت به هر دلیل برنمی‌گردد (سرویس خراب، حذف ناقص، باگ)، این روش **فقط** فیلترهای WFP خود این برنامه را حذف می‌کند.

## ویژگی‌های ابزار
- یک فایل اجرایی مستقل: نه به GUI، نه به سرویس، نه به .NET نصب‌شده نیاز دارد. می‌توانید آن را روی USB نگه دارید.
- فقط با اجرای دستی کار می‌کند؛ هیچ Task یا سرویسی آن را خودکار اجرا نمی‌کند.
- Manifest آن دسترسی Administrator می‌خواهد؛ ویندوز هنگام اجرا UAC نشان می‌دهد.
- ساخت از سورس: `dotnet publish src/KillSwitch.Recovery -c Release -o artifacts/recovery`

## روش ۱ — ابزار Recovery (پیشنهادی)

در یک PowerShell با دسترسی Administrator:

```powershell
& "C:\Program Files\V2rayN Kill Switch\KillSwitch.Recovery.exe" status
```

```powershell
& "C:\Program Files\V2rayN Kill Switch\KillSwitch.Recovery.exe" purge
```

`purge` به ترتیب:
1. Intent را `Off` می‌کند تا سرویس بعد از شروع دوباره، حفاظت را خودکار روشن نکند.
2. سرویس `V2rayNKillSwitch` را متوقف می‌کند.
3. همه فیلترها، Sublayer و Provider این برنامه را حذف می‌کند.
4. دوباره بررسی می‌کند. کد خروج `0` یعنی هیچ فیلتری نمانده است.

| کد خروج | معنی |
|---|---|
| 0 | حذف کامل و تأییدشده |
| 1 | لغو یا فرمان نامعتبر |
| 2 | حذف انجام شد ولی فیلتری باقی ماند (خروجی `status` را بررسی کنید) |
| 3 | خطای WFP (مثلاً سرویس BFE در حال اجرا نیست) |
| 5 | دسترسی Administrator ندارید |

## روش ۲ — Safe Mode with Networking
اگر ویندوز به حالت عادی بالا نمی‌آید، در Safe Mode with Networking همان دستور `purge` را اجرا کنید. سرویس Kill Switch در Safe Mode اجرا نمی‌شود.

## چه چیزهایی **لمس نمی‌شوند**
- قوانین Windows Defender Firewall (`netsh advfirewall`، `wf.msc`)
- فیلترهای WFP سایر نرم‌افزارها (آنتی‌ویروس، VPNهای دیگر)
- تنظیمات و کانفیگ v2rayN

فقط اشیاء با این شناسه‌ها حذف می‌شوند:

| شیء | GUID |
|---|---|
| Provider | `6B1E3C51-9C1F-4E43-9A4D-2F1C7E5A0B01` |
| Sublayer | `6B1E3C51-9C1F-4E43-9A4D-2F1C7E5A0B02` |

## آنچه **نباید** انجام دهید
`netsh advfirewall reset` یا `netsh winsock reset` مشکل را حل نمی‌کنند (فیلترهای ما در Firewall ویندوز نیستند) و تنظیمات دیگر سیستم را خراب می‌کنند.
