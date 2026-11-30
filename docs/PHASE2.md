# فاز ۲ — تشخیص شبکه، TUN و خواندن کانفیگ v2rayN

این فاز فقط **مشاهده** می‌کند. هیچ کدی در این فاز WFP، Route، آداپتر، DNS یا فایل‌های v2rayN را تغییر نمی‌دهد. پروژه‌های `KillSwitch.Network` و `KillSwitch.V2rayN` به `KillSwitch.Wfp` ارجاع ندارند.

## ۱. ساختار

```
src/KillSwitch.Core/Model/ServerEndpoint.cs     ServerEndpoint، ResolvedEndpoint، TransportProtocol، CoreKind
src/KillSwitch.Core/Processes/ProcessPaths.cs   مسیر واقعی image پروسس (QueryFullProcessImageName)
src/KillSwitch.V2rayN/
  CoreConfigParser.cs    پارس Xray و sing-box (فقط خواندنی، محافظه‌کار)
  V2rayNLocator.cs       کشف نصب، Coreها، کانفیگ‌ها، EnableTun
src/KillSwitch.Network/
  Adapters.cs            فهرست آداپترها + LUID
  TunDetector.cs         انتخاب TUN و آداپترهای Uplink (تابع خالص)
  Routing.cs             GetBestInterfaceEx: اینترنت از کدام اینترفیس می‌رود
  TcpConnections.cs      اتصال‌های زنده TCP یک PID
  NetworkChangeMonitor.cs  Notify{IpInterface,Route2,UnicastIpAddress}Change (رخدادمحور)
  TunnelProber.cs        تست واقعی عبور ترافیک از TUN (الزام ۸)
  TunnelHealth.cs        ارزیابی سلامت تونل (تابع خالص)
  EndpointReconciler.cs  تطبیق کانفیگ با اتصال‌های زنده
```

## ۲. کشف v2rayN

ترتیب: مسیر دستی ⇐ مسیر پروسس `v2rayN.exe` در حال اجرا ⇐ بالا رفتن از مسیر پروسس `xray`/`sing-box` در حال اجرا. پوشه فقط وقتی قبول می‌شود که `v2rayN.exe` و یکی از `bin` یا `guiConfigs` را داشته باشد.

- Coreها: `bin\xray\xray.exe`، `bin\sing_box\sing-box.exe` (و مسیرهای قدیمی). PIDها با **مسیر کامل** تطبیق داده می‌شوند. Core در حال اجرا از بیرون پوشه نصب **اعتماد نمی‌شود** (Warning).
- کانفیگ‌ها: `binConfigs\*.json` و `config.json` قدیمی. فایل با `FileShare.ReadWrite|Delete` و فقط خواندنی باز می‌شود تا v2rayN هیچ‌وقت قفل نشود. تست سورس تضمین می‌کند هیچ API نوشتنی در این پروژه نیست.
- `guiConfigs\guiNConfig.json`: فقط مقدار `EnableTun`.
- Endpointها فقط برای کانفیگی «فعال» هستند که Core هم‌نوعش در حال اجرا باشد، و به همان فایل اجرایی Core نسبت داده می‌شوند.

## ۳. قواعد پارسر (محافظه‌کار)

| مورد | رفتار |
|---|---|
| vmess/vless | `settings.vnext[]` یا `settings.address/port` |
| trojan/shadowsocks/socks/http | `settings.servers[]` |
| wireguard (Xray) | `peers[].endpoint` ⇒ UDP |
| network = kcp/quic یا ALPN شامل h3 | UDP |
| shadowsocks | TCP **و** UDP (UDP relay به همان پورت) |
| sing-box: hysteria/hysteria2/tuic/wireguard | UDP |
| sing-box: shadowsocks با `network` | فقط همان |
| freedom/blackhole/dns/direct/block/selector/urltest | نادیده (Outbound محلی یا گروه) |
| Outbound زنجیره‌ای (`dialerProxy`، `proxySettings`، `detour`) | رد + Warning (فقط hop اول مستقیم است) |
| Port hopping (`server_ports`) | رد + Warning — پشتیبانی نمی‌شود |
| مقصد loopback (`127.0.0.1`، `localhost`) | نادیده (زنجیره محلی sing-box ⇐ xray) |
| پروتکل ناشناخته، پورت نامعتبر | رد + Warning |

اصل: هر چیزی که دقیق فهمیده نشود **Permit نمی‌گیرد**. Permit غایب یعنی اتصال VPN برقرار نمی‌شود (بسته)، ولی Permit اشتباه یعنی باز شدن مسیر.

## ۴. تشخیص TUN

1. اگر کانفیگ Core نام TUN را مشخص کرده باشد (`interface_name` یا `settings.name`): فقط آداپتری با **همان نام** پذیرفته می‌شود. بدون برگشت به حدس.
2. بدون نام: حدس از روی Alias/Description (wintun، sing-box، xray، tun). اگر بیش از یک کاندید باشد ⇒ `Ambiguous` ⇒ هیچ آداپتری انتخاب نمی‌شود (بسته می‌ماند) و کاربر باید نام را دستی تنظیم کند.
3. آداپترهای Uplink (برای Permit Core): هر آداپتر Up و غیر loopback به‌جز TUN. شمول گسترده عمدی است، چون Permit Core خودش به IP، پورت، پروتکل و برنامه دقیق محدود است.

## ۵. اعتبارسنجی واقعی تونل (الزام ۸)

`TunnelHealthEvaluator` فقط وقتی `Verified` می‌دهد که **همه** این شرط‌ها برقرار باشند:

| شرط | منبع |
|---|---|
| آداپتر TUN مشخص و Up است | `TunDetector` |
| Core زنده است | PID |
| TUN آدرس IPv4 دارد | Adapter |
| `GetBestInterfaceEx(1.1.1.1)` همان اینترفیس TUN است | Routing |
| Core اتصال TCP برقرار به یک endpoint کانفیگ دارد (برای سرورهای فقط-UDP قابل مشاهده نیست و از این شرط صرف‌نظر می‌شود) | TcpConnections |
| **Probe:** حداقل ۲ از ۳ درخواست HTTP 204 موفق | TunnelProber |

جزئیات Probe:
- سوکت به **IP خود آداپتر TUN** bind می‌شود و بعد از اتصال بررسی می‌شود که آدرس محلی هنوز همان باشد.
- پروکسی سیستم نادیده گرفته می‌شود (`UseProxy=false`). در غیر این صورت درخواست از inbound محلی v2rayN می‌رفت و نتیجه مثبت کاذب می‌داد.
- nonce در URL، و فقط کد دقیق 204 پذیرفته می‌شود.

وجود آداپتر TUN، زنده بودن Core یا Route به سمت TUN به‌تنهایی حداکثر `Unverified` می‌دهد؛ نبود TUN یا مرگ Core ⇐ `Down`.

## ۶. تطبیق endpointها

- اتصالی که در کانفیگ نیست **هرگز** Permit نمی‌گیرد (فقط گزارش می‌شود).
- اگر اتصال زنده TCP با بخشی از endpointهای کانفیگ تطبیق کند، فقط همان‌ها (به‌اضافه UDPهای کانفیگ) مجاز می‌شوند.
- اگر هیچ اتصال زنده‌ای نباشد (در حال اتصال مجدد یا فقط UDP)، فقط کانفیگ ملاک است.
- پیامد: اگر v2rayN سرور را عوض کند، endpoint جدید تا بازسازی سیاست بسته است (Fail-Closed) و سرویس در فاز ۳ با رخداد تغییر، سیاست را بازسازی می‌کند.

## ۷. رخدادهای شبکه

`NetworkChangeMonitor` با `NotifyIpInterfaceChange`، `NotifyRouteChange2` و `NotifyUnicastIpAddressChange` کار می‌کند (بدون polling). Handlerها فقط کار را در صف می‌گذارند؛ سریال‌سازی در ماشین حالت فاز ۳ است.

## ۸. محدودیت‌ها

| محدودیت | پیامد |
|---|---|
| جدول UDP ویندوز آدرس مقصد ندارد | سرورهای فقط-UDP (hysteria2، tuic، wireguard) فقط با Probe تأیید می‌شوند. |
| Probe به DNS سیستم نیاز دارد | اگر DNS داخل تونل خراب باشد، Probe شکست می‌خورد و وضعیت `Unverified` می‌ماند (بسته). |
| مقصدهای Probe ثابت‌اند (Cloudflare/Google) | اگر سرور VPN این مقصدها را مسدود کند، باید در تنظیمات عوض شوند. |
| Port hopping و Outbound زنجیره‌ای | Permit ساخته نمی‌شود؛ کاربر باید endpoint را دستی وارد کند (فاز ۳/۴). |
| Endpoint دامنه‌ای | Resolve امن (DoH بوت‌استرپ) در فاز ۳ و همراه با سرویس انجام می‌شود. |
| نام فایل‌های کانفیگ v2rayN بین نسخه‌ها عوض می‌شود | همه `binConfigs\*.json` پارس می‌شوند و نوع آن‌ها از روی محتوا تشخیص داده می‌شود. |
| IPv6 تونل | فعلاً فقط مسیر IPv4 در ارزیابی سلامت الزامی است؛ اگر TUN IPv6 نداشته باشد، IPv6 کاملاً بسته می‌ماند. |

## ۹. تست‌ها

| پروژه | تعداد | پوشش |
|---|---|---|
| `KillSwitch.V2rayN.Tests` | ۲۷ | پروتکل‌ها و transportها، زنجیره، port hopping، loopback، پورت نامعتبر، کشف نصب روی پوشه نمونه، endpoint فقط با Core در حال اجرا، **بدون تغییر فایل‌ها**، خواندن فایل باز، تست سورس ضد نوشتن |
| `KillSwitch.Network.Tests` | ۲۵ | انتخاب TUN (نام، ابهام، heuristic)، Uplink، جدول کامل الزام ۸، Reconciler، Smoke واقعی و فقط‌خواندنی روی OS (آداپترها، GetBestInterfaceEx، جدول TCP، ثبت Notify) |

**هنوز تست نشده:** Probe واقعی از داخل یک TUN فعال v2rayN. این تست به VPN واقعی نیاز دارد و در طرح تست دستی VM (فاز ۵) قرار دارد.
