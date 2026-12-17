# Hunt-Persistence

**Hunt-Persistence** (by pasit.dev) — เครื่องมือค้นหาและกำจัด persistence ของมัลแวร์บน Windows แบบ GUI

สแกนหาช่องทางที่มัลแวร์ใช้ฝังตัวให้กลับมาทำงานหลังรีบูต (autorun, service, scheduled task, WMI subscription, driver, สคริปต์ที่ถูกสั่งรัน) รวมถึงงานขุดเหรียญคริปโต (cryptominer) และ process ที่กิน CPU/RAM ผิดปกติ จากนั้นให้คุณพิจารณาและเลือกจัดการเอง: **กักกัน (quarantine) / ลบถาวร / บล็อกไม่ให้กลับมา** — ทุกการกระทำมีไฟล์สำรอง กู้คืนได้ และไม่ต้องรีบูตเครื่อง

> ⚠️ เครื่องมือนี้เป็นตัวช่วยตรวจสอบเท่านั้น ไม่ใช่โปรแกรมป้องกันไวรัส การตัดสินใจจัดการทุกรายการเป็นของผู้ใช้ โปรดตรวจทานรายการก่อนกดยืนยันเสมอ

## ความสามารถ

### ขอบเขตการสแกน

| แหล่งที่ตรวจ | วิธีการ |
|---|---|
| **Windows Services** | Win32_Service ทั้งหมด รวมไข ServiceDll ของ service ที่รันผ่าน svchost |
| **Scheduled Tasks** | อ่านไฟล์ XML ทุกตัวใน `System32\Tasks` |
| **Autorun (Run / RunOnce)** | HKLM ทั้ง 64/32-bit + hive ของผู้ใช้ทุกคน (HKU) |
| **Startup folder** | ของเครื่องและของทุก user profile (แก้ทางลัด `.lnk` อ่าน target จริง) |
| **WMI Event Subscription** | CommandLineEventConsumer / ActiveScriptEventConsumer |
| **Drivers** | Win32_SystemDriver ทุกตัว |
| **Process ที่กำลังรัน** | วัด CPU (สุ่ม 3 วินาที) / RAM / เส้นทางไฟล์ที่ถูกสั่งรัน |
| **การเชื่อมต่อ mining pool** | netstat หา connection ไปพอร์ตที่ pool นิยมใช้ (3333, 4444, 5555, 14444 ฯลฯ) |
| **Winlogon / IFEO / AppInit_DLLs** | ค่า Shell, Userinit, Debugger และ DLL injection แบบเก่า |
| **Windows Defender** | สถานะ Real-time protection + ประวัติที่เคยตรวจพบ |

### ตรวจจับด้วยเหตุผลประกอบ (ไม่ใช่แค่ชื่อไฟล์)

- **ลายเซ็นดิจิทัล** — ตรวจ Authenticode ทุกไฟล์เป็นชุด (รวม catalog signature ของไฟล์ระบบ) ไฟล์ไม่มีลายเซ็น + อยู่ในโฟลเดอร์เสี่ยง (Temp / AppData / Downloads / ProgramData ฯลฯ) หรือลายเซ็นไม่ตรงกับไฟล์ (ถูกแก้ไขหลังลงนาม) จะถูกรายงาน
- **ตัวชื่อปลอม (masquerade)** — ชื่อไฟล์เหมือนไฟล์ระบบ (`svchost.exe`, `lsass.exe`, `taskhostw.exe` ฯลฯ) แต่อยู่ผิดตำแหน่ง
- **คำสั่งอันตราย** — PowerShell เข้ารหัส (-EncodedCommand), ดาวน์โหลดแล้วรันทันที (DownloadString / IEX), LOLBin (certutil, bitsadmin, mshta, regsvr32), ปิด AMSI, เครื่องมือขโมยรหัสผ่าน (Mimikatz), พฤติกรรม ransomware (ลบ shadow copy / log)
- **Cryptominer** — ชื่อโปรแกรม (XMRig, cpuminer, ฯลฯ), พารามิเตอร์บรรทัดคำสั่ง (`stratum+tcp`, `--donate-level`), ไฟล์ config ข้างตัวโปรแกรม, และการเชื่อมต่อไป pool จริง
- **เนื้อหาสคริปต์** — อ่านเนื้อไฟล์ที่ถูกสั่งรัน (.ps1, .vbs, .js, .bat ฯลฯ) แล้ววิเคราะห์ด้วยกฎหลายสิบข้อ แยกระดับ "อันตราย" กับ "น่าสงสัย"
- **Process กินทรัพยากร** — CPU สูง / RAM เกิน 1 GB / สคริปต์หรือตัวแปลภาษาที่ใช้ CPU ผิดปกติ

รายการแต่ละแห่งมี **ระดับ** กำกับ: 🔴 อันตราย (ควรจัดการทันที), 🟡 ควรตรวจสอบ (อาจเป็นโปรแกรมที่ใช้งานจริง), ⚪ ข้อมูล (ประกอบการพิจารณา) พร้อมเหตุผลรายข้อ คำสั่งเต็ม และผู้ลงนามไฟล์

### การจัดการ (เลือกเองทีละรายการ)

- **กักกัน** — ย้ายไฟล์เข้าที่กักกันเป็น `.quar` พร้อมคำนวณ SHA256 ไว้ กู้คืนได้
- **ลบถาวร** — ลบไฟล์จริง (ถามยืนยัน 2 ครั้ง)
- **บล็อกไม่ให้กลับมา** — สร้างไฟล์ว่างที่ path เดิมแล้วล็อกสิทธิ์ด้วย `icacls` ไม่ให้เขียน/ลบ/รัน + เพิ่ม Windows Firewall rule บล็อกเข้า-ออกของ exe นั้น
- **ระงับแหล่ง persistence** — หยุด/ปิด/ลบ service, ลบ scheduled task, ลบค่า registry autorun, ลบ WMI binding/filter/consumer, ปิด driver, ปิด process
- **เปิด Real-time protection** ของ Windows Defender กลับ ถ้าพบว่าถูกปิดอยู่
- **ไม่มีการรีบูตเครื่อง**

### ความปลอดภัยของการออกแบบ

- **สำรองก่อนเสมอ** — ทุกครั้งที่จัดการ ระบบ export ค่าเดิมไว้ในโฟลเดอร์ session (`.reg`, task `.xml`, WMI `.mof`) พร้อม `actions.log` บันทึกทุกขั้นตอน
- **ห้ามแตะไฟล์ระบบสำคัญ** — ไม่ยุ่งไฟล์ในโฟลเดอร์ Windows (ยกเว้นจุดเสี่ยง), ไม่ปิด process ระบบสำคัญ (lsass, csrss, winlogon ฯลฯ), service ของระบบที่จำเป็นจะถูกลดระดับเป็น "ควรตรวจสอบ" เสมอ
- **กู้คืนได้จริง** — ฟอร์ม "กู้คืนจากที่กักกัน" คืนไฟล์กลับ path เดิม ปลดล็อก path และลบ Firewall rule ให้อัตโนมัติ / registry, task, WMI กู้คืนจากไฟล์สำรองได้ (`reg import`, `schtasks /create /xml`, `mofcomp`)
- **รายงานอัตโนมัติ** — บันทึกรายงาน text ภาษาไทยทุกครั้งหลังสแกน/จัดการ
- **Allowlist** — รายการที่คุณยืนยันแล้วว่าปลอดภัย เพิ่มครั้งเดียวจะไม่โผล่อีกในการสแกนครั้งถัดไป (รองรับ wildcard `*` `?`)

## ความต้องการของระบบ

- Windows 7 ขึ้นไป (64-bit)
- .NET Framework 4.8 (มีในเครื่อง Windows 10/11 แล้ว)
- สิทธิ์ Administrator — โปรแกรมจะไม่เปิดถ้าไม่ได้ Run as administrator

## การใช้งาน

1. ดาวน์โหลด `Hunt-Persistence.exe` จากโฟลเดอร์ [dist](dist/) → คลิกขวา **Run as administrator**
2. กด **เริ่มสแกน** แล้วรอผล (สแกน service/task/autorun/WMI/driver/process + วัด CPU 3 วินาที + ตรวจลายเซ็น)
3. ตรวจทานรายการในตาราง — คลิกแถวไหนก็ดูรายละเอียดเต็มได้ด้านล่าง ค้นหา/กรองตามระดับได้
4. ติ๊กรายการที่ต้องการจัดการ (ปุ่ม "เลือกอันตรายทั้งหมด" ช่วยเลือกให้ได้ แต่ควรตรวจทานก่อนเสมอ)
5. กด **กักกันที่เลือก** (แนะนำ) หรือ **ลบถาวรที่เลือก** — เลือกทิ้ง "บล็อกไม่ให้กลับมา" ไว้เพื่อกันมัลแวร์สร้างไฟล์ซ้ำ
6. ถ้ามัลแวร์คืนหลังหลายวัน ใช้ปุ่ม **กู้คืนจากที่กักกัน** เพื่อคืนไฟล์ที่จัดการไปผิดพลาด
7. รายงานเต็มอยู่ที่ `%ProgramData%\HuntPersistence\Reports\` (บันทึกให้อัตโนมัติทุกครั้ง)

### ไฟล์ของโปรแกรม

ทุกอย่างอยู่ใต้ `%ProgramData%\HuntPersistence`:

```
%ProgramData%\HuntPersistence\
├── allowlist.txt      รายการข้าม (แก้ได้ด้วยมือ 1 บรรทัด/รายการ)
├── Sessions\<วันเวลา>\   ไฟล์สำรอง registry / task / WMI + actions.log
├── Quarantine\        ไฟล์ที่กักกัน (.quar) + manifest.tsv
└── Reports\           รายงานการสแกน (ภาษาไทย)
```

## Build จากซอร์ส

**บน Windows (ไม่ต้องติดตั้งอะไรเพิ่ม):**

```cmd
build.cmd
```

ใช้ csc.exe ที่มากับ .NET Framework 4.x คอมไพล์ไฟล์ทั้งหมดใน `src\` เป็น `Hunt-Persistence.exe`

**บน Windows ที่มี .NET SDK หรือ macOS / Linux:**

```bash
dotnet build -c Release
```

ได้ `bin\Release\net48\Hunt-Persistence.exe` (โปรเจ็คเปิด `EnableWindowsTargeting` จึง cross-compile ได้)

**สร้างไอคอนใหม่** (ใช้ Python stdlib อย่างเดียว):

```bash
python tools/make_icon.py app.ico icon_preview.png
```

## โครงสร้างโค้ด

```
src/
├── Program.cs           entry point + ตรวจสิทธิ์ Administrator
├── Models.cs           data model (Finding, RawEntry, Kind, Level, ...)
├── Scanner.cs          collectors ทุกแหล่ง persistence + heuristics ประเมินระดับ
├── Detect.cs           คลัง regex ของทุกกฎตรวจจับ (miner / bad cmd / script / webshell)
├── SignatureService.cs ตรวจลายเซ็น Authenticode แบบเป็นชุดขนานกัน
├── Remediator.cs       จัดการตามชนิดรายการ + quarantine / restore / block
├── MainForm.cs         หน้าจอหลัก (สร้าง control ด้วยโค้ดล้วน)
├── RestoreForm.cs       หน้าจอกู้คืนจากที่กักกัน
├── ReportWriter.cs      สร้างรายงาน text
└── Util.cs             จำแนก path เสี่ยง, parse คำสั่ง, รัน process, SHA256
```

รายละเอียดสถาปัตยกรรมสำหรับการพัฒนาต่อ ดูที่ [CLAUDE.md](CLAUDE.md) — หมายเหตุ: โค้ดจำกัดที่ **C# 5** เพื่อคอมไพล์ด้วย csc.exe ที่มากับ Windows ได้โดยไม่ต้องมี SDK

## License

โปรเจ็คโดย **pasit.dev** — ใช้ตรวจเครื่องของคุณเองและแจกจ่ายต่อได้ ไม่มีการรับประกันใด ๆ ผู้ใช้เป็นผู้รับผิดชอบการตัดสินใจจัดการรายการทุกชิ้นเอง
