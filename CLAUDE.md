# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## ภาพรวมโปรเจ็ค

**Hunt-Persistence** (by pasit.dev) — เครื่องมือความปลอดภัยแบบ defensive สำหรับ Windows ทำเป็น GUI (WinForms, .NET Framework 4.8, x64) ใช้สแกนหา persistence mechanism ของมัลแวร์ (autorun, service, scheduled task, WMI subscription, driver, สคริปต์ที่ถูกสั่งรัน, งานขุดเหรียญ, process กินทรัพยากร) แล้วให้ผู้ใช้เลือกจัดการ: กักกัน (quarantine) / ลบถาวร / บล็อกด้วย path-lock + Firewall — โดยสำรองค่าเดิมก่อนทุกการกระทำ เพื่อให้กู้คืนได้

**ข้อความต่อผู้ใช้ทั้งหมด (UI, log, รายงาน) เป็นภาษาไทย** — สตริงใหม่ที่แสดงต่อผู้ใช้ต้องเป็นภาษาไทยเช่นกัน

## คำสั่ง Build

ไม่มี test และ lint — "ผ่าน" คือ build สำเร็จ (โปรแกรมรันได้เฉพาะบน Windows ที่มีสิทธิ์ Administrator — `app.manifest` ตั้ง `requireAdministrator`)

- **บน Windows ไม่ต้องมี .NET SDK:** `build.cmd` — ใช้ csc.exe ที่มากับ .NET Framework 4.x → `Hunt-Persistence.exe` ที่ root ของ repo
- **บน macOS / Linux (หรือ Windows ที่มี SDK):** `dotnet build -c Release` — csproj ตั้ง `EnableWindowsTargeting=true` จึง build target net48 cross-platform ได้ → `bin/Release/net48/Hunt-Persistence.exe` (exe ที่พร้อมแจกจ่ายเก็บที่ `dist/`)
- สร้างไอคอนใหม่: `python tools/make_icon.py app.ico icon_preview.png` (ใช้ Python stdlib อย่างเดียว)

ไฟล์ `.cs` ใหม่ใน `src/` ถูกรวมเข้า build อัตโนมัติ (ทั้ง build.cmd และ csproj ใช้ glob `src\*.cs` / SDK default)

## ข้อจำกัดภาษา: C# 5 เท่านั้น (สำคัญมาก)

`<LangVersion>5</LangVersion>` เพราะ build.cmd ต้องคอมไพล์ด้วย csc.exe ของ .NET Framework 4.x ได้ — **ห้ามใช้ฟีเจอร์ที่ใหม่กว่า C# 5:**

- ห้าม string interpolation `$"..."`
- ห้าม `?.` (null-conditional), `nameof`, expression-bodied member, auto-property initializer
- ห้าม `out var`, tuple, pattern matching, local function (C# 7+)
- `ImplicitUsings` ปิดอยู่ — ทุกไฟล์ต้องมี `using` ครบเอง; `Nullable` ปิด; `GenerateAssemblyInfo=false` — assembly attributes รวมอยู่ใน `Program.cs`

## สถาปัตยกรรม

Pipeline หลัก (สแกน → ประเมิน → จัดการ):

```
Scanner.Run()                          [รันบน background STA thread]
 ├─ Collectors: เก็บเป็น RawEntry (ยังไม่ตัดสิน) — Services (WMI), Tasks
 │   (parse XML ใน System32\Tasks), Run/RunOnce keys, Startup folder
 │   (+ แก้ .lnk), WMI subscriptions, Drivers, netstat หาการเชื่อมต่อ
 │   mining pool, Processes (+ วัด CPU 3 วินาที)
 ├─ SignatureService.Prefetch(paths)    เช็ค Authenticode ทีเดียวเป็นชุด
 │   โดย spawn powershell Get-AuthenticodeSignature (1–4 thread, cache)
 └─ EvaluateAll() → Finding (level + เหตุผล) → MainForm แสดงใน ListView

MainForm → ผู้ใช้ติ๊กเลือก Finding → Remediator.Execute(f, permanent, block)
```

### หน้าที่ของแต่ละไฟล์ (`src/`)

| ไฟล์ | หน้าที่ |
|---|---|
| `Models.cs` | Data model ทั้งหมด: `Level` (Info/Medium/High), `Kind`, `Finding`, `RawEntry`, `SigInfo`, `QuarantineEntry`, `ScanOptions` |
| `Scanner.cs` | Collectors ทุกแหล่ง persistence + heuristics ประเมินความอันตรายใน `EvaluateRaw()` |
| `Detect.cs` | คลัง regex ของทุกกฎตรวจจับ (miner, bad command, masquerade, script/webshell content, pool ports) |
| `SignatureService.cs` | ตรวจลายเซ็นดิจิทัลผ่าน PowerShell เป็นชุด ๆ ขนานกัน เก็บ cache |
| `Remediator.cs` | จัดการรายการที่เลือกตาม `Kind` + ระบบ quarantine/manifest/restore/path-lock/Firewall |
| `MainForm.cs`, `RestoreForm.cs` | UI ทั้งหมด เขียนสร้าง control ด้วยโค้ดล้วน (ไม่มี designer file) |
| `ReportWriter.cs` | สร้าง/บันทึกรายงาน text ภาษาไทย |
| `Util.cs` | Path classification, parse คำสั่ง, wildcard match, รัน process, SHA256, แก้ .lnk |

### แนวคิดที่ต้องเข้าใจก่อนแก้โค้ด

1. **`Kind` เป็นตัวเชื่อมทุกส่วน** — enum `Kind` ของ Finding กำหนดว่า `Remediator.Execute()` เรียก handler ไหน (`DoService`/`DoTask`/`DoRunValue`/`DoWmi`/`DoDriver`/`DoProcess`/`DoDefender`/`HandleFile`) และกำหนดว่า `Actionable` หรือไม่ (`Kind.ReportOnly` = แสดงเพื่อเตือนเท่านั้น ห้ามให้ผู้ใช้กดจัดการ) — เพิ่มชนิดรายการใหม่ต้องแก้ 3 ที่: enum ใน `Models.cs`, สร้าง entry ใน `Scanner.cs`, handler ใน `Remediator.cs`

2. **การประเมินระดับ** — `EvaluateRaw()` เริ่มที่ Info แล้วยกระดับตามเหตุการณ์ (เหตุผลหลายอันต่อด้วย `;` เก็บใน `Finding.Reason`): ชื่อ/คำสั่ง miner, `BadCmd`, masquerade (ชื่อไฟล์ระบบอยู่ผิดที่), ไฟล์ไม่มีลายเซ็น + อยู่ในโฟลเดอร์เสี่ยง, HashMismatch, เนื้อสคริปต์โดนกฎ `ScriptStrong`/`ScriptWeak` — รายการ Info ธรรมดาถูกทิ้ง ยกเว้น process ที่กิน CPU; `NeverTouchRx` ลดระดับ High ของ service/driver ที่สำคัญลงเป็น Medium เสมอ

3. **Path classification เป็นเงื่อนไขของ heuristics เกือบทุกตัว** — `Util.IsHot` (Temp/AppData/Downloads/Public/Recycle Bin), `IsWarm` (Desktop/Documents/ProgramData/...) รวมเป็น `IsRisky`; ถ้า Exe เป็น interpreter (powershell/cmd/mshta/python ฯลฯ ดู `InterpRx`) ต้องใช้ `Util.FindTargets()` ขุด path สคริปต์/ไฟล์ปลายทางจากคำสั่ง แล้วอ่านเนื้อไฟล์ตามกฎ `Detect`

4. **กลไกป้องกันความเสียหาย (ห้ามทำลาย)** — `Remediator`: สำรองก่อนเสมอ (reg export / ก๊อป task XML / export MOF ลง SessionDir), ห้ามแตะไฟล์ใน Windows dir เว้นแต่ `IsRisky`, ห้ามฆ่า process ใน `Critical` set, ห้ามแตะ `SelfPath`/`AppRoot`, กักกัน (ย้ายเป็น `.quar` + คำนวณ SHA256) แทนการลบโดยตรง, `LockPath` สร้างไฟล์ว่าง + `icacls /deny` กันมัลแวร์สร้างไฟล์ซ้ำที่เดิม, Firewall rule ชื่อ `HuntBlock-<sha12>`

5. **ไฟล์ระบบของโปรแกรม** — ทุกอย่างอยู่ใต้ `%ProgramData%\HuntPersistence` (`Util.AppRoot`): `Sessions\<stamp>\` (backup การจัดการแต่ละครั้ง + `actions.log`), `Quarantine\` (ไฟล์ `.quar` + `manifest.tsv` — TSV คอลัมน์: time, original, stored, sha256, firewall rule), `Reports\`, `allowlist.txt`, `error.log` — `RestoreForm` อ่าน manifest ผ่าน `Remediator.ReadManifest()`/`Restore()`

6. **Allowlist** — `allowlist.txt` วางข้าง exe หรือใน AppRoot, 1 บรรทัดต่อ 1 รายการ, รองรับ wildcard `*`/`?` ผ่าน `Util.WildMatch` — เทียบกับ name/command/path ของทุก finding ตั้งแต่ขั้นตอน `IsAllowed()`

7. **UI threading** — Scanner และ Remediation รันบน background STA thread (`RunSta`) กลับมาที่ UI ด้วย `Ui(...)` (BeginInvoke); Progress callback ส่งข้อความภาษาไทย + เปอร์เซ็นต์ (ค่า pct ต่อ step กำหนดเป็นค่าคงที่ใน `Scanner.Run()`)

### สิ่งที่มีอยู่ในโค้ดแต่ยังไม่ถูกใช้

- `Kind.File` — Remediator มี handler แต่ยังไม่มี collector สร้างรายการชนิดนี้
- กฎ webshell ใน `Detect.cs` (`WebStrong`/`WebMedium`/`WebExt`) — เตรียมไว้แต่ยังไม่มีที่เรียกใช้

ระวังอย่าลบส่วนเหล่านี้ไปโดยไม่ตั้งใจ และถ้าต้องการสแกนไฟล์เว็บ (webshell) ให้เริ่มจากกฎที่มีอยู่แล้วนี้
