# Case HELION-3 / GLASSWING — Disk and Memory Forensics Exercise

**Language / Γλώσσα:** [English](#english) · [Ελληνικά](#ελληνικά)

---

<a id="english"></a>

# English

## The case

> **Neo-Kessel, 14 March 2031, 03:12 local time.** Unit 2 of the **Helion-3** nuclear power plant (Arcadia Grid Corp) shut down automatically (reactor trip). The safety systems worked as designed, but the east side of the city lost power for hours. During the review, engineers found that the operator screen on station **HMI-07** showed normal values while the field instruments showed a deviation.
>
> The head of the CSIRT, **Dmitri Halden**, isolated HMI-07 and captured its memory (**EV02**). The investigation turned to the instrumentation and control (I&C) staff who were on shift during the maintenance window. On 15/03 the personal laptop of I&C engineer **Mara Voss** was seized (**EV01**).
>
> **Your task:** find out whether and how Mara Voss took part, who she worked with, what her motive was, what she did and what she tried to hide. Back every conclusion with **artifact + path + timestamp (UTC)**.

**Everything in this case is fictional:** people, companies, `.cyb` domains, addresses, wallets and the GLASSWING "malware". The evidence contains no working code and no attack technique against real systems. The file `pluck_update_2031.exe` is **inert**: an `MZ` signature, text and random bytes. It does not run.

**Time needed:** about 90–105 minutes for the student part.

## Contents of this folder

| Path | What it is |
|---|---|
| `evidence/EV01_VOSS-DECK.E01` (+ `.E01.txt`) | Disk image of Mara Voss's laptop **VOSS-DECK** (512 MiB, MBR + FAT32) in E01 format, created with FTK Imager 8.3.1.6 (Case `HEL-2031-0314`, verify: MD5/SHA1 Match) |
| `evidence/EV01_VOSS-DECK_dd.zip` | The same disk as a raw (dd) image, zipped |
| **EV02_HELION-HMI-07_mem.zip** — [download from SharePoint](https://ioniogr0-my.sharepoint.com/:f:/g/personal/skaragiannis_ionio_gr/IgDik8sm-8NGSJ33ez51rbHoAYAlfslM1x5Vl6hu_-RWVr0?e=DPzvTp) | Physical memory capture (raw, 512 MiB; 172 MiB zipped) of operator station **HELION-HMI-07** (Windows XP SP2 x86). Too large for GitHub, so it is hosted separately |
| `screenshots/` | Reference screenshots: `N*` FTK Imager, `A*` Autopsy, `V01–V05` Volatility 3, `V06–V09` Volatility 2.6, `L*` event logs / Prefetch |
| `generator/` | Python scripts that built the evidence (to reproduce or modify it) |

> **For instructors:** the answers below are inside collapsed **"Answers"** blocks, and the screenshots also show answers. If you want students to work blind, give them only the `evidence/` folder and the questions.

## Evidence hashes (chain of custody)

| Evidence | MD5 | SHA1 |
|---|---|---|
| EV01_VOSS-DECK (raw content) | `87258EF202D7EEEB647D93E525E8D70C` | `A8FBE966A771DCE145AFC111F347998F897E1D81` |
| EV02_HELION-HMI-07_mem.raw | `E89D96359F539CFFFE9CBA964DF9F51A` | `6C92CFF039D7224546E5115DF2BEB808058F6CA0` |

SHA256: EV01 `645E59D2C060E0B9A25D168B13DF36EB25BF3575A55E692F82103A71D80781F3` · EV02 `E046CBEB7728479C6A39D2940B713DE980E7929DEF90CFCBFE0135B0EC53461F`

The EV01 hashes above apply to the **content** of the disk, which is what FTK computes with *Verify Drive/Image*. The `.E01` file itself has a different hash because it holds compressed data and metadata (MD5 of the file: `EC23119C52E9F2DDCFDC40D1B1851E80`, SHA1: `64987B223C2D079DCDCF805931F59587C1189AE8`). For EV02, unzip first and hash the `.raw` file.

## Tools

- **FTK Imager** (4.x/8.x): open the image, hex view, export files, create E01, hashes.
- **Autopsy** 4.2x: ingest with *Recent Activity, Email Parser, EXIF Parser, Extension Mismatch, Embedded File Extractor, Encryption Detection, Interesting Files*.
- **Volatility 3** (`pip install volatility3 yara-python`): detects the memory image automatically. Symbols download on first use, so you need internet. Alternative: **Volatility 2.6** (standalone exe) with profile `WinXPSP2x86`; `imageinfo`, `pslist`, `pstree`, `connscan`, `sockets` and `yarascan` give the same findings as Volatility 3.
- **Event Viewer** (*Open Saved Log*) or `Get-WinEvent -Path`, and **PECmd** / **WinPrefetchView** for Prefetch (Windows 10, MAM-compressed).
- Helpers: **DB Browser for SQLite**, **CyberChef** (Base64/ROT13), **Registry Explorer**, **RegRipper** or **regipy**, a map viewer for GPS.

## Settings you must get right

- **Time zone.** The laptop is set to *W. Europe Standard Time* (UTC+1; daylight saving starts on 30/03, after the incident). In Autopsy, when you add the data source, choose **(GMT+1:00) Europe/Berlin**. FAT32 timestamps are **local time**. The registry, Firefox and Volatility give **UTC**.
- **Memory clock.** HMI-07 has a dead CMOS battery, so its clock shows **2005-06-25**. This is part of the story, not an error.

## Rules for your answers

1. Write every time in **UTC**. Add local time (UTC+1) where it helps.
2. Do not run any file from the evidence. The `.exe` is inert, but the rule still applies.
3. For each answer give: **Finding · Source (path/artifact) · Tool · Time (UTC)**.

---

## Phase 1 — Intake and integrity (≈ 5 min)

1. Open **FTK Imager → File → Add Evidence Item → Image File** → `EV01_VOSS-DECK.E01` (or the `.dd` from `EV01_VOSS-DECK_dd.zip`).
2. Select the evidence and run **File → Verify Drive/Image**. Compare the MD5/SHA1 with the table above.
3. *(Optional, good practice)* Look at how a working copy is made: **File → Create Disk Image → Image File** → source image → **Add… → E01** → Case Number `HEL-2031-0314`, Evidence `EV01`, Examiner (your name) → tick *Verify images after they are created*.

> **Q1.** Do the hashes match? What is the MD5 of EV01?
> **Q2.** Why do we work on a copy (E01) and not on the original?

<details><summary><b>Answers — Phase 1</b></summary>

| # | Answer | Source |
|---|---|---|
| 1 | MD5 `87258EF202D7EEEB647D93E525E8D70C`, SHA1 `A8FBE966A771DCE145AFC111F347998F897E1D81` | FTK Verify |
| 2 | The original stays untouched, the work can be repeated, and E01 stores hashes and case metadata inside the file | — |

![](screenshots/N01_ftk_create_image_source.png) ![](screenshots/N02_ftk_evidence_item_info.png)
![](screenshots/N03_ftk_image_destination.png) ![](screenshots/N04_ftk_create_image.png)
![](screenshots/N05_ftk_e01_verify_match.png) ![](screenshots/N07_ftk_e01_properties.png)

*FTK Create Disk Image (source, case details, E01 destination with verify), Verify result **Match**, and E01 properties.*
</details>

---

## Phase 2 — Disk layout (≈ 5 min)

1. In FTK Imager, expand the evidence. Open **sector 0** in hex view: the partition table starts at offset `0x1BE`, the partition type is at `0x1C2`.
2. Select the volume → **Properties**: *File System, Volume Label, Cluster size, Volume Serial Number*.
3. Confirm from the partition's boot sector (FAT32: `0x0B` bytes/sector, `0x0D` sectors/cluster, `0x43` volume ID, `0x47` label).

> **Q3.** MBR or GPT? What partition type (hex) and at which LBA does it start?
> **Q4.** File system, volume label and serial?
> **Q5.** Cluster size in bytes?
> **Q6.** Are FAT32 timestamps UTC or local? What does this mean for the analysis?

<details><summary><b>Answers — Phase 2</b></summary>

| # | Answer | Source |
|---|---|---|
| 3 | **MBR**, one partition of type **0x0C** (FAT32 LBA) at **LBA 2048** | sector 0 @0x1BE/0x1C2 |
| 4 | **FAT32**, label **VOSSDECK**, serial **2031-C0DE** | FTK Properties / boot sector @0x43, @0x47 |
| 5 | **4096 bytes** (512 × 8) | boot sector @0x0B, @0x0D |
| 6 | **Local time** (UTC+1). Set the time zone in Autopsy correctly, otherwise FAT times are one hour off from the registry and Firefox (UTC) | — |

![](screenshots/N06_ftk_mbr_hex.png) ![](screenshots/N08_ftk_fat32_properties.png) ![](screenshots/N09_ftk_tree.png)

*MBR in hex (table at 0x1BE, type `0C`, `55 AA`); FAT32 properties (cluster 4096, VOSSDECK, 2031-C0DE, **UTC Timestamps: False**); folder tree.*
</details>

---

## Phase 3 — Load into Autopsy (≈ 5 min + ingest time)

1. **New Case** → `HEL-2031-0314`. **Add Data Source → Disk Image or VM File** → `EV01_VOSS-DECK.E01`, **Time zone: (GMT+1:00) Europe/Berlin**.
2. Ingest modules: *Recent Activity, Hash Lookup, File Type Identification, Extension Mismatch Detector, Embedded File Extractor, Picture Analyzer (EXIF), Email Parser, Encryption Detection, Interesting Files Identifier*.
3. While ingest runs, continue with Phase 4 in FTK Imager.

![](screenshots/A01_autopsy_tree.png)

> The Autopsy screenshots in this guide show times in **EET (UTC+2)**, the time zone of the analysis PC. Subtract 2 hours to get UTC. This is why step 1 asks you to set the time zone explicitly.

---

## Phase 4 — System and user (registry) (≈ 8 min)

**Where:** `Windows/System32/config/SYSTEM`, `…/SOFTWARE`, `Users/mvoss/NTUSER.DAT`.
**How:** Autopsy → *Data Artifacts → Operating System Information*; or export the hives (FTK → Export Files) and open them in Registry Explorer / RegRipper / regipy; or select a hive in Autopsy and use the **Application** tab (registry viewer).

| Key | What it gives |
|---|---|
| `SOFTWARE\Microsoft\Windows NT\CurrentVersion` | ProductName, RegisteredOwner/Organization, InstallDate (Unix epoch) |
| `SOFTWARE\…\ProfileList\<SID>` | users and SIDs |
| `SYSTEM\Select` → `ControlSet00X\Control\ComputerName\ComputerName` | computer name |
| `SYSTEM\…\Control\TimeZoneInformation` | time zone |
| `SYSTEM\…\Control\Windows\ShutdownTime` | last shutdown (FILETIME) |
| `SYSTEM\…\Services\Tcpip\Parameters\Interfaces\{…}` | IP, DHCP, domain |

> **Q7.** Computer name, operating system, owner and organisation?
> **Q8.** Install date in UTC (convert InstallDate)?
> **Q9.** SID of user `mvoss`?
> **Q10.** Time zone and last shutdown?
> **Q11.** Laptop IP and DHCP domain name. What do they tell you about where it was last used?

<details><summary><b>Answers — Phase 4</b></summary>

| # | Answer | Source |
|---|---|---|
| 7 | **VOSS-DECK**, Windows 10 Pro 22H2 (build 19045), owner **Mara Voss**, organisation **Arcadia Grid Corp** | SOFTWARE CurrentVersion, SYSTEM ComputerName |
| 8 | InstallDate → **2030-11-02 13:07:31 UTC** | SOFTWARE CurrentVersion |
| 9 | `S-1-5-21-3141592653-2718281828-1618033988-1001` → `C:\Users\mvoss` | ProfileList |
| 10 | *W. Europe Standard Time* (Bias −60); ShutdownTime **2031-03-14 23:12:44 UTC** (15/03 00:12:44 local) | SYSTEM TimeZoneInformation, Control\Windows |
| 11 | **192.168.66.23**, DHCP 192.168.66.1, domain **vosshome.lan** → last connected at home | Tcpip\Interfaces |
</details>

---

## Phase 5 — Devices: USB, printers, Wi-Fi (≈ 10 min)

### 5.1 USB
1. Autopsy → **USB Device Attached** (make, model, serial).
2. Registry: `SYSTEM\…\Enum\USBSTOR\…` (FriendlyName, serial). Under `…\Properties\{83da6326-…}` the values `0064 / 0066 / 0067` hold first install / last connect / removal (FILETIME).
3. `SYSTEM\MountedDevices` → which drive letter each device got (UTF-16 value that contains the serial).
4. `NTUSER.DAT\…\Explorer\MountPoints2` → which **user** saw the volume and with which **label**.
5. Text log: `Windows/INF/setupapi.dev.log` → exact first-connect time (*Section start*, local time).

> **Q12.** Which USB devices were connected? Give make, model and serial.
> **Q13.** Which device is **suspicious** and why? First connect, last connect, removal, drive letter, volume label.
> **Q14.** One of the devices is a mobile phone. When was it connected, and which event of the same evening does it relate to?

### 5.2 Printers
1. `SYSTEM\…\Control\Print\Printers\*` (Name, Port, Location, Description) and `…\Monitors\Standard TCP/IP Port\Ports`.
2. Default printer: `NTUSER.DAT\Software\Microsoft\Windows NT\CurrentVersion\Windows → Device`.
3. Spool files: `Windows/System32/spool/PRINTERS/*.SHD` and `*.SPL`. Open them in **hex/text** view (FTK) and read the UTF-16 fields (user, printer, document) and the PJL content.

> **Q15.** Which printers are installed (name, IP)? Which is the default?
> **Q16.** Which document was printed, when, on which printer, and how many pages? Why does it matter that "SecurePrint" was **not** used?

### 5.3 Wi-Fi networks
1. `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}` → ProfileName, DateCreated/DateLastConnected (**local-time SYSTEMTIME**, 16 bytes).
2. `ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{…}/*.xml`.

> **Q17.** Which Wi-Fi networks has the laptop used? Which two relate to the meeting on 8 March, and which of them was a third person's **phone hotspot**?

<details><summary><b>Answers — Phase 5</b></summary>

| # | Answer | Source |
|---|---|---|
| 12 | SanDisk Cruzer Blade **4C530001231114117432** · Kingston DataTraveler 3.0 **60A44C3FAE22EEB0A9D20057** (company stick, F:) · Samsung / "Kurogane Kphone 9" **R58N91KX2ZB** | USBSTOR / Enum\USB / Autopsy |
| 13 | **SanDisk**: first connect **2031-03-12 20:47:03 UTC** (setupapi 21:47:03 local), last connect **2031-03-13 20:58:40 UTC**, removal **2031-03-13 21:05:10 UTC** · letter **E:** (MountedDevices) · label **NEONDROP** (MountPoints2, setupapi) | SYSTEM, NTUSER, setupapi.dev.log |
| 14 | Phone on 2031-03-08 **22:49:58–22:50:02 UTC** (23:50 local), shortly after the meeting at Ramen Nebula / Kira's hotspot | setupapi, Enum\USB |
| 15 | **HP LaserJet Pro M404dn (Home)** IP_192.168.66.40 (**default**) · **Arcadia-L3-SecurePrint (Bldg C)** IP_10.20.3.50 (badge release, logged by the CSIRT) · Microsoft Print to PDF | Print\Printers, NTUSER Windows\Device |
| 16 | Job 12: **Helion3_U2_RCS_PumpSetpoints.pdf**, 4 pages, user mvoss, on the **Home HP**, **2031-03-10 17:21:40 UTC**. The SPL shows the source `\\10.20.3.15\hmi_share\Unit2\setpoints\RCS_pumps_rev14.pdf`. She avoided the controlled printer, which would have logged the print | spool 00012.SHD/.SPL |
| 17 | VossHome_5G, ARCADIA-CORP (last 2031-03-13 20:40 UTC, at the plant), **RamenNebula_Guest** (08/03 19:52:40 UTC), **k1ra_hotspot** (08/03 20:31:05 → 21:47:19 UTC, *manual*, phone hotspot) | NetworkList, Wlansvc XML |

![](screenshots/A02_autopsy_usb.png)
![](screenshots/N12_ftk_spool_spl.png) ![](screenshots/N13_ftk_spool_shd_hex.png)

*Autopsy USB list (SanDisk / Kingston / phone); spool files with document, user, printer and UNC source.*
</details>

---

## Phase 6 — Web activity (≈ 10 min)

1. Autopsy → **Web History, Web Search, Web Downloads, Web Bookmarks, Web Cookies, Web Form Autofill** (Firefox profile `k7v2neon.default-release`).
2. **Tor Browser:** Autopsy does *not* parse it. Find `places.sqlite` under `Desktop/Tor Browser/…/profile.default/`, export it and open it in DB Browser:
   ```sql
   SELECT datetime(v.visit_date/1000000,'unixepoch') AS utc, p.url, p.title
   FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date;
   ```

> **Q18.** Which search engine does she use? List her searches in time order and group them (money, rival company, technical, legal, after the incident).
> **Q19.** From which URL was `pluck_update_2031.zip` downloaded, and when (UTC)?
> **Q20.** Which cookie shows that the job at Kurogane came through someone's **referral**? Whose?
> **Q21.** What did Firefox save in form fields (form history)?
> **Q22.** (Tor) On which forum did she post, under which username, when, and which profile did she visit? Which "product" did she look at on 22/02?

<details><summary><b>Answers — Phase 6</b></summary>

| # | Answer | Source |
|---|---|---|
| 18 | **SearX** (`searx.cyb`). 14/02: K7 cost → debt relief → Kurogane careers → arcadia east contract renewal → NK News (April vote). 18/02: *windows xp removable media autorun toolbar updater*, *is selling access to your employer a felony*, NK Criminal Code §88b. 08/03: ramen nebula. 14/03: *helion-3 trip cause*, *how to permanently delete files windows forensics*, *does ccleaner remove usb history*, *extradition treaty neo-kessel kurogane free zone* | Web Search/History |
| 19 | `https://drop.nullsector.cyb/f/7QxR2/pluck_update_2031.zip` → `C:\Users\mvoss\Downloads\pluck_update_2031.zip`, **2031-03-12 20:30:44 UTC** | Web Downloads |
| 20 | Cookie on `.kurogane-dyn.cyb`: **talent_ref = KIRA-REF-0314** → Kira referred her | Web Cookies |
| 21 | wallet_address `nx1qv0ss8h3k2j5m7p9r4t6w1y3a0`, drop_code `7QxR2`, email `m.voss@lumen.cyb`, invoice_no `SH-2031-0217` | Web Form Autofill |
| 22 | **chromeDEN** (.onion), post on 2031-02-05 22:30 UTC ("I&C engineer, power sector, need quick credits"), user **v0ss**; inbox message from **k1ra** on 09/02; k1ra's profile: "verified netrunner, 41 contracts"; 22/02: "**GLASSWING – display replay toolkit**"; 13/03 22:59 UTC thread about Helion-3 | Tor places.sqlite (manual) |

![](screenshots/A05_autopsy_web_history.png)
![](screenshots/A06_autopsy_web_downloads.png) ![](screenshots/A07_autopsy_form_autofill.png) ![](screenshots/A12_autopsy_web_cookies.png)
</details>

---

## Phase 7 — Email (≈ 8 min)

1. Autopsy → **E-Mail Messages** (Thunderbird mbox: `AppData/Roaming/Thunderbird/Profiles/…/Mail/mail.lumen.cyb/Inbox` and `Sent`).
2. For each message note From/To, Date, subject, attachments (*Attachments* tab) and the `Received` and `X-Originating-Relay` headers.
3. Autopsy → **Communications** for the contact graph.

> **Q23.** Build a contact table: address → role in the story (family, clinic, work, accomplices, company).
> **Q24.** What is the **motive**? Support it with an email and a document (amount, due date).
> **Q25.** How did she make sure she would be on shift during the maintenance window? (email + document in `Documents`)
> **Q26.** Which photo did she send to Kira, when, and what does its EXIF comment say?
> **Q27.** What did Halden ask in the email of 09:02 local time on 14/03, and what did Mara do **after** it? (combine with Phase 10)
> **Q28.** Which offer does she receive on 14/03 and from whom? How does it link to Q20?

<details><summary><b>Answers — Phase 7</b></summary>

| # | Answer |
|---|---|
| 23 | tobi.voss@lumen.cyb = brother · billing@synapsehealth.cyb = clinic · kira.null@nullsector.cyb = recruiter (relay `nullsector-mx-03`, IP 203.0.113.77) · rook.fixer@blackline.cyb = financer · jun.okafor@arcadia-grid.cyb = supervisor (innocent) · dmitri.halden@arcadia-grid.cyb = CSIRT · talent@kurogane-dyn.cyb = rival company |
| 24 | Debt: Tobias's email of 28/01 (the K4 implant failed) and the clinic's email of 03/02 with invoice **SH-2031-0217: 148,000 CR, due 2031-03-31** (`Documents/Synapse_Invoice…pdf`, also a Web Download) |
| 25 | Email "swap for the 13th?" to Jun (27/02 17:10 UTC) and his reply "roster updated". `Arcadia_ShiftRoster_Mar2031.xlsx`: 13/03 Night + MAINT U2, I&C **M. Voss**, WO-7781 "HMI-07 firmware check" |
| 26 | "photos" → Kira, **2031-03-03 06:01 UTC**, attachment `IMG_20310303_062744.jpg` (control room), UserComment: **"U2 overview - HMI-07 is the 3rd screen"** |
| 27 | 08:02 UTC: Unit 2 tripped at 03:12; the HMI-07 screen showed normal values; **do not delete anything**; hand over USB sticks by 14:00. Afterwards: 09:15–09:16 UTC Recycle Bin, 09:19 PowerShell (Remove-Item, wevtutil cl), 09:22 CCleaner |
| 28 | Kurogane Dynamics, 2031-03-14 10:30 UTC: "Senior Grid Systems Engineer", start 01/04, **full family medical cover (neuroprosthetics)**, "following a recommendation from a mutual contact" = cookie KIRA-REF-0314 |
</details>

---

## Phase 8 — Chat app and crypto wallet (≈ 8 min)

1. `AppData/Roaming/NeonChat/neonchat.db` → DB Browser: tables `contacts`, `messages` (`sent_utc` = Unix epoch).
2. **Deleted messages:** the database has `secure_delete=OFF`. Open the file in **hex** (FTK/HxD) or run `strings` and look for text that does **not** appear in the table.
3. `AppData/Roaming/NeonSync/wallet.json` — transactions.
4. `Pictures/ramen_menu.jpg` — check the file signature (Autopsy *Extension Mismatch*, or hex: `%PDF`).

> **Q29.** What are the chat handles? Who recruited Mara, and when?
> **Q30.** Recover **two** messages deleted from inside the app. What do they say, and why would she want to hide them?
> **Q31.** Wallet transactions: amounts, sender, times (UTC). Do they match the chat?
> **Q32.** Where did the money go? Work out the NEON ↔ CR rate from the invoice.
> **Q33.** What is `ramen_menu.jpg` really, and what does it contain?

<details><summary><b>Answers — Phase 8</b></summary>

| # | Answer |
|---|---|
| 29 | `@v0ss_synth` (Mara), `@kira_null` (k), `@rook` (Rook), `@tobi_v` (Tobi). Kira's first message: **2031-02-09 23:41 UTC** ("saw your post on chromeDEN…") |
| 30 | From the free pages of neonchat.db: **"perfect. bring me a photo of a supervisor badge. for the door-log story."** and **"U2 TRIPPED. everyone screaming. east side is dark. you said nobody gets hurt"**. They prove the request for Okafor's badge and that Mara knew the outcome |
| 31 | +5,000 NEON from `nx1q7rookf9e2k4m0p8w3s6d1z5c` at **2031-03-01 11:58:40Z** ("for the gear - R"), matching the chat at 11:00 UTC and Rook's email; +25,000 NEON at **2031-03-14 03:05:11Z** ("lights out"), matching "25k NEON sent" in the chat at 03:05 UTC |
| 32 | −29,600 NEON → `nx1qsynapse0clinic4k7` at 2031-03-14 11:02:40Z ("SH-2031-0217"). 148,000 / 29,600 = **1 NEON = 5 CR**. Confirmed by the "Invoice … PAID" page (Firefox, 10:02 UTC) |
| 33 | A **PDF** (signature `%PDF`) with a .jpg name: the NeonSync receipt for the 5,000 NEON, TXID `7e1c9a0f…f6a8` |

![](screenshots/A10_autopsy_ext_mismatch.png)

*`ramen_menu.jpg` / `receipt.jpg` flagged as PDF.*
</details>

---

## Phase 9 — Images and geolocation (≈ 7 min)

1. Autopsy → **EXIF Metadata** and **Geolocation** (map).
2. For each photo in `Pictures/Camera Roll` note DateTimeOriginal, device (Make/Model), GPS and **UserComment**.
3. Look for deleted images (Autopsy *Deleted Files* / red X in FTK) and images in the Recycle Bin.

> **Q34.** Which device took the photos? Group them by GPS location (plant / Ramen Nebula / home).
> **Q35.** Whose access badge is in the photo of 26/02? What details (badge ID, clearance) are visible? Why is this serious?
> **Q36.** What does the photo of 14/03 03:47 (local) show, and what does its comment say?
> **Q37.** Recover the deleted `kira_avatar.jpg`. What text is on the image?

<details><summary><b>Answers — Phase 9</b></summary>

| # | Answer |
|---|---|
| 34 | **Kurogane Kphone 9** (Make: Kurogane). Plant, 54.1503 N 12.0811 E: 25/02 cooling towers, 26/02 badge, 03/03 control room. **Ramen Nebula**, 54.0897 N 12.1316 E: 08/03 21:04:55 local, comment "K said look for the pink visor". **Home**, 54.0921 N 12.1032 E: 12/03 USB stick, 14/03 skyline |
| 35 | Badge of **OKAFOR, JUN**, Shift Supervisor Unit 2, **CLEARANCE L4**, **BADGE ID AGC-L4-4471-0932**; comment "J.O. badge - for K". The badge could be cloned or forged, and door logs could be made to point at him |
| 36 | The city at night with the east side **dark**, 2031-03-14 03:47:02 local, comment "east side dark" |
| 37 | `Downloads/kira_avatar.jpg` (deleted): "**k1ra // nullsector**" and "we don't break things. we change what you see." (EXIF Make: NeonLabs) |

![](screenshots/A09_autopsy_exif.png)
![](screenshots/N14_ftk_badge_photo.png) ![](screenshots/N15_ftk_ramen_nebula_photo.png)
![](screenshots/N10_ftk_deleted_kira_avatar.png)
</details>

---

## Phase 10 — Program execution and anti-forensics (≈ 12 min)

| Artifact | Where | Note |
|---|---|---|
| UserAssist | `NTUSER.DAT\…\Explorer\UserAssist\{CEBFF5CD…}\Count` | ROT13 (CyberChef), run count, last run FILETIME @0x3C |
| BAM | `SYSTEM\…\Services\bam\State\UserSettings\<SID>` | last run (Autopsy → *Run Programs*) |
| RunMRU / TypedPaths / WordWheelQuery | `NTUSER.DAT\…\Explorer\…` | Run commands, typed paths, Explorer searches (UTF-16) |
| Terminal Server Client | `NTUSER.DAT\Software\Microsoft\Terminal Server Client` | RDP targets, UsernameHint |
| RecentDocs | `NTUSER.DAT\…\Explorer\RecentDocs` | recent documents |
| LNK (shortcuts) | `AppData/Roaming/Microsoft/Windows/Recent/*.lnk` | target path (including UNC/E:), target times in the header (Autopsy → *Recent Documents*, or LECmd/LnkParse3) |
| Run key | `NTUSER.DAT\…\CurrentVersion\Run` | autostart |
| PowerShell history | `AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt` | commands |
| hosts | `Windows/System32/drivers/etc/hosts` | DNS redirects |
| Recycle Bin | `$Recycle.Bin/<SID>/$I*`, `$R*` | original path + deletion time |
| Deleted FAT entries | entries starting `0xE5` | FTK (red X), Autopsy *Deleted Files* |
| Hidden files | Hidden attribute | FTK Properties → *DOS Attributes* |

> **Q38.** What did she run from drive `E:`, and when (UTC)? Which **two** artifacts prove it?
> **Q39.** Which system did she connect to over RDP, and **with which username**? Why does this also implicate another person?
> **Q40.** What did she search for in Explorer (WordWheelQuery) and type in the address bar (TypedPaths)? Where do the `.lnk` files in `Recent` point? Which one points to a **network share**, and which to files that **no longer exist**?
> **Q41.** Which PowerShell commands show (a) preparing the USB stick, (b) testing the C2 connection, (c) anti-forensics?
> **Q42.** What changed in the `hosts` file, when, and why?
> **Q43.** What is in the Recycle Bin? Full original path, deletion time, content. Why does Autopsy show a **third**, empty entry?
> **Q44.** Recover the **three** files deleted permanently (not via the Recycle Bin). What was in `payload_notes.md`?
> **Q45.** Find the **hidden** file in `AppData/Local/Temp`. Decode it (CyberChef → *From Base64*). What does it reveal?
> **Q46.** Which cleaning program was installed and run on the day of the incident? Did it work? Explain.
> **Q47.** Analyse `pluck_update_2031.zip`: SHA256 of the `.exe` — does it match `README_K.txt`? Which strings (FTK hex / `strings`) show the target, the C2 and how it works?

<details><summary><b>Answers — Phase 10</b></summary>

| # | Answer |
|---|---|
| 38 | `E:\pluck_update_2031.exe` at **2031-03-12 21:03:55 UTC**. **UserAssist** (ROT13 `R:\cyhpx_hcqngr_2031.rkr`, count 1) + **BAM** (`\Device\HarddiskVolume5\pluck_update_2031.exe`). Also confirmed by payload_notes.md ("tested exe on deck once from E:") |
| 39 | RDP to **10.20.3.15** (helion-jmp-02), **UsernameHint `ARCADIA\jokafor`** (mstsc 2031-03-10 16:58:30 UTC); MountPoints2 `##10.20.3.15#hmi_share` at 17:04 UTC. She used Jun Okafor's credentials |
| 40 | WordWheelQuery: `kira`, `pluck`, `setpoints`, `invoice synapse`, `wallet`. TypedPaths: `E:\`, `\\10.20.3.15\hmi_share\Unit2\setpoints`, `…\Downloads\pluck_update_2031`, `C:\Windows\System32\drivers\etc`. **LNK (Recent):** `RCS_pumps_rev14.pdf.lnk` → `\\10.20.3.15\hmi_share\Unit2\setpoints\RCS_pumps_rev14.pdf` (network share; Autopsy shows "No preferred path found"), `NEONDROP (E).lnk` → `E:\`, `pluck_update_2031.exe.lnk` → `E:\pluck_update_2031.exe` (target access 2031-03-12 21:03:55 UTC), `payload_notes.md.lnk` and `kira_instructions.txt.lnk` → deleted files. LNK files survive the deletion of their target |
| 41 | (a) `Expand-Archive`, `Get-FileHash`, `Copy-Item … E:\`, `Set-Volume -NewFileSystemLabel NEONDROP` · (b) `Test-NetConnection relay.nullsector.cyb -Port 8443` · (c) `Remove-Item payload_notes.md`, `Remove-Item …PumpSetpoints.pdf -Force`, `wevtutil cl Security`, `wevtutil cl "Windows PowerShell"`, `Get-PSReadLineOption` (she was checking where the history is stored) |
| 42 | `10.66.6.6 update.pluck-cdn.cyb` and `10.66.6.6 relay.nullsector.cyb` (modified 2031-03-12 20:52:10 UTC). This blocked the beacon when she tested the file on her laptop ("K said do NOT leave this") |
| 43 | `$IK7Q2XA.txt` → `C:\Users\mvoss\Desktop\kira_instructions.txt`, deleted **2031-03-14 09:15:31 UTC** (Kira's step-by-step instructions); `$IW8BRD1.png` → `C:\Users\mvoss\Pictures\whiteboard_plan.png`, **09:16:02 UTC** (attack plan). The third, empty entry is an Autopsy **false positive** caused by `$RK7Q2XA.txt-slack` (the name starts with `$R`). Use it to discuss tool validation |
| 44 | `0xE5` entries: `Desktop/payload_notes.md` (notes: GLASSWING display replay, arm 03:00, kill date 15/03, test from E:, hosts redirect, Rook's advance on 01/03, photo of Jun's badge on 26/02, "TOBI FIRST"), `Downloads/Helion3_U2_RCS_PumpSetpoints.pdf`, `Downloads/kira_avatar.jpg` |
| 45 | `AppData/Local/Temp/~nx7.tmp` (Hidden): `chromeDEN login: v0ss / Tobi-K7-forever!`, part of the NeonSync seed, backup meeting place with Rook "Old Docks 7, back door, Thursdays 23:00" |
| 46 | **CCleaner 7.02** (InstallDate 20310314, BAM/UserAssist 2031-03-14 09:22:07 UTC). It **failed**: USB keys, BAM, UserAssist, Recycle Bin, 0xE5 entries, SQLite free pages and spool files are all still there |
| 47 | SHA256 `27c046326128d8430804aacd4f214ef17d1e88beeece37e1afdbf0e5fb688e5b` = README_K.txt ✔. Strings: `[TRAINING ARTEFACT - NOT EXECUTABLE]`, `PluckUpdater 4.1`, `GLASSWING/2.3`, `relay.nullsector.cyb`, `update.pluck-cdn.cyb`, `HELION3-U2-HMI07`, `SPOOF_DISPLAY+REPLAY_NOMINAL`, `%APPDATA%\Pluck\pluckhost.dll` |

![](screenshots/A03_autopsy_run_programs_bam.png) ![](screenshots/A04_autopsy_recent_documents_lnk.png)
![](screenshots/A08_autopsy_recycle_bin.png) ![](screenshots/A11_autopsy_installed_programs.png)
![](screenshots/N11_ftk_deleted_payload_notes.png) ![](screenshots/N16_ftk_dropper_hex_strings.png)
</details>

---

## Phase 11 — Event logs and Prefetch (≈ 12 min)

**Where:** `Windows/System32/winevt/Logs/*.evtx` and `Windows/Prefetch/*.pf`. Export them (FTK → *Export Files*, or Autopsy → *Extract File(s)*).

**Event logs:** Event Viewer → *Action → Open Saved Log…*, or PowerShell (times in UTC):
```powershell
Get-WinEvent -Path .\System.evtx -Oldest |
  Select-Object @{n='UTC';e={$_.TimeCreated.ToUniversalTime()}}, Id, ProviderName, Message | Format-Table -Wrap
```
> PowerShell event 4104 may show an empty message. Open **Details → XML** (field `ScriptBlockText`) or use `$_.ToXml()`.

**Prefetch:** Windows 10 Prefetch files are compressed (signature `MAM`). Use Autopsy → *Run Programs* (comment "Prefetch File"), `PECmd.exe -d .\Prefetch --csv .` (Eric Zimmerman) or WinPrefetchView. Look at *run count*, *last run times* (up to 8), *volume serial* and the list of *files referenced*.

> **Q48.** Which log files exist? Which one is **empty**, and why? Which event in `System.evtx` explains it (ID, UTC time, user)?
> **Q49.** What is in `Security.evtx`? What is its **first** event, what does it mean, who caused it and when? Does it match the PowerShell history?
> **Q50.** The Security log was cleared. Which **other** log reveals the RDP session of 10/03? Which event ID gives the server, and which gives a **hash of the username**? Compute `Base64(SHA256(UTF-16LE("ARCADIA\jokafor")))` (CyberChef: *Encode text UTF-16LE → SHA2-256 → From Hex → To Base64*) and confirm which account was used.
> **Q51.** From `Microsoft-Windows-Partition%4Diagnostic.evtx` (event 1006): when was the SanDisk connected and disconnected (serial, capacity)? Does it agree with the registry (Phase 5)?
> **Q52.** From `System.evtx`: when did the laptop start and shut down (Kernel-General 12/13, EventLog 6005/6006)? Was it **on** at the time of the trip (14/03 02:12 UTC)? Which 6013 event shows this, and what uptime does it report?
> **Q53.** Which commands were logged in `Microsoft-Windows-PowerShell%4Operational.evtx` (4104)? Why couldn't Mara erase them?
> **Q54.** Prefetch: how many times and when did `PLUCK_UPDATE_2031.EXE` run? From which **volume** (device path, serial), and how does it differ from C:? Which **two** registry artifacts (Phase 10) show the same execution from removable media? Which files on C: did it touch?
> **Q55.** Prefetch: which files loaded by `POWERSHELL.EXE` implicate Mara? What does `WEVTUTIL.EXE-*.pf` prove (run count, times, files)?

<details><summary><b>Answers — Phase 11</b></summary>

| # | Answer | Source |
|---|---|---|
| 48 | Six logs: `System`, `Security`, `Windows PowerShell`, `Microsoft-Windows-TerminalServices-RDPClient%4Operational`, `Microsoft-Windows-Partition%4Diagnostic`, `Microsoft-Windows-PowerShell%4Operational`. **Empty: `Windows PowerShell.evtx`** → System **104** (Microsoft-Windows-Eventlog) "The Windows PowerShell log file was cleared", **2031-03-14 09:19:52 UTC**, SubjectUserName **mvoss** | System.evtx |
| 49 | First event: **1102 "The audit log was cleared"**, **2031-03-14 09:19:50 UTC**, Account **mvoss**, SID `…-1001`. After it only 4624 (type 7, unlock) at 10:58:03 and 22:18:40, 4634 at 11:40:11, 4647 (logoff) at 23:12:30 UTC. Matches `wevtutil cl Security` in ConsoleHost_history and the 4104 at 09:19:49 | Security.evtx |
| 50 | **RDPClient/Operational** (not cleared): **1024** "trying to connect to the server (**10.20.3.15**)" **2031-03-10 16:58:31 UTC**; **1029** `Base64(SHA256(UserName)) = aiaH0B1G+zWaGw/LfvDn0yHmLmY1DO6LoD2Cn6rQ+6c=` = `ARCADIA\jokafor`; 1027 (domain ARCADIA, session 3) 16:58:41; 1026 disconnect 17:26:02. For comparison, the session of 20/02 to `helion-jmp-02.arcadia.local` has hash `rPveCvfxZWHS6+jw09SQ+ilNifX9GTBTM4ylUquVfd8=` = `ARCADIA\mvoss` (her own account) | RDPClient evtx + CyberChef |
| 51 | Event 1006, SanDisk Cruzer Blade, SN `4C530001231114117432`, 16,008,609,792 bytes: connected **2031-03-12 20:47:03**, disconnected 21:44:50 (Capacity 0); again **2031-03-13 20:58:40** → disconnected **21:05:10** UTC. Agrees with USBSTOR 0064/0066/0067. (Kingston: 09/01 07:02–07:33, 11/03 07:15–07:31) | Partition/Diagnostic evtx |
| 52 | 16 sessions (12/6005 – 6006/13). The last one: boot **2031-03-13 20:30 UTC** (21:30 local) → shutdown **2031-03-14 23:12:44**. **Yes, it was on** during the trip. Event 6013 at **2031-03-14 11:00 UTC**: "The system uptime is **52200** seconds" (= 14.5 hours since 20:30) | System.evtx |
| 53 | 4104 (Warning): 12/03 20:50:14 `Get-FileHash …pluck_update_2031.exe`, 20:52:40 `Set-Volume … NEONDROP`, 20:55:02 `Test-NetConnection relay.nullsector.cyb -Port 8443`; 14/03 09:19:31 `Remove-Item …PumpSetpoints.pdf -Force`, 09:19:49 `wevtutil cl Security`, 09:19:51 `wevtutil cl "Windows PowerShell"`, 09:19:58 `Get-PSReadLineOption`. She cleared the **classic** "Windows PowerShell" log, not the **Operational** one | PowerShell/Operational evtx |
| 54 | `PLUCK_UPDATE_2031.EXE-7679009B.pf`: **1 run**, **2031-03-12 21:03:55 UTC**; volume `\VOLUME{01dee0c4a1b2c000-7a1c2031}`, serial **7A1C2031** (C: is `…-1a3c5e7f`, serial 1A3C5E7F) → removable drive E:. Same execution in **UserAssist** `E:\pluck_update_2031.exe` + **BAM** `\Device\HarddiskVolume5\…`. From C: it loaded, among others, `\WINDOWS\SYSTEM32\DRIVERS\ETC\HOSTS` and `WINHTTP.DLL` | Prefetch |
| 55 | `POWERSHELL.EXE-4EC7876B.pf`: 9 runs, last **2031-03-14 09:19:20 UTC**; files: `\USERS\MVOSS\DOWNLOADS\PLUCK_UPDATE_2031\PLUCK_UPDATE_2031.EXE`, `…\README_K.TXT`, `…\CONSOLEHOST_HISTORY.TXT`. `WEVTUTIL.EXE-6980B4AD.pf`: **2 runs**, 09:19:49 and 09:19:51 UTC, referencing `SECURITY.EVTX` and `WINDOWS POWERSHELL.EVTX` → proves the log clearing even without the PowerShell history. Also `CCLEANER64.EXE` (1×, 09:22:07) and `MSTSC.EXE` (6×, last 10/03 16:58:30) | Prefetch |

![](screenshots/L01_evtx_security_1102.png) ![](screenshots/L02_evtx_system_104_6013.png)
![](screenshots/L03_evtx_rdpclient.png) ![](screenshots/L04_evtx_powershell_4104.png)
![](screenshots/L05_prefetch_libscca.png)

*`L*` and `V06–V09` are command output rendered as images, not screen captures.*
</details>

---

## Phase 12 — HMI-07 memory analysis with Volatility (≈ 15 min)

Download `EV02_HELION-HMI-07_mem.zip` from [SharePoint](https://ioniogr0-my.sharepoint.com/:f:/g/personal/skaragiannis_ionio_gr/IgDik8sm-8NGSJ33ez51rbHoAYAlfslM1x5Vl6hu_-RWVr0?e=DPzvTp) and unzip it first.

```bash
vol -f EV02_HELION-HMI-07_mem.raw windows.info
vol -f EV02_HELION-HMI-07_mem.raw windows.pslist
vol -f EV02_HELION-HMI-07_mem.raw windows.pstree
vol -f EV02_HELION-HMI-07_mem.raw windows.cmdline
vol -f EV02_HELION-HMI-07_mem.raw windows.getsids --pid <PID>
vol -f EV02_HELION-HMI-07_mem.raw windows.dlllist --pid <PID>
vol -f EV02_HELION-HMI-07_mem.raw windows.filescan | grep -i pluck
vol -f EV02_HELION-HMI-07_mem.raw windows.vadyarascan --yara-string "GLASSWING"
vol -f EV02_HELION-HMI-07_mem.raw windows.vadyarascan --yara-rules "rule w { strings: $a = \"replay\" wide nocase condition: $a }"
vol -f EV02_HELION-HMI-07_mem.raw windows.memmap --pid <PID> --dump      # then run strings on the .dmp
```

**Volatility 2.6 (alternative, tested):** find the profile first, then pass it to every command:
```
volatility_2.6_win64_standalone.exe -f EV02_HELION-HMI-07_mem.raw imageinfo
volatility_2.6_win64_standalone.exe -f EV02_HELION-HMI-07_mem.raw --profile=WinXPSP2x86 pslist
volatility_2.6_win64_standalone.exe -f EV02_HELION-HMI-07_mem.raw --profile=WinXPSP2x86 pstree
volatility_2.6_win64_standalone.exe -f EV02_HELION-HMI-07_mem.raw --profile=WinXPSP2x86 connscan
volatility_2.6_win64_standalone.exe -f EV02_HELION-HMI-07_mem.raw --profile=WinXPSP2x86 sockets
volatility_2.6_win64_standalone.exe -f EV02_HELION-HMI-07_mem.raw --profile=WinXPSP2x86 yarascan -Y "GLASSWING"
volatility_2.6_win64_standalone.exe -f EV02_HELION-HMI-07_mem.raw --profile=WinXPSP2x86 yarascan -p <PID> -Y "nullsector"
```
On XP, `connscan` also lists closed connections with their PID. Compare with `netscan` in Volatility 3; the results should agree.

> **Q56.** OS/version and `SystemTime` of the memory image. Why is the date not 2031? (A document in EV01 explains it.)
> **Q57.** Which process captured the memory, and with which command? Who is its parent?
> **Q58.** Which "Pluck" processes exist? Which one is active, who started it (PPID) and with which argument? Which ones lived only a few seconds?
> **Q59.** Under which user account does the suspicious process run (getsids)?
> **Q60.** Which process holds the string `GLASSWING`? Extract the **whole** configuration (operator, C2 primary/fallback, target, mode, arm time, kill date).
> **Q61.** Which config field links the HMI-07 memory **to the USB stick** from EV01? Which field links it to Mara's **user/computer**?
> **Q62.** Find the implant's log. When was it armed, and when was the trip recorded?
> **Q63.** Which **UTF-16** string describes what it did to the operator's screen? (you need `wide`)
> **Q64.** What traces are in `iexplore.exe`? (URLs, Host header, X-GW-Op)

<details><summary><b>Answers — Phase 12</b></summary>

| # | Answer |
|---|---|
| 56 | Windows XP SP2 x86 (build 2600.xpsp_sp2_gdr.050301-1519), SystemTime **2005-06-25 16:58:47 UTC**. Explained in `Helion3_U2_IC_Notes.docx`: "HMI-07 CMOS battery dead - clock resets to 2005" |
| 57 | **dd.exe PID 4012**, `dd if=\\.\PhysicalMemory of=c:\xp-laptop-2005-06-25.img conv=noerror`, parent **cmd.exe PID 2624** (← explorer 1812) = Halden's capture |
| 58 | **PluckSvr.exe PID 944**, PPID **740** (svchost -k DcomLaunch), cmdline `… PluckSvr.exe" -Embedding` (COM server); PluckTray 2740 (active), PluckUpdater **3076** (16:51:15–16:51:30) and **1916** (16:51:40–16:53:49), PluckTray 3256/3100 which exited at once; iexplore 2392 started at 16:51:02 |
| 59 | **Sarah** — `S-1-5-21-1957994488-484763869-854245398-1006` |
| 60 | PID **944** (PluckSvr.exe). `operator = KIRA (nullsector)` · `c2_primary = wss://relay.nullsector.cyb:8443/gw` · `c2_fallback = http://update.pluck-cdn.cyb/glasswing/beacon` · `beacon_jitter = 300s/40%` · `target_tag = HELION3-U2-HMI07` · `mode = SPOOF_DISPLAY+REPLAY_NOMINAL` · `arm_time = 03:00 local (maintenance window)` · `kill_date = 2031-03-15T00:00Z` · `exfil_key = 9f3c-ROOK-NEON-77a1` |
| 61 | `src_media = USBSTOR\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\4C530001231114117432&0` = **same serial** as in the VOSS-DECK SYSTEM hive; `staged_by = mvoss@VOSS-DECK`; `dropper = E:\pluck_update_2031.exe` |
| 62 | `GLASSWING::log 03:00:04 armed \| 03:11:52 replay active \| 03:12:07 HMI07 display != field \| 03:12:09 UNIT2 TRIP observed \| 03:12:30 self-delete scheduled` |
| 63 | UTF-16: "**GLASSWING:: replay buffer loaded (Unit2 nominal telemetry, 600s loop) - operator display frozen**" (again PID 944; needs `wide`) |
| 64 | PID **2392** iexplore.exe: `http://update.pluck-cdn.cyb/glasswing/beacon?id=HMI07&ver=2.3&st=armed`, UTF-16 `http://update.pluck-cdn.cyb/pluck/4.1/PluckUpdater_4.1.exe`, `Host: relay.nullsector.cyb`, `User-Agent: PluckUpdater/4.1`, **`X-GW-Op: KIRA`** |

Quick checks:
```bash
vol -f EV02_HELION-HMI-07_mem.raw windows.vadyarascan --yara-string "GLASSWING"         # → PID 944 (4 hits)
vol -f EV02_HELION-HMI-07_mem.raw windows.vadyarascan --yara-string "4C530001231114117432"
vol -f EV02_HELION-HMI-07_mem.raw windows.vadyarascan --yara-string "nullsector" --pid 2392
vol -f EV02_HELION-HMI-07_mem.raw windows.getsids --pid 944                            # → Sarah
```
`windows.malfind` finds nothing in PID 944. That is expected: the implant lives inside a legitimate (trojanised) process, so there is no injected code to flag. Good discussion point: a clean malfind does not mean a clean system.

![](screenshots/V01_vol_info.png) ![](screenshots/V02_vol_pstree_pluck.png)
![](screenshots/V03_vol_getsids_944.png) ![](screenshots/V04_vol_vadyarascan_glasswing.png)
![](screenshots/V05_vol_vadyarascan_iexplore.png)
![](screenshots/V06_vol2_imageinfo.png) ![](screenshots/V07_vol2_pstree.png)
![](screenshots/V08_vol2_connscan.png) ![](screenshots/V09_vol2_yarascan.png)
</details>

---

## Phase 13 — Correlation and report (≈ 10 min)

> **Q65.** Build a UTC timeline from 28/01 to 15/03: at least 20 events, each with its source (disk or memory).
> **Q66.** People: Mara, Kira, Rook, Kurogane, Tobias, Jun Okafor, Halden. Who did what? Who is **innocent but exposed**?
> **Q67.** Which findings show **intent** (planning), and which show **consciousness of guilt**?
> **Q68.** Write a 150–200 word conclusion: what happened, who, how, why, on what evidence — and what you **cannot** prove from the data you have.

<details><summary><b>Answers — Phase 13</b></summary>

**Q65 — Timeline (UTC)**

| Time (UTC) | Event | Source |
|---|---|---|
| 2030-11-02 13:07 | Windows installed | SOFTWARE |
| 2031-01-28 18:10 | Tobias: the K4 implant has failed | email |
| 2031-02-03 09:00 | Clinic invoice 148,000 CR | email, PDF |
| 2031-02-05 22:30 | "need quick credits" post on chromeDEN (v0ss) | Tor |
| 2031-02-09 21:15 / 23:41 | Kira: email → first NeonChat contact | email, chat |
| 2031-02-14 20:00–20:18 | Searches: K7, debt, Kurogane, Arcadia contract | Firefox |
| 2031-02-18 19:05 / 21:40–21:47 | HMI-07 notes (XP + Pluck); autorun and legal searches | docx, Firefox |
| 2031-02-21 23:10 | Views "GLASSWING toolkit" on Tor | Tor |
| 2031-02-26 07:14 | Photo of Jun Okafor's badge | EXIF |
| 2031-02-27 17:10 | Asks Jun for the 13/03 shift | email, xlsx |
| 2031-03-01 11:58 | +5,000 NEON from Rook | wallet, email, chat, ramen_menu.jpg |
| 2031-03-03 05:27 / 06:01 | Control-room photo → email to Kira | EXIF, email |
| 2031-03-08 19:52–21:47 | Ramen Nebula: guest Wi-Fi, photo 20:04, k1ra hotspot | NetworkList, EXIF, ics |
| 2031-03-08 22:50 | Phone connected via USB | setupapi |
| 2031-03-10 16:58 / 17:04 / 17:21 | RDP as jokafor → hmi_share → setpoints printed at home | NTUSER, spool |
| 2031-03-12 20:30:44 | pluck_update_2031.zip downloaded | Firefox |
| 2031-03-12 20:47:03 | SanDisk NEONDROP (E:) first connected | setupapi, USBSTOR |
| 2031-03-12 20:52 | hosts file changed | FAT mtime |
| 2031-03-12 21:03:55 | E:\pluck_update_2031.exe run on the laptop (test) | UserAssist, BAM |
| 2031-03-13 20:40 | Laptop on ARCADIA-CORP (at the plant) | NetworkList |
| 2031-03-13 20:58–21:05 | SanDisk in the laptop for the last time | USBSTOR 0066/0067 |
| 2031-03-13 21:44 | "it's in. HMI-07 took the 'update'" | chat |
| 2031-03-14 02:00:04 | GLASSWING armed (03:00 local) | memory PID 944 |
| 2031-03-14 02:12:09 | UNIT2 TRIP | memory + Halden email |
| 2031-03-14 02:21 | "U2 TRIPPED…" (deleted) | neonchat free pages |
| 2031-03-14 02:47 | Photo "east side dark" | EXIF |
| 2031-03-14 03:05:11 | +25,000 NEON | wallet, chat |
| 2031-03-14 08:02 | Halden's evidence-preservation notice | email |
| 2031-03-14 08:40–08:47 | Searches: deletion / CCleaner / extradition | Firefox |
| 2031-03-14 09:15–09:22 | Recycle Bin → PowerShell (Remove-Item, wevtutil) → CCleaner | $I, BAM, history |
| 2031-03-14 09:19:49–51 | WEVTUTIL runs → 09:19:50 Security 1102 → 09:19:52 System 104 | Prefetch, evtx |
| 2031-03-14 10:02 / 10:10 / 10:30 | Clinic paid → "it's paid" → Kurogane offer | wallet, email |
| 2031-03-14 11:00 | Event 6013, uptime 52200 s | System.evtx |
| 2031-03-14 22:50 | `letter_to_tobias.txt` | FAT |
| 2031-03-14 23:12 | Last shutdown | ShutdownTime |

**Q66 — People:** Mara = the one who carried it out (insider threat). Kira = handler/recruiter, GLASSWING operator. Rook = financer. Kurogane = likely sponsor/beneficiary (referral + job offer; motive: the power contract). Tobias = the motive, not a participant. **Jun Okafor = innocent but exposed** (badge photo, RDP under his name, shift swap). Halden = investigator.

**Q67 — Intent:** searches on USB autorun and legal consequences, shift swap, badge and control-room photos, NEONDROP label, hash check, test run with hosts redirect, the whiteboard plan. **Consciousness of guilt:** deletions after the preservation notice, CCleaner, `wevtutil cl`, searches on deletion and extradition, deleted chat messages, the letter to Tobias ("I did something tonight that I can't undo").

**Q68 — What the evidence does NOT prove:** that the USB stick was physically plugged into HMI-07 is shown only by the memory image and the chat. There are no HMI logs and no camera footage. Kurogane's involvement is **indirect** (referral cookie and job offer). The real identities behind Kira and Rook are unknown. The GLASSWING code is not in the evidence; only its configuration and log in memory.
</details>

---

## Instructor notes

- **Traps:** (1) FAT times are local, registry and Firefox are UTC; (2) Autopsy does not parse Tor; (3) the deleted chat messages exist only in SQLite free pages; (4) the implant string also exists in UTF-16; (5) the 2005 date in memory is on purpose; (6) the third Recycle Bin entry is an Autopsy false positive.
- **Grading:** 68 questions, 1 point each. Q65–Q68 count ×3 (synthesis).
- **Extensions:** have students convert the raw `.dd` of EV01 to E01 in FTK and verify the hashes. Have them write a YARA rule that matches both the ASCII and the UTF-16 form of the implant string.

### Student checklist
- [ ] Hashes verified · time zone set
- [ ] Registry: system, user, USB, printers, Wi-Fi, execution
- [ ] Web (Firefox + Tor by hand), email, chat (with deleted messages), wallet
- [ ] EXIF/GPS, extension mismatch, deleted/hidden files, Recycle Bin
- [ ] Event logs (System, Security, RDPClient, Partition, PowerShell) and Prefetch
- [ ] Volatility: processes, SIDs, yarascan (ASCII + wide)
- [ ] Disk ↔ memory correlation (USB serial, user, C2)
- [ ] UTC timeline and final report

## Reproducing the evidence

The `generator/` folder (Python 3.11, Windows, no admin rights needed) contains:
`gen_hives.py` (registry hives via `RegLoadAppKey`), `build_case.py` + `gen_content.py` + `fat32.py` (disk image), `inject_mem.py` (places the clues in memory), `evtx.py` + `gen_evtx.py` (event logs, checked with `Get-WinEvent` and python-evtx), `prefetch.py` + `gen_prefetch.py` (Prefetch v30/MAM, checked with libscca and Autopsy), `fix_lnk.py` (LNK files). The memory image is based on the public Volatility Foundation sample `win-xp-laptop-2005-06-25.img`.

## Image and data licences

**Photos (Wikimedia Commons), embedded in EV01 with changes.** The photos were resized, some were colour-graded (neon), and **fictional** EXIF/GPS metadata was added for the scenario. They do not show the fictional Helion-3 plant.

| File in the evidence | Original | Author | Licence |
|---|---|---|---|
| `IMG_20310225_174012.jpg` | [Bell Bend Nuclear Power Plant cooling towers from the east](https://commons.wikimedia.org/wiki/File:Bell_Bend_Nuclear_Power_Plant_cooling_towers_from_the_east.JPG) | Jakec | CC BY-SA 3.0 |
| `IMG_20310303_062744.jpg` (and the email attachment) | [Control Room of Chernobyl Nuclear Power Plant Unit 3](https://commons.wikimedia.org/wiki/File:Control_Room_of_Chernobyl_Nuclear_Power_Plant_Unit_3.jpg) | IAEA Imagebank | CC BY-SA 2.0 |
| `IMG_20310308_210455.jpg` | [(2005) Neon Reflections](https://commons.wikimedia.org/wiki/File:(2005)_Neon_Reflections_(5704607800).jpg) | Diego Torres Silvestre | CC BY 2.0 |

Modified versions of CC BY-SA works are shared under the same licence (CC BY-SA).

**Synthetic images.** `IMG_20310226_081433.jpg` (access badge), `IMG_20310312_214001.jpg` (USB stick), `IMG_20310314_034702.jpg` (skyline), `whiteboard_plan.png` and `kira_avatar.jpg` were generated with Python/PIL for the scenario.

**Memory image.** EV02 is based on the public Volatility Foundation sample `win-xp-laptop-2005-06-25.img` (https://downloads.volatilityfoundation.org/volatility3/images/). Fictional scenario strings were added to unused memory regions of processes PID 944 and PID 2392. Everything else in the sample (processes, the "Sarah" account, etc.) comes from the original.

---

<a id="ελληνικά"></a>

# Ελληνικά

## Η υπόθεση

> **Neo-Kessel, 14 Μαρτίου 2031, 03:12 τοπική ώρα.** Η Μονάδα 2 του πυρηνικού σταθμού **Helion-3** (Arcadia Grid Corp) σταμάτησε αυτόματα (reactor trip). Τα συστήματα ασφαλείας λειτούργησαν σωστά, όμως η ανατολική πλευρά της πόλης έμεινε χωρίς ρεύμα για ώρες. Στον έλεγχο που ακολούθησε φάνηκε ότι η οθόνη του χειριστή στον σταθμό **HMI-07** έδειχνε κανονικές τιμές, ενώ τα όργανα πεδίου έδειχναν απόκλιση.
>
> Ο επικεφαλής της CSIRT, **Dmitri Halden**, απομόνωσε το HMI-07 και πήρε αντίγραφο της μνήμης του (**EV02**). Η έρευνα στράφηκε στο προσωπικό οργάνων και αυτοματισμών (I&C) που είχε βάρδια στο παράθυρο συντήρησης. Στις 15/03 κατασχέθηκε το προσωπικό laptop της μηχανικού **Mara Voss** (**EV01**).
>
> **Η αποστολή σας:** να βρείτε αν και πώς συμμετείχε η Mara Voss, με ποιους συνεργάστηκε, ποιο ήταν το κίνητρό της, τι έκανε και τι προσπάθησε να κρύψει. Κάθε συμπέρασμα στηρίζεται σε **artifact + διαδρομή + χρονοσφραγίδα (UTC)**.

**Όλα στην υπόθεση είναι φανταστικά:** πρόσωπα, εταιρείες, domains `.cyb`, διευθύνσεις, πορτοφόλια και το «κακόβουλο» GLASSWING. Τα τεκμήρια δεν περιέχουν λειτουργικό κώδικα ούτε τεχνικές επίθεσης σε πραγματικά συστήματα. Το `pluck_update_2031.exe` είναι **αδρανές**: περιέχει μόνο την υπογραφή `MZ`, κείμενο και τυχαία bytes. Δεν εκτελείται.

**Διάρκεια:** περίπου 90–105 λεπτά για το μέρος των φοιτητών.

## Τι περιέχει ο φάκελος

| Διαδρομή | Τι είναι |
|---|---|
| `evidence/EV01_VOSS-DECK.E01` (+ `.E01.txt`) | Εικόνα δίσκου του laptop **VOSS-DECK** της Mara Voss (512 MiB, MBR + FAT32) σε μορφή E01, φτιαγμένη με FTK Imager 8.3.1.6 (Case `HEL-2031-0314`, verify: MD5/SHA1 Match) |
| `evidence/EV01_VOSS-DECK_dd.zip` | Ο ίδιος δίσκος σε μορφή raw (dd), συμπιεσμένος |
| **EV02_HELION-HMI-07_mem.zip** — [λήψη από SharePoint](https://ioniogr0-my.sharepoint.com/:f:/g/personal/skaragiannis_ionio_gr/IgDik8sm-8NGSJ33ez51rbHoAYAlfslM1x5Vl6hu_-RWVr0?e=DPzvTp) | Αντίγραφο φυσικής μνήμης (raw, 512 MiB· 172 MiB συμπιεσμένο) του σταθμού χειριστή **HELION-HMI-07** (Windows XP SP2 x86). Είναι πολύ μεγάλο για το GitHub, γι' αυτό φιλοξενείται χωριστά |
| `screenshots/` | Στιγμιότυπα αναφοράς: `N*` FTK Imager, `A*` Autopsy, `V01–V05` Volatility 3, `V06–V09` Volatility 2.6, `L*` event logs / Prefetch |
| `generator/` | Τα scripts Python που έφτιαξαν τα τεκμήρια (για αναπαραγωγή ή αλλαγές) |

> **Για τον διδάσκοντα:** οι απαντήσεις βρίσκονται μέσα στα κλειστά πλαίσια **«Απαντήσεις»** κάθε φάσης. Και τα screenshots δείχνουν απαντήσεις. Αν θέλετε οι φοιτητές να δουλέψουν χωρίς βοήθεια, δώστε τους μόνο τα τεκμήρια και τις ερωτήσεις.

## Hashes τεκμηρίων (chain of custody)

| Τεκμήριο | MD5 | SHA1 |
|---|---|---|
| EV01_VOSS-DECK (περιεχόμενο raw) | `87258EF202D7EEEB647D93E525E8D70C` | `A8FBE966A771DCE145AFC111F347998F897E1D81` |
| EV02_HELION-HMI-07_mem.raw | `E89D96359F539CFFFE9CBA964DF9F51A` | `6C92CFF039D7224546E5115DF2BEB808058F6CA0` |

SHA256: EV01 `645E59D2C060E0B9A25D168B13DF36EB25BF3575A55E692F82103A71D80781F3` · EV02 `E046CBEB7728479C6A39D2940B713DE980E7929DEF90CFCBFE0135B0EC53461F`

Τα hash του EV01 αφορούν το **περιεχόμενο** του δίσκου, δηλαδή αυτό που υπολογίζει το FTK με *Verify Drive/Image*. Το ίδιο το αρχείο `.E01` έχει άλλο hash, επειδή περιέχει συμπιεσμένα δεδομένα και μεταδεδομένα (MD5 αρχείου: `EC23119C52E9F2DDCFDC40D1B1851E80`, SHA1: `64987B223C2D079DCDCF805931F59587C1189AE8`). Για το EV02, αποσυμπιέστε πρώτα και υπολογίστε το hash του `.raw`.

## Εργαλεία

- **FTK Imager** (4.x/8.x): άνοιγμα εικόνας, προβολή hex, εξαγωγή αρχείων, δημιουργία E01, hashes.
- **Autopsy** 4.2x: ingest με *Recent Activity, Email Parser, EXIF Parser, Extension Mismatch, Embedded File Extractor, Encryption Detection, Interesting Files*.
- **Volatility 3** (`pip install volatility3 yara-python`): αναγνωρίζει μόνο του την εικόνα μνήμης. Την πρώτη φορά κατεβάζει σύμβολα, άρα χρειάζεται internet. Εναλλακτικά **Volatility 2.6** (standalone exe) με profile `WinXPSP2x86`· τα `imageinfo`, `pslist`, `pstree`, `connscan`, `sockets` και `yarascan` δίνουν τα ίδια ευρήματα με το Volatility 3.
- **Event Viewer** (*Open Saved Log*) ή `Get-WinEvent -Path`, και **PECmd** / **WinPrefetchView** για τα Prefetch (Windows 10, συμπίεση MAM).
- Βοηθητικά: **DB Browser for SQLite**, **CyberChef** (Base64/ROT13), **Registry Explorer**, **RegRipper** ή **regipy**, ένας χάρτης για τις συντεταγμένες GPS.

## Ρυθμίσεις που πρέπει να γίνουν σωστά

- **Ζώνη ώρας.** Το laptop είναι ρυθμισμένο σε *W. Europe Standard Time* (UTC+1· η θερινή ώρα ξεκινά στις 30/03, μετά το συμβάν). Στο Autopsy, όταν προσθέτετε το data source, επιλέξτε **(GMT+1:00) Europe/Berlin**. Οι χρονοσφραγίδες του FAT32 είναι σε **τοπική ώρα**. Το registry, ο Firefox και το Volatility δίνουν **UTC**.
- **Ρολόι μνήμης.** Η μπαταρία CMOS του HMI-07 έχει τελειώσει, οπότε το ρολόι του δείχνει **2005-06-25**. Αυτό είναι μέρος του σεναρίου, όχι λάθος.

## Κανόνες για τις απαντήσεις

1. Γράφετε όλες τις ώρες σε **UTC**. Προσθέστε και την τοπική (UTC+1) όπου βοηθά.
2. Μην εκτελέσετε κανένα αρχείο από τα τεκμήρια. Το `.exe` είναι αδρανές, αλλά ο κανόνας ισχύει.
3. Σε κάθε απάντηση γράψτε: **Εύρημα · Πηγή (διαδρομή/artifact) · Εργαλείο · Ώρα UTC**.

---

## Φάση 1 — Παραλαβή και ακεραιότητα (≈ 5′)

1. Ανοίξτε **FTK Imager → File → Add Evidence Item → Image File** → `EV01_VOSS-DECK.E01` (ή το `.dd` από το `EV01_VOSS-DECK_dd.zip`).
2. Επιλέξτε το τεκμήριο και τρέξτε **File → Verify Drive/Image**. Συγκρίνετε MD5/SHA1 με τον πίνακα παραπάνω.
3. *(Προαιρετικά, καλή πρακτική)* Δείτε πώς φτιάχνεται αντίγραφο εργασίας: **File → Create Disk Image → Image File** → εικόνα πηγής → **Add… → E01** → Case Number `HEL-2031-0314`, Evidence `EV01`, Examiner (το όνομά σας) → τσεκάρετε *Verify images after they are created*.

> **Ερ. 1.** Ταιριάζουν τα hash; Ποιο είναι το MD5 του EV01;
> **Ερ. 2.** Γιατί δουλεύουμε σε αντίγραφο (E01) και όχι στο πρωτότυπο;

<details><summary><b>Απαντήσεις — Φάση 1</b></summary>

| # | Απάντηση | Πηγή |
|---|---|---|
| 1 | MD5 `87258EF202D7EEEB647D93E525E8D70C`, SHA1 `A8FBE966A771DCE145AFC111F347998F897E1D81` | FTK Verify |
| 2 | Το πρωτότυπο μένει ανέγγιχτο, η ανάλυση μπορεί να επαναληφθεί, και το E01 κρατά μέσα του τα hash και τα στοιχεία της υπόθεσης | — |

![](screenshots/N01_ftk_create_image_source.png) ![](screenshots/N02_ftk_evidence_item_info.png)
![](screenshots/N03_ftk_image_destination.png) ![](screenshots/N04_ftk_create_image.png)
![](screenshots/N05_ftk_e01_verify_match.png) ![](screenshots/N07_ftk_e01_properties.png)

*FTK Create Disk Image (πηγή, στοιχεία υπόθεσης, προορισμός E01 με verify), αποτέλεσμα Verify **Match** και ιδιότητες του E01.*
</details>

---

## Φάση 2 — Δομή δίσκου (≈ 5′)

1. Στο FTK Imager αναπτύξτε το τεκμήριο. Ανοίξτε τον **sector 0** σε hex: ο πίνακας διαμερισμάτων ξεκινά στο offset `0x1BE` και ο τύπος διαμερίσματος είναι στο `0x1C2`.
2. Επιλέξτε τον τόμο → **Properties**: *File System, Volume Label, Cluster size, Volume Serial Number*.
3. Επιβεβαιώστε από τον boot sector του διαμερίσματος (FAT32: `0x0B` bytes/sector, `0x0D` sectors/cluster, `0x43` volume ID, `0x47` label).

> **Ερ. 3.** MBR ή GPT; Τι τύπος διαμερίσματος (hex) και σε ποιο LBA ξεκινά;
> **Ερ. 4.** Σύστημα αρχείων, ετικέτα (label) και serial του τόμου;
> **Ερ. 5.** Μέγεθος cluster σε bytes;
> **Ερ. 6.** Οι χρονοσφραγίδες του FAT32 είναι σε UTC ή σε τοπική ώρα; Τι σημαίνει αυτό για την ανάλυση;

<details><summary><b>Απαντήσεις — Φάση 2</b></summary>

| # | Απάντηση | Πηγή |
|---|---|---|
| 3 | **MBR**, ένα διαμέρισμα τύπου **0x0C** (FAT32 LBA) στο **LBA 2048** | sector 0 @0x1BE/0x1C2 |
| 4 | **FAT32**, label **VOSSDECK**, serial **2031-C0DE** | FTK Properties / boot sector @0x43, @0x47 |
| 5 | **4096 bytes** (512 × 8) | boot sector @0x0B, @0x0D |
| 6 | **Τοπική ώρα** (UTC+1). Αν δεν ρυθμίσετε σωστά τη ζώνη ώρας στο Autopsy, οι ώρες του FAT θα απέχουν μία ώρα από αυτές του registry και του Firefox (UTC) | — |

![](screenshots/N06_ftk_mbr_hex.png) ![](screenshots/N08_ftk_fat32_properties.png) ![](screenshots/N09_ftk_tree.png)

*MBR σε hex (πίνακας στο 0x1BE, τύπος `0C`, `55 AA`)· ιδιότητες FAT32 (cluster 4096, VOSSDECK, 2031-C0DE, **UTC Timestamps: False**)· δέντρο φακέλων.*
</details>

---

## Φάση 3 — Φόρτωση στο Autopsy (≈ 5′ + χρόνος ingest)

1. **New Case** → `HEL-2031-0314`. **Add Data Source → Disk Image or VM File** → `EV01_VOSS-DECK.E01`, **Time zone: (GMT+1:00) Europe/Berlin**.
2. Ingest modules: *Recent Activity, Hash Lookup, File Type Identification, Extension Mismatch Detector, Embedded File Extractor, Picture Analyzer (EXIF), Email Parser, Encryption Detection, Interesting Files Identifier*.
3. Όσο τρέχει το ingest, συνεχίστε με τη Φάση 4 στο FTK Imager.

![](screenshots/A01_autopsy_tree.png)

> Τα screenshots του Autopsy σε αυτόν τον οδηγό δείχνουν ώρες σε **EET (UTC+2)**, τη ζώνη του υπολογιστή ανάλυσης. Αφαιρέστε 2 ώρες για UTC. Γι' αυτό το βήμα 1 ζητά να ορίσετε ρητά τη ζώνη ώρας.

---

## Φάση 4 — Σύστημα και χρήστης (registry) (≈ 8′)

**Πού:** `Windows/System32/config/SYSTEM`, `…/SOFTWARE`, `Users/mvoss/NTUSER.DAT`.
**Πώς:** Autopsy → *Data Artifacts → Operating System Information*· ή εξάγετε τα hives (FTK → Export Files) και ανοίξτε τα σε Registry Explorer / RegRipper / regipy· ή επιλέξτε ένα hive στο Autopsy και ανοίξτε την καρτέλα **Application** (registry viewer).

| Κλειδί | Τι δίνει |
|---|---|
| `SOFTWARE\Microsoft\Windows NT\CurrentVersion` | ProductName, RegisteredOwner/Organization, InstallDate (Unix epoch) |
| `SOFTWARE\…\ProfileList\<SID>` | χρήστες και SIDs |
| `SYSTEM\Select` → `ControlSet00X\Control\ComputerName\ComputerName` | όνομα υπολογιστή |
| `SYSTEM\…\Control\TimeZoneInformation` | ζώνη ώρας |
| `SYSTEM\…\Control\Windows\ShutdownTime` | τελευταίος τερματισμός (FILETIME) |
| `SYSTEM\…\Services\Tcpip\Parameters\Interfaces\{…}` | IP, DHCP, domain |

> **Ερ. 7.** Όνομα υπολογιστή, λειτουργικό σύστημα, ιδιοκτήτης και οργανισμός;
> **Ερ. 8.** Ημερομηνία εγκατάστασης σε UTC (μετατρέψτε το InstallDate);
> **Ερ. 9.** SID του χρήστη `mvoss`;
> **Ερ. 10.** Ζώνη ώρας και τελευταίος τερματισμός;
> **Ερ. 11.** IP του laptop και όνομα DHCP domain. Τι δείχνουν για το πού χρησιμοποιήθηκε τελευταία φορά;

<details><summary><b>Απαντήσεις — Φάση 4</b></summary>

| # | Απάντηση | Πηγή |
|---|---|---|
| 7 | **VOSS-DECK**, Windows 10 Pro 22H2 (build 19045), ιδιοκτήτης **Mara Voss**, οργανισμός **Arcadia Grid Corp** | SOFTWARE CurrentVersion, SYSTEM ComputerName |
| 8 | InstallDate → **2030-11-02 13:07:31 UTC** | SOFTWARE CurrentVersion |
| 9 | `S-1-5-21-3141592653-2718281828-1618033988-1001` → `C:\Users\mvoss` | ProfileList |
| 10 | *W. Europe Standard Time* (Bias −60)· ShutdownTime **2031-03-14 23:12:44 UTC** (15/03 00:12:44 τοπική) | SYSTEM TimeZoneInformation, Control\Windows |
| 11 | **192.168.66.23**, DHCP 192.168.66.1, domain **vosshome.lan** → τελευταία σύνδεση στο σπίτι | Tcpip\Interfaces |
</details>

---

## Φάση 5 — Συσκευές: USB, εκτυπωτές, Wi-Fi (≈ 10′)

### 5.1 USB
1. Autopsy → **USB Device Attached** (κατασκευαστής, μοντέλο, serial).
2. Registry: `SYSTEM\…\Enum\USBSTOR\…` (FriendlyName, serial). Κάτω από `…\Properties\{83da6326-…}` οι τιμές `0064 / 0066 / 0067` δίνουν πρώτη εγκατάσταση / τελευταία σύνδεση / αφαίρεση (FILETIME).
3. `SYSTEM\MountedDevices` → ποιο γράμμα δίσκου πήρε κάθε συσκευή (τιμή UTF-16 που περιέχει το serial).
4. `NTUSER.DAT\…\Explorer\MountPoints2` → ποιος **χρήστης** είδε τον τόμο και με ποια **ετικέτα**.
5. Αρχείο κειμένου: `Windows/INF/setupapi.dev.log` → ακριβής ώρα πρώτης σύνδεσης (*Section start*, τοπική ώρα).

> **Ερ. 12.** Ποιες συσκευές USB συνδέθηκαν; Δώστε κατασκευαστή, μοντέλο και serial.
> **Ερ. 13.** Ποια συσκευή είναι **ύποπτη** και γιατί; Πρώτη σύνδεση, τελευταία σύνδεση, αφαίρεση, γράμμα δίσκου, ετικέτα τόμου.
> **Ερ. 14.** Μία από τις συσκευές είναι κινητό τηλέφωνο. Πότε συνδέθηκε και με ποιο γεγονός της ίδιας βραδιάς σχετίζεται;

### 5.2 Εκτυπωτές
1. `SYSTEM\…\Control\Print\Printers\*` (Name, Port, Location, Description) και `…\Monitors\Standard TCP/IP Port\Ports`.
2. Προεπιλεγμένος εκτυπωτής: `NTUSER.DAT\Software\Microsoft\Windows NT\CurrentVersion\Windows → Device`.
3. Αρχεία spool: `Windows/System32/spool/PRINTERS/*.SHD` και `*.SPL`. Ανοίξτε τα σε **hex/text** (FTK) και διαβάστε τα πεδία UTF-16 (χρήστης, εκτυπωτής, έγγραφο) και το περιεχόμενο PJL.

> **Ερ. 15.** Ποιοι εκτυπωτές είναι εγκατεστημένοι (όνομα, IP); Ποιος είναι ο προεπιλεγμένος;
> **Ερ. 16.** Ποιο έγγραφο εκτυπώθηκε, πότε, σε ποιον εκτυπωτή και πόσες σελίδες ήταν; Γιατί έχει σημασία ότι **δεν** χρησιμοποιήθηκε ο «SecurePrint»;

### 5.3 Δίκτυα Wi-Fi
1. `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}` → ProfileName, DateCreated/DateLastConnected (**SYSTEMTIME σε τοπική ώρα**, 16 bytes).
2. `ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{…}/*.xml`.

> **Ερ. 17.** Σε ποια δίκτυα Wi-Fi έχει συνδεθεί το laptop; Ποια δύο σχετίζονται με τη συνάντηση της 8ης Μαρτίου, και ποιο από αυτά ήταν **hotspot κινητού** άλλου προσώπου;

<details><summary><b>Απαντήσεις — Φάση 5</b></summary>

| # | Απάντηση | Πηγή |
|---|---|---|
| 12 | SanDisk Cruzer Blade **4C530001231114117432** · Kingston DataTraveler 3.0 **60A44C3FAE22EEB0A9D20057** (εταιρικό, F:) · Samsung / «Kurogane Kphone 9» **R58N91KX2ZB** | USBSTOR / Enum\USB / Autopsy |
| 13 | **SanDisk**: πρώτη σύνδεση **2031-03-12 20:47:03 UTC** (setupapi 21:47:03 τοπική), τελευταία σύνδεση **2031-03-13 20:58:40 UTC**, αφαίρεση **2031-03-13 21:05:10 UTC** · γράμμα **E:** (MountedDevices) · ετικέτα **NEONDROP** (MountPoints2, setupapi) | SYSTEM, NTUSER, setupapi.dev.log |
| 14 | Τηλέφωνο στις 2031-03-08 **22:49:58–22:50:02 UTC** (23:50 τοπική), λίγο μετά τη συνάντηση στο Ramen Nebula / στο hotspot της Kira | setupapi, Enum\USB |
| 15 | **HP LaserJet Pro M404dn (Home)** IP_192.168.66.40 (**προεπιλεγμένος**) · **Arcadia-L3-SecurePrint (Bldg C)** IP_10.20.3.50 (εκτύπωση με κάρτα, την καταγράφει η CSIRT) · Microsoft Print to PDF | Print\Printers, NTUSER Windows\Device |
| 16 | Job 12: **Helion3_U2_RCS_PumpSetpoints.pdf**, 4 σελίδες, χρήστης mvoss, στον **HP του σπιτιού**, **2031-03-10 17:21:40 UTC**. Στο SPL φαίνεται η πηγή `\\10.20.3.15\hmi_share\Unit2\setpoints\RCS_pumps_rev14.pdf`. Απέφυγε τον ελεγχόμενο εκτυπωτή, που θα είχε καταγράψει την εκτύπωση | spool 00012.SHD/.SPL |
| 17 | VossHome_5G, ARCADIA-CORP (τελευταία 2031-03-13 20:40 UTC, στον σταθμό), **RamenNebula_Guest** (08/03 19:52:40 UTC), **k1ra_hotspot** (08/03 20:31:05 → 21:47:19 UTC, *manual*, hotspot κινητού) | NetworkList, Wlansvc XML |

![](screenshots/A02_autopsy_usb.png)
![](screenshots/N12_ftk_spool_spl.png) ![](screenshots/N13_ftk_spool_shd_hex.png)

*Λίστα USB στο Autopsy (SanDisk / Kingston / τηλέφωνο)· αρχεία spool με έγγραφο, χρήστη, εκτυπωτή και πηγή UNC.*
</details>

---

## Φάση 6 — Δραστηριότητα στο web (≈ 10′)

1. Autopsy → **Web History, Web Search, Web Downloads, Web Bookmarks, Web Cookies, Web Form Autofill** (προφίλ Firefox `k7v2neon.default-release`).
2. **Tor Browser:** το Autopsy *δεν* τον αναλύει. Βρείτε το `places.sqlite` κάτω από `Desktop/Tor Browser/…/profile.default/`, εξάγετέ το και ανοίξτε το σε DB Browser:
   ```sql
   SELECT datetime(v.visit_date/1000000,'unixepoch') AS utc, p.url, p.title
   FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date;
   ```

> **Ερ. 18.** Ποια μηχανή αναζήτησης χρησιμοποιεί; Γράψτε τις αναζητήσεις της με χρονολογική σειρά και χωρίστε τες σε ομάδες (οικονομικά, ανταγωνίστρια εταιρεία, τεχνικά, νομικά, μετά το συμβάν).
> **Ερ. 19.** Από ποιο URL κατέβηκε το `pluck_update_2031.zip` και πότε (UTC);
> **Ερ. 20.** Ποιο cookie δείχνει ότι η θέση στην Kurogane ήρθε μέσω **σύστασης**; Ποιος τη σύστησε;
> **Ερ. 21.** Τι αποθήκευσε ο Firefox στα πεδία φορμών (form history);
> **Ερ. 22.** (Tor) Σε ποιο φόρουμ έκανε ανάρτηση, με ποιο όνομα χρήστη, πότε, και ποιο προφίλ επισκέφθηκε; Ποιο «προϊόν» είδε στις 22/02;

<details><summary><b>Απαντήσεις — Φάση 6</b></summary>

| # | Απάντηση | Πηγή |
|---|---|---|
| 18 | **SearX** (`searx.cyb`). 14/02: K7 cost → debt relief → Kurogane careers → arcadia east contract renewal → NK News (ψηφοφορία Απριλίου). 18/02: *windows xp removable media autorun toolbar updater*, *is selling access to your employer a felony*, NK Criminal Code §88b. 08/03: ramen nebula. 14/03: *helion-3 trip cause*, *how to permanently delete files windows forensics*, *does ccleaner remove usb history*, *extradition treaty neo-kessel kurogane free zone* | Web Search/History |
| 19 | `https://drop.nullsector.cyb/f/7QxR2/pluck_update_2031.zip` → `C:\Users\mvoss\Downloads\pluck_update_2031.zip`, **2031-03-12 20:30:44 UTC** | Web Downloads |
| 20 | Cookie στο `.kurogane-dyn.cyb`: **talent_ref = KIRA-REF-0314** → τη σύστησε η Kira | Web Cookies |
| 21 | wallet_address `nx1qv0ss8h3k2j5m7p9r4t6w1y3a0`, drop_code `7QxR2`, email `m.voss@lumen.cyb`, invoice_no `SH-2031-0217` | Web Form Autofill |
| 22 | **chromeDEN** (.onion), ανάρτηση 2031-02-05 22:30 UTC («I&C engineer, power sector, need quick credits»), χρήστης **v0ss**· μήνυμα στα εισερχόμενα από **k1ra** στις 09/02· προφίλ k1ra: «verified netrunner, 41 contracts»· 22/02: «**GLASSWING – display replay toolkit**»· 13/03 22:59 UTC νήμα για το Helion-3 | Tor places.sqlite (χειροκίνητα) |

![](screenshots/A05_autopsy_web_history.png)
![](screenshots/A06_autopsy_web_downloads.png) ![](screenshots/A07_autopsy_form_autofill.png) ![](screenshots/A12_autopsy_web_cookies.png)
</details>

---

## Φάση 7 — Email (≈ 8′)

1. Autopsy → **E-Mail Messages** (Thunderbird mbox: `AppData/Roaming/Thunderbird/Profiles/…/Mail/mail.lumen.cyb/Inbox` και `Sent`).
2. Για κάθε μήνυμα σημειώστε From/To, Date, θέμα, συνημμένα (καρτέλα *Attachments*) και τις κεφαλίδες `Received` και `X-Originating-Relay`.
3. Autopsy → **Communications** για το γράφημα επαφών.

> **Ερ. 23.** Φτιάξτε πίνακα επαφών: διεύθυνση → ρόλος στην ιστορία (οικογένεια, κλινική, εργασία, συνεργοί, εταιρεία).
> **Ερ. 24.** Ποιο είναι το **κίνητρο**; Στηρίξτε το με email και έγγραφο (ποσό, προθεσμία).
> **Ερ. 25.** Πώς φρόντισε να έχει βάρδια στο παράθυρο συντήρησης; (email + έγγραφο στο `Documents`)
> **Ερ. 26.** Ποια φωτογραφία έστειλε στην Kira, πότε, και τι γράφει το σχόλιο EXIF της;
> **Ερ. 27.** Τι ζήτησε ο Halden στο email των 09:02 (τοπική ώρα) της 14/03 και τι έκανε η Mara **μετά**; (συνδυάστε με τη Φάση 10)
> **Ερ. 28.** Ποια προσφορά δέχεται στις 14/03 και από ποιον; Πώς συνδέεται με την Ερ. 20;

<details><summary><b>Απαντήσεις — Φάση 7</b></summary>

| # | Απάντηση |
|---|---|
| 23 | tobi.voss@lumen.cyb = αδελφός · billing@synapsehealth.cyb = κλινική · kira.null@nullsector.cyb = στρατολόγος (relay `nullsector-mx-03`, IP 203.0.113.77) · rook.fixer@blackline.cyb = χρηματοδότης · jun.okafor@arcadia-grid.cyb = προϊστάμενος (αθώος) · dmitri.halden@arcadia-grid.cyb = CSIRT · talent@kurogane-dyn.cyb = ανταγωνίστρια εταιρεία |
| 24 | Χρέος: email του Tobias στις 28/01 (απέτυχε το εμφύτευμα K4) και email της κλινικής στις 03/02 με το τιμολόγιο **SH-2031-0217: 148.000 CR, λήξη 2031-03-31** (`Documents/Synapse_Invoice…pdf`, και ως Web Download) |
| 25 | Email «swap for the 13th?» προς τον Jun (27/02 17:10 UTC) και η απάντησή του «roster updated». `Arcadia_ShiftRoster_Mar2031.xlsx`: 13/03 Night + MAINT U2, I&C **M. Voss**, WO-7781 «HMI-07 firmware check» |
| 26 | «photos» → Kira, **2031-03-03 06:01 UTC**, συνημμένο `IMG_20310303_062744.jpg` (αίθουσα ελέγχου), UserComment: **«U2 overview - HMI-07 is the 3rd screen»** |
| 27 | 08:02 UTC: η Μονάδα 2 έκανε trip στις 03:12· η οθόνη του HMI-07 έδειχνε κανονικές τιμές· **μη διαγράψετε τίποτα**· παράδοση των USB έως τις 14:00. Μετά: 09:15–09:16 UTC Κάδος, 09:19 PowerShell (Remove-Item, wevtutil cl), 09:22 CCleaner |
| 28 | Kurogane Dynamics, 2031-03-14 10:30 UTC: «Senior Grid Systems Engineer», έναρξη 01/04, **πλήρης ιατρική κάλυψη οικογένειας (νευροπροσθετικά)**, «following a recommendation from a mutual contact» = cookie KIRA-REF-0314 |
</details>

---

## Φάση 8 — Εφαρμογή συνομιλίας και κρυπτοπορτοφόλι (≈ 8′)

1. `AppData/Roaming/NeonChat/neonchat.db` → DB Browser: πίνακες `contacts`, `messages` (`sent_utc` = Unix epoch).
2. **Διαγραμμένα μηνύματα:** η βάση έχει `secure_delete=OFF`. Ανοίξτε το αρχείο σε **hex** (FTK/HxD) ή τρέξτε `strings` και ψάξτε κείμενο που **δεν** υπάρχει στον πίνακα.
3. `AppData/Roaming/NeonSync/wallet.json` — συναλλαγές.
4. `Pictures/ramen_menu.jpg` — ελέγξτε την υπογραφή του αρχείου (Autopsy *Extension Mismatch*, ή hex: `%PDF`).

> **Ερ. 29.** Ποια είναι τα ονόματα (handles) των συνομιλητών; Ποιος στρατολόγησε τη Mara και πότε;
> **Ερ. 30.** Ανακτήστε **δύο** μηνύματα που σβήστηκαν μέσα από την εφαρμογή. Τι λένε, και γιατί θα ήθελε να τα κρύψει;
> **Ερ. 31.** Συναλλαγές πορτοφολιού: ποσά, αποστολέας, ώρες (UTC). Συμφωνούν με το chat;
> **Ερ. 32.** Πού πήγαν τα χρήματα; Υπολογίστε την ισοτιμία NEON ↔ CR από το τιμολόγιο.
> **Ερ. 33.** Τι είναι στην πραγματικότητα το `ramen_menu.jpg` και τι περιέχει;

<details><summary><b>Απαντήσεις — Φάση 8</b></summary>

| # | Απάντηση |
|---|---|
| 29 | `@v0ss_synth` (Mara), `@kira_null` (k), `@rook` (Rook), `@tobi_v` (Tobi). Πρώτο μήνυμα της Kira: **2031-02-09 23:41 UTC** («saw your post on chromeDEN…») |
| 30 | Από τις ελεύθερες σελίδες του neonchat.db: **«perfect. bring me a photo of a supervisor badge. for the door-log story.»** και **«U2 TRIPPED. everyone screaming. east side is dark. you said nobody gets hurt»**. Αποδεικνύουν ότι της ζητήθηκε η κάρτα του Okafor και ότι η Mara ήξερε το αποτέλεσμα |
| 31 | +5.000 NEON από `nx1q7rookf9e2k4m0p8w3s6d1z5c` στις **2031-03-01 11:58:40Z** («for the gear - R»), που ταιριάζει με το chat στις 11:00 UTC και το email του Rook· +25.000 NEON στις **2031-03-14 03:05:11Z** («lights out»), που ταιριάζει με το «25k NEON sent» στο chat στις 03:05 UTC |
| 32 | −29.600 NEON → `nx1qsynapse0clinic4k7` στις 2031-03-14 11:02:40Z («SH-2031-0217»). 148.000 / 29.600 = **1 NEON = 5 CR**. Επιβεβαιώνεται από τη σελίδα «Invoice … PAID» (Firefox, 10:02 UTC) |
| 33 | **PDF** (υπογραφή `%PDF`) με όνομα .jpg: η απόδειξη NeonSync για τα 5.000 NEON, TXID `7e1c9a0f…f6a8` |

![](screenshots/A10_autopsy_ext_mismatch.png)

*Τα `ramen_menu.jpg` / `receipt.jpg` αναγνωρίζονται ως PDF.*
</details>

---

## Φάση 9 — Εικόνες και γεωεντοπισμός (≈ 7′)

1. Autopsy → **EXIF Metadata** και **Geolocation** (χάρτης).
2. Για κάθε φωτογραφία στο `Pictures/Camera Roll` σημειώστε DateTimeOriginal, συσκευή (Make/Model), GPS και **UserComment**.
3. Ψάξτε διαγραμμένες εικόνες (Autopsy *Deleted Files* / κόκκινο X στο FTK) και εικόνες στον Κάδο.

> **Ερ. 34.** Με ποια συσκευή τραβήχτηκαν οι φωτογραφίες; Χωρίστε τες ανά τοποθεσία GPS (σταθμός / Ramen Nebula / σπίτι).
> **Ερ. 35.** Ποιανού είναι η κάρτα πρόσβασης στη φωτογραφία της 26/02; Ποια στοιχεία (badge ID, clearance) φαίνονται; Γιατί είναι σοβαρό;
> **Ερ. 36.** Τι δείχνει η φωτογραφία της 14/03 στις 03:47 (τοπική) και τι γράφει το σχόλιό της;
> **Ερ. 37.** Ανακτήστε το διαγραμμένο `kira_avatar.jpg`. Τι γράφει η εικόνα;

<details><summary><b>Απαντήσεις — Φάση 9</b></summary>

| # | Απάντηση |
|---|---|
| 34 | **Kurogane Kphone 9** (Make: Kurogane). Σταθμός, 54.1503 N 12.0811 E: 25/02 πύργοι ψύξης, 26/02 κάρτα, 03/03 αίθουσα ελέγχου. **Ramen Nebula**, 54.0897 N 12.1316 E: 08/03 21:04:55 τοπική, σχόλιο «K said look for the pink visor». **Σπίτι**, 54.0921 N 12.1032 E: 12/03 USB, 14/03 θέα της πόλης |
| 35 | Κάρτα του **OKAFOR, JUN**, Shift Supervisor Unit 2, **CLEARANCE L4**, **BADGE ID AGC-L4-4471-0932**· σχόλιο «J.O. badge - for K». Η κάρτα μπορεί να κλωνοποιηθεί ή να πλαστογραφηθεί, και τα logs των θυρών να δείξουν εκείνον |
| 36 | Η πόλη τη νύχτα με την ανατολική πλευρά **χωρίς ρεύμα**, 2031-03-14 03:47:02 τοπική, σχόλιο «east side dark» |
| 37 | `Downloads/kira_avatar.jpg` (διαγραμμένο): «**k1ra // nullsector**» και «we don't break things. we change what you see.» (EXIF Make: NeonLabs) |

![](screenshots/A09_autopsy_exif.png)
![](screenshots/N14_ftk_badge_photo.png) ![](screenshots/N15_ftk_ramen_nebula_photo.png)
![](screenshots/N10_ftk_deleted_kira_avatar.png)
</details>

---

## Φάση 10 — Εκτέλεση προγραμμάτων και αντι-εγκληματολογία (≈ 12′)

| Artifact | Πού | Σημείωση |
|---|---|---|
| UserAssist | `NTUSER.DAT\…\Explorer\UserAssist\{CEBFF5CD…}\Count` | ROT13 (CyberChef), πλήθος εκτελέσεων, τελευταία εκτέλεση FILETIME @0x3C |
| BAM | `SYSTEM\…\Services\bam\State\UserSettings\<SID>` | τελευταία εκτέλεση (Autopsy → *Run Programs*) |
| RunMRU / TypedPaths / WordWheelQuery | `NTUSER.DAT\…\Explorer\…` | εντολές Run, διαδρομές που πληκτρολογήθηκαν, αναζητήσεις στον Explorer (UTF-16) |
| Terminal Server Client | `NTUSER.DAT\Software\Microsoft\Terminal Server Client` | προορισμοί RDP, UsernameHint |
| RecentDocs | `NTUSER.DAT\…\Explorer\RecentDocs` | πρόσφατα έγγραφα |
| LNK (συντομεύσεις) | `AppData/Roaming/Microsoft/Windows/Recent/*.lnk` | διαδρομή στόχου (και UNC/E:), χρόνοι στόχου στην κεφαλίδα (Autopsy → *Recent Documents*, ή LECmd/LnkParse3) |
| Run key | `NTUSER.DAT\…\CurrentVersion\Run` | αυτόματη εκκίνηση |
| Ιστορικό PowerShell | `AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt` | εντολές |
| hosts | `Windows/System32/drivers/etc/hosts` | ανακατευθύνσεις DNS |
| Κάδος Ανακύκλωσης | `$Recycle.Bin/<SID>/$I*`, `$R*` | αρχική διαδρομή + ώρα διαγραφής |
| Διαγραμμένα στο FAT | εγγραφές που ξεκινούν με `0xE5` | FTK (κόκκινο X), Autopsy *Deleted Files* |
| Κρυφά αρχεία | ιδιότητα Hidden | FTK Properties → *DOS Attributes* |

> **Ερ. 38.** Τι εκτέλεσε από τον δίσκο `E:` και πότε (UTC); Ποια **δύο** artifacts το αποδεικνύουν;
> **Ερ. 39.** Σε ποιο σύστημα συνδέθηκε με RDP και **με ποιο όνομα χρήστη**; Γιατί αυτό εκθέτει και άλλο πρόσωπο;
> **Ερ. 40.** Τι αναζήτησε στον Explorer (WordWheelQuery) και τι πληκτρολόγησε στη γραμμή διευθύνσεων (TypedPaths); Πού δείχνουν τα `.lnk` του φακέλου `Recent`; Ποιο δείχνει σε **κοινόχρηστο φάκελο δικτύου** και ποια σε αρχεία που **δεν υπάρχουν πια**;
> **Ερ. 41.** Ποιες εντολές PowerShell δείχνουν (α) προετοιμασία του USB, (β) έλεγχο σύνδεσης με τον C2, (γ) αντι-εγκληματολογία;
> **Ερ. 42.** Τι άλλαξε στο αρχείο `hosts`, πότε και γιατί;
> **Ερ. 43.** Τι υπάρχει στον Κάδο Ανακύκλωσης; Πλήρης αρχική διαδρομή, ώρα διαγραφής, περιεχόμενο. Γιατί το Autopsy δείχνει **τρίτη**, κενή εγγραφή;
> **Ερ. 44.** Ανακτήστε τα **τρία** αρχεία που διαγράφηκαν οριστικά (όχι μέσω Κάδου). Τι περιείχε το `payload_notes.md`;
> **Ερ. 45.** Βρείτε το **κρυφό** αρχείο στο `AppData/Local/Temp`. Αποκωδικοποιήστε το (CyberChef → *From Base64*). Τι αποκαλύπτει;
> **Ερ. 46.** Ποιο πρόγραμμα καθαρισμού εγκαταστάθηκε και έτρεξε τη μέρα του συμβάντος; Πέτυχε; Εξηγήστε.
> **Ερ. 47.** Αναλύστε το `pluck_update_2031.zip`: SHA256 του `.exe` — ταιριάζει με το `README_K.txt`; Ποια strings (FTK hex / `strings`) δείχνουν τον στόχο, τον C2 και τον τρόπο λειτουργίας;

<details><summary><b>Απαντήσεις — Φάση 10</b></summary>

| # | Απάντηση |
|---|---|
| 38 | `E:\pluck_update_2031.exe` στις **2031-03-12 21:03:55 UTC**. **UserAssist** (ROT13 `R:\cyhpx_hcqngr_2031.rkr`, count 1) + **BAM** (`\Device\HarddiskVolume5\pluck_update_2031.exe`). Το επιβεβαιώνει και το payload_notes.md («tested exe on deck once from E:») |
| 39 | RDP στο **10.20.3.15** (helion-jmp-02), **UsernameHint `ARCADIA\jokafor`** (mstsc 2031-03-10 16:58:30 UTC)· MountPoints2 `##10.20.3.15#hmi_share` στις 17:04 UTC. Χρησιμοποίησε τα διαπιστευτήρια του Jun Okafor |
| 40 | WordWheelQuery: `kira`, `pluck`, `setpoints`, `invoice synapse`, `wallet`. TypedPaths: `E:\`, `\\10.20.3.15\hmi_share\Unit2\setpoints`, `…\Downloads\pluck_update_2031`, `C:\Windows\System32\drivers\etc`. **LNK (Recent):** `RCS_pumps_rev14.pdf.lnk` → `\\10.20.3.15\hmi_share\Unit2\setpoints\RCS_pumps_rev14.pdf` (κοινόχρηστος φάκελος δικτύου· το Autopsy γράφει «No preferred path found»), `NEONDROP (E).lnk` → `E:\`, `pluck_update_2031.exe.lnk` → `E:\pluck_update_2031.exe` (πρόσβαση στόχου 2031-03-12 21:03:55 UTC), `payload_notes.md.lnk` και `kira_instructions.txt.lnk` → αρχεία που διαγράφηκαν. Τα LNK μένουν ακόμη κι όταν σβηστεί ο στόχος τους |
| 41 | (α) `Expand-Archive`, `Get-FileHash`, `Copy-Item … E:\`, `Set-Volume -NewFileSystemLabel NEONDROP` · (β) `Test-NetConnection relay.nullsector.cyb -Port 8443` · (γ) `Remove-Item payload_notes.md`, `Remove-Item …PumpSetpoints.pdf -Force`, `wevtutil cl Security`, `wevtutil cl "Windows PowerShell"`, `Get-PSReadLineOption` (έψαχνε πού αποθηκεύεται το ιστορικό) |
| 42 | `10.66.6.6 update.pluck-cdn.cyb` και `10.66.6.6 relay.nullsector.cyb` (αλλαγή 2031-03-12 20:52:10 UTC). Έτσι μπλόκαρε το beacon όταν δοκίμασε το αρχείο στο laptop της («K said do NOT leave this») |
| 43 | `$IK7Q2XA.txt` → `C:\Users\mvoss\Desktop\kira_instructions.txt`, διαγραφή **2031-03-14 09:15:31 UTC** (οδηγίες της Kira βήμα-βήμα)· `$IW8BRD1.png` → `C:\Users\mvoss\Pictures\whiteboard_plan.png`, **09:16:02 UTC** (σχέδιο επίθεσης). Η τρίτη, κενή εγγραφή είναι **ψευδώς θετικό** του Autopsy από το `$RK7Q2XA.txt-slack` (το όνομα ξεκινά με `$R`). Καλή αφορμή για συζήτηση για την επαλήθευση των εργαλείων |
| 44 | Εγγραφές `0xE5`: `Desktop/payload_notes.md` (σημειώσεις: GLASSWING display replay, arm 03:00, kill date 15/03, δοκιμή από E:, ανακατεύθυνση στο hosts, προκαταβολή Rook 01/03, φωτογραφία κάρτας Jun 26/02, «TOBI FIRST»), `Downloads/Helion3_U2_RCS_PumpSetpoints.pdf`, `Downloads/kira_avatar.jpg` |
| 45 | `AppData/Local/Temp/~nx7.tmp` (Hidden): `chromeDEN login: v0ss / Tobi-K7-forever!`, μέρος του seed του NeonSync, εναλλακτικό σημείο συνάντησης με τον Rook «Old Docks 7, back door, Thursdays 23:00» |
| 46 | **CCleaner 7.02** (InstallDate 20310314, BAM/UserAssist 2031-03-14 09:22:07 UTC). **Απέτυχε**: τα κλειδιά USB, BAM, UserAssist, ο Κάδος, οι εγγραφές 0xE5, οι ελεύθερες σελίδες της SQLite και τα αρχεία spool είναι όλα ακόμη εκεί |
| 47 | SHA256 `27c046326128d8430804aacd4f214ef17d1e88beeece37e1afdbf0e5fb688e5b` = README_K.txt ✔. Strings: `[TRAINING ARTEFACT - NOT EXECUTABLE]`, `PluckUpdater 4.1`, `GLASSWING/2.3`, `relay.nullsector.cyb`, `update.pluck-cdn.cyb`, `HELION3-U2-HMI07`, `SPOOF_DISPLAY+REPLAY_NOMINAL`, `%APPDATA%\Pluck\pluckhost.dll` |

![](screenshots/A03_autopsy_run_programs_bam.png) ![](screenshots/A04_autopsy_recent_documents_lnk.png)
![](screenshots/A08_autopsy_recycle_bin.png) ![](screenshots/A11_autopsy_installed_programs.png)
![](screenshots/N11_ftk_deleted_payload_notes.png) ![](screenshots/N16_ftk_dropper_hex_strings.png)
</details>

---

## Φάση 11 — Event logs και Prefetch (≈ 12′)

**Πού:** `Windows/System32/winevt/Logs/*.evtx` και `Windows/Prefetch/*.pf`. Εξάγετέ τα (FTK → *Export Files*, ή Autopsy → *Extract File(s)*).

**Event logs:** Event Viewer → *Action → Open Saved Log…*, ή PowerShell (ώρες σε UTC):
```powershell
Get-WinEvent -Path .\System.evtx -Oldest |
  Select-Object @{n='UTC';e={$_.TimeCreated.ToUniversalTime()}}, Id, ProviderName, Message | Format-Table -Wrap
```
> Στο event 4104 του PowerShell το μήνυμα μπορεί να φαίνεται κενό. Ανοίξτε **Details → XML** (πεδίο `ScriptBlockText`) ή χρησιμοποιήστε `$_.ToXml()`.

**Prefetch:** τα αρχεία Prefetch των Windows 10 είναι συμπιεσμένα (υπογραφή `MAM`). Χρησιμοποιήστε Autopsy → *Run Programs* (σχόλιο «Prefetch File»), `PECmd.exe -d .\Prefetch --csv .` (Eric Zimmerman) ή WinPrefetchView. Δείτε *run count*, *last run times* (έως 8), *volume serial* και τη λίστα *files referenced*.

> **Ερ. 48.** Ποια αρχεία log υπάρχουν; Ποιο είναι **άδειο** και γιατί; Ποιο event στο `System.evtx` το εξηγεί (ID, ώρα UTC, χρήστης);
> **Ερ. 49.** Τι περιέχει το `Security.evtx`; Ποιο είναι το **πρώτο** του event, τι σημαίνει, ποιος το προκάλεσε και πότε; Συμφωνεί με το ιστορικό του PowerShell;
> **Ερ. 50.** Το Security log καθαρίστηκε. Ποιο **άλλο** log δείχνει τη σύνδεση RDP της 10/03; Ποιο event ID δίνει τον διακομιστή και ποιο ένα **hash του ονόματος χρήστη**; Υπολογίστε `Base64(SHA256(UTF-16LE("ARCADIA\jokafor")))` (CyberChef: *Encode text UTF-16LE → SHA2-256 → From Hex → To Base64*) και επιβεβαιώστε ποιος λογαριασμός χρησιμοποιήθηκε.
> **Ερ. 51.** Από το `Microsoft-Windows-Partition%4Diagnostic.evtx` (event 1006): πότε συνδέθηκε και πότε αποσυνδέθηκε το SanDisk (serial, χωρητικότητα); Συμφωνεί με το registry (Φάση 5);
> **Ερ. 52.** Από το `System.evtx`: πότε άνοιγε και έκλεινε το laptop (Kernel-General 12/13, EventLog 6005/6006); Ήταν **ανοιχτό** την ώρα του trip (14/03 02:12 UTC); Ποιο event 6013 το δείχνει και τι uptime αναφέρει;
> **Ερ. 53.** Ποιες εντολές καταγράφηκαν στο `Microsoft-Windows-PowerShell%4Operational.evtx` (4104); Γιατί η Mara δεν μπόρεσε να τις σβήσει;
> **Ερ. 54.** Prefetch: πόσες φορές και πότε εκτελέστηκε το `PLUCK_UPDATE_2031.EXE`; Από ποιον **τόμο** (device path, serial), και σε τι διαφέρει από τον C:; Ποια **δύο** artifacts του registry (Φάση 10) δείχνουν την ίδια εκτέλεση από αφαιρούμενο μέσο; Ποια αρχεία του C: «άγγιξε»;
> **Ερ. 55.** Prefetch: ποια αρχεία που φόρτωσε το `POWERSHELL.EXE` ενοχοποιούν τη Mara; Τι αποδεικνύει το `WEVTUTIL.EXE-*.pf` (πλήθος εκτελέσεων, ώρες, αρχεία);

<details><summary><b>Απαντήσεις — Φάση 11</b></summary>

| # | Απάντηση | Πηγή |
|---|---|---|
| 48 | Έξι logs: `System`, `Security`, `Windows PowerShell`, `Microsoft-Windows-TerminalServices-RDPClient%4Operational`, `Microsoft-Windows-Partition%4Diagnostic`, `Microsoft-Windows-PowerShell%4Operational`. **Άδειο: `Windows PowerShell.evtx`** → System **104** (Microsoft-Windows-Eventlog) «The Windows PowerShell log file was cleared», **2031-03-14 09:19:52 UTC**, SubjectUserName **mvoss** | System.evtx |
| 49 | Πρώτο event: **1102 «The audit log was cleared»**, **2031-03-14 09:19:50 UTC**, Account **mvoss**, SID `…-1001`. Μετά υπάρχουν μόνο 4624 (type 7, ξεκλείδωμα) στις 10:58:03 και 22:18:40, 4634 στις 11:40:11 και 4647 (αποσύνδεση) στις 23:12:30 UTC. Συμφωνεί με το `wevtutil cl Security` στο ConsoleHost_history και με το 4104 των 09:19:49 | Security.evtx |
| 50 | **RDPClient/Operational** (δεν καθαρίστηκε): **1024** «trying to connect to the server (**10.20.3.15**)» **2031-03-10 16:58:31 UTC**· **1029** `Base64(SHA256(UserName)) = aiaH0B1G+zWaGw/LfvDn0yHmLmY1DO6LoD2Cn6rQ+6c=` = `ARCADIA\jokafor`· 1027 (domain ARCADIA, session 3) 16:58:41· 1026 αποσύνδεση 17:26:02. Για σύγκριση, η σύνδεση της 20/02 στο `helion-jmp-02.arcadia.local` έχει hash `rPveCvfxZWHS6+jw09SQ+ilNifX9GTBTM4ylUquVfd8=` = `ARCADIA\mvoss` (ο δικός της λογαριασμός) | RDPClient evtx + CyberChef |
| 51 | Event 1006, SanDisk Cruzer Blade, SN `4C530001231114117432`, 16.008.609.792 bytes: σύνδεση **2031-03-12 20:47:03**, αποσύνδεση 21:44:50 (Capacity 0)· ξανά **2031-03-13 20:58:40** → αποσύνδεση **21:05:10** UTC. Συμφωνεί με USBSTOR 0064/0066/0067. (Kingston: 09/01 07:02–07:33, 11/03 07:15–07:31) | Partition/Diagnostic evtx |
| 52 | 16 συνεδρίες (12/6005 – 6006/13). Η τελευταία: εκκίνηση **2031-03-13 20:30 UTC** (21:30 τοπική) → τερματισμός **2031-03-14 23:12:44**. **Ναι, ήταν ανοιχτό** την ώρα του trip. Event 6013 στις **2031-03-14 11:00 UTC**: «The system uptime is **52200** seconds» (= 14,5 ώρες από τις 20:30) | System.evtx |
| 53 | 4104 (Warning): 12/03 20:50:14 `Get-FileHash …pluck_update_2031.exe`, 20:52:40 `Set-Volume … NEONDROP`, 20:55:02 `Test-NetConnection relay.nullsector.cyb -Port 8443`· 14/03 09:19:31 `Remove-Item …PumpSetpoints.pdf -Force`, 09:19:49 `wevtutil cl Security`, 09:19:51 `wevtutil cl "Windows PowerShell"`, 09:19:58 `Get-PSReadLineOption`. Καθάρισε το **κλασικό** log «Windows PowerShell», όχι το **Operational** | PowerShell/Operational evtx |
| 54 | `PLUCK_UPDATE_2031.EXE-7679009B.pf`: **1 εκτέλεση**, **2031-03-12 21:03:55 UTC**· τόμος `\VOLUME{01dee0c4a1b2c000-7a1c2031}`, serial **7A1C2031** (ο C: είναι `…-1a3c5e7f`, serial 1A3C5E7F) → αφαιρούμενο μέσο E:. Η ίδια εκτέλεση φαίνεται στο **UserAssist** `E:\pluck_update_2031.exe` και στο **BAM** `\Device\HarddiskVolume5\…`. Από τον C: φόρτωσε, μεταξύ άλλων, τα `\WINDOWS\SYSTEM32\DRIVERS\ETC\HOSTS` και `WINHTTP.DLL` | Prefetch |
| 55 | `POWERSHELL.EXE-4EC7876B.pf`: 9 εκτελέσεις, τελευταία **2031-03-14 09:19:20 UTC**· αρχεία: `\USERS\MVOSS\DOWNLOADS\PLUCK_UPDATE_2031\PLUCK_UPDATE_2031.EXE`, `…\README_K.TXT`, `…\CONSOLEHOST_HISTORY.TXT`. `WEVTUTIL.EXE-6980B4AD.pf`: **2 εκτελέσεις**, 09:19:49 και 09:19:51 UTC, με αναφορές στα `SECURITY.EVTX` και `WINDOWS POWERSHELL.EVTX` → αποδεικνύει τον καθαρισμό των logs ακόμη και χωρίς το ιστορικό του PowerShell. Επίσης `CCLEANER64.EXE` (1×, 09:22:07) και `MSTSC.EXE` (6×, τελευταία 10/03 16:58:30) | Prefetch |

![](screenshots/L01_evtx_security_1102.png) ![](screenshots/L02_evtx_system_104_6013.png)
![](screenshots/L03_evtx_rdpclient.png) ![](screenshots/L04_evtx_powershell_4104.png)
![](screenshots/L05_prefetch_libscca.png)

*Τα `L*` και `V06–V09` είναι έξοδος εντολών αποδοσμένη σε εικόνα, όχι στιγμιότυπα οθόνης.*
</details>

---

## Φάση 12 — Ανάλυση μνήμης του HMI-07 με Volatility (≈ 15′)

Κατεβάστε πρώτα το `EV02_HELION-HMI-07_mem.zip` από το [SharePoint](https://ioniogr0-my.sharepoint.com/:f:/g/personal/skaragiannis_ionio_gr/IgDik8sm-8NGSJ33ez51rbHoAYAlfslM1x5Vl6hu_-RWVr0?e=DPzvTp) και αποσυμπιέστε το.

```bash
vol -f EV02_HELION-HMI-07_mem.raw windows.info
vol -f EV02_HELION-HMI-07_mem.raw windows.pslist
vol -f EV02_HELION-HMI-07_mem.raw windows.pstree
vol -f EV02_HELION-HMI-07_mem.raw windows.cmdline
vol -f EV02_HELION-HMI-07_mem.raw windows.getsids --pid <PID>
vol -f EV02_HELION-HMI-07_mem.raw windows.dlllist --pid <PID>
vol -f EV02_HELION-HMI-07_mem.raw windows.filescan | grep -i pluck
vol -f EV02_HELION-HMI-07_mem.raw windows.vadyarascan --yara-string "GLASSWING"
vol -f EV02_HELION-HMI-07_mem.raw windows.vadyarascan --yara-rules "rule w { strings: $a = \"replay\" wide nocase condition: $a }"
vol -f EV02_HELION-HMI-07_mem.raw windows.memmap --pid <PID> --dump      # και μετά strings στο .dmp
```

**Volatility 2.6 (εναλλακτικά, δοκιμασμένο):** βρείτε πρώτα το profile και μετά δώστε το σε κάθε εντολή:
```
volatility_2.6_win64_standalone.exe -f EV02_HELION-HMI-07_mem.raw imageinfo
volatility_2.6_win64_standalone.exe -f EV02_HELION-HMI-07_mem.raw --profile=WinXPSP2x86 pslist
volatility_2.6_win64_standalone.exe -f EV02_HELION-HMI-07_mem.raw --profile=WinXPSP2x86 pstree
volatility_2.6_win64_standalone.exe -f EV02_HELION-HMI-07_mem.raw --profile=WinXPSP2x86 connscan
volatility_2.6_win64_standalone.exe -f EV02_HELION-HMI-07_mem.raw --profile=WinXPSP2x86 sockets
volatility_2.6_win64_standalone.exe -f EV02_HELION-HMI-07_mem.raw --profile=WinXPSP2x86 yarascan -Y "GLASSWING"
volatility_2.6_win64_standalone.exe -f EV02_HELION-HMI-07_mem.raw --profile=WinXPSP2x86 yarascan -p <PID> -Y "nullsector"
```
Στα XP, το `connscan` δείχνει και τις κλειστές συνδέσεις μαζί με το PID. Συγκρίνετε με το `netscan` του Volatility 3· τα αποτελέσματα πρέπει να συμφωνούν.

> **Ερ. 56.** Λειτουργικό/έκδοση και `SystemTime` της μνήμης. Γιατί η ημερομηνία δεν είναι 2031; (Η εξήγηση βρίσκεται σε έγγραφο του EV01.)
> **Ερ. 57.** Ποια διεργασία πήρε το αντίγραφο της μνήμης και με ποια εντολή; Ποια είναι η γονική της διεργασία;
> **Ερ. 58.** Ποιες διεργασίες «Pluck» υπάρχουν; Ποια είναι ενεργή, ποιος την ξεκίνησε (PPID) και με ποια παράμετρο; Ποιες έζησαν μόνο λίγα δευτερόλεπτα;
> **Ερ. 59.** Με ποιον λογαριασμό χρήστη τρέχει η ύποπτη διεργασία (getsids);
> **Ερ. 60.** Σε ποια διεργασία βρίσκεται η συμβολοσειρά `GLASSWING`; Εξάγετε **ολόκληρο** το configuration (operator, C2 primary/fallback, target, mode, arm time, kill date).
> **Ερ. 61.** Ποιο πεδίο του config συνδέει τη μνήμη του HMI-07 **με το USB** του EV01; Ποιο πεδίο τη συνδέει με τον **χρήστη/υπολογιστή** της Mara;
> **Ερ. 62.** Βρείτε το log του implant. Πότε οπλίστηκε και πότε καταγράφηκε το trip;
> **Ερ. 63.** Ποια συμβολοσειρά **UTF-16** περιγράφει τι έκανε στην οθόνη του χειριστή; (χρειάζεται `wide`)
> **Ερ. 64.** Ποια ίχνη υπάρχουν στο `iexplore.exe`; (URLs, Host header, X-GW-Op)

<details><summary><b>Απαντήσεις — Φάση 12</b></summary>

| # | Απάντηση |
|---|---|
| 56 | Windows XP SP2 x86 (build 2600.xpsp_sp2_gdr.050301-1519), SystemTime **2005-06-25 16:58:47 UTC**. Η εξήγηση στο `Helion3_U2_IC_Notes.docx`: «HMI-07 CMOS battery dead - clock resets to 2005» |
| 57 | **dd.exe PID 4012**, `dd if=\\.\PhysicalMemory of=c:\xp-laptop-2005-06-25.img conv=noerror`, γονέας **cmd.exe PID 2624** (← explorer 1812) = η λήψη του Halden |
| 58 | **PluckSvr.exe PID 944**, PPID **740** (svchost -k DcomLaunch), cmdline `… PluckSvr.exe" -Embedding` (COM server)· PluckTray 2740 (ενεργό), PluckUpdater **3076** (16:51:15–16:51:30) και **1916** (16:51:40–16:53:49), PluckTray 3256/3100 που τερμάτισαν αμέσως· το iexplore 2392 ξεκίνησε στις 16:51:02 |
| 59 | **Sarah** — `S-1-5-21-1957994488-484763869-854245398-1006` |
| 60 | PID **944** (PluckSvr.exe). `operator = KIRA (nullsector)` · `c2_primary = wss://relay.nullsector.cyb:8443/gw` · `c2_fallback = http://update.pluck-cdn.cyb/glasswing/beacon` · `beacon_jitter = 300s/40%` · `target_tag = HELION3-U2-HMI07` · `mode = SPOOF_DISPLAY+REPLAY_NOMINAL` · `arm_time = 03:00 local (maintenance window)` · `kill_date = 2031-03-15T00:00Z` · `exfil_key = 9f3c-ROOK-NEON-77a1` |
| 61 | `src_media = USBSTOR\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\4C530001231114117432&0` = **ίδιο serial** με το SYSTEM hive του VOSS-DECK· `staged_by = mvoss@VOSS-DECK`· `dropper = E:\pluck_update_2031.exe` |
| 62 | `GLASSWING::log 03:00:04 armed \| 03:11:52 replay active \| 03:12:07 HMI07 display != field \| 03:12:09 UNIT2 TRIP observed \| 03:12:30 self-delete scheduled` |
| 63 | UTF-16: «**GLASSWING:: replay buffer loaded (Unit2 nominal telemetry, 600s loop) - operator display frozen**» (πάλι στο PID 944· χρειάζεται `wide`) |
| 64 | PID **2392** iexplore.exe: `http://update.pluck-cdn.cyb/glasswing/beacon?id=HMI07&ver=2.3&st=armed`, UTF-16 `http://update.pluck-cdn.cyb/pluck/4.1/PluckUpdater_4.1.exe`, `Host: relay.nullsector.cyb`, `User-Agent: PluckUpdater/4.1`, **`X-GW-Op: KIRA`** |

Γρήγοροι έλεγχοι:
```bash
vol -f EV02_HELION-HMI-07_mem.raw windows.vadyarascan --yara-string "GLASSWING"         # → PID 944 (4 hits)
vol -f EV02_HELION-HMI-07_mem.raw windows.vadyarascan --yara-string "4C530001231114117432"
vol -f EV02_HELION-HMI-07_mem.raw windows.vadyarascan --yara-string "nullsector" --pid 2392
vol -f EV02_HELION-HMI-07_mem.raw windows.getsids --pid 944                            # → Sarah
```
Το `windows.malfind` δεν βρίσκει τίποτα στο PID 944. Είναι αναμενόμενο: το implant ζει μέσα σε νόμιμη (trojanised) διεργασία, άρα δεν υπάρχει injected κώδικας να εντοπιστεί. Καλό θέμα για συζήτηση: καθαρό malfind δεν σημαίνει καθαρό σύστημα.

![](screenshots/V01_vol_info.png) ![](screenshots/V02_vol_pstree_pluck.png)
![](screenshots/V03_vol_getsids_944.png) ![](screenshots/V04_vol_vadyarascan_glasswing.png)
![](screenshots/V05_vol_vadyarascan_iexplore.png)
![](screenshots/V06_vol2_imageinfo.png) ![](screenshots/V07_vol2_pstree.png)
![](screenshots/V08_vol2_connscan.png) ![](screenshots/V09_vol2_yarascan.png)
</details>

---

## Φάση 13 — Συσχέτιση και αναφορά (≈ 10′)

> **Ερ. 65.** Φτιάξτε χρονολόγιο σε UTC από 28/01 έως 15/03: τουλάχιστον 20 γεγονότα, το καθένα με την πηγή του (δίσκος ή μνήμη).
> **Ερ. 66.** Πρόσωπα: Mara, Kira, Rook, Kurogane, Tobias, Jun Okafor, Halden. Ποιος έκανε τι; Ποιος είναι **αθώος αλλά εκτεθειμένος**;
> **Ερ. 67.** Ποια ευρήματα δείχνουν **πρόθεση** (σχεδιασμό) και ποια **συνείδηση ενοχής**;
> **Ερ. 68.** Γράψτε συμπέρασμα 150–200 λέξεων: τι έγινε, ποιος, πώς, γιατί, με ποια τεκμήρια — και τι **δεν** μπορείτε να αποδείξετε με τα δεδομένα που έχετε.

<details><summary><b>Απαντήσεις — Φάση 13</b></summary>

**Ερ. 65 — Χρονολόγιο (UTC)**

| Ώρα UTC | Γεγονός | Πηγή |
|---|---|---|
| 2030-11-02 13:07 | Εγκατάσταση Windows | SOFTWARE |
| 2031-01-28 18:10 | Tobias: απέτυχε το εμφύτευμα K4 | email |
| 2031-02-03 09:00 | Τιμολόγιο κλινικής 148.000 CR | email, PDF |
| 2031-02-05 22:30 | Ανάρτηση «need quick credits» στο chromeDEN (v0ss) | Tor |
| 2031-02-09 21:15 / 23:41 | Kira: email → πρώτη επαφή στο NeonChat | email, chat |
| 2031-02-14 20:00–20:18 | Αναζητήσεις: K7, χρέη, Kurogane, συμβόλαιο Arcadia | Firefox |
| 2031-02-18 19:05 / 21:40–21:47 | Σημειώσεις για το HMI-07 (XP + Pluck)· αναζητήσεις για autorun και νομικά | docx, Firefox |
| 2031-02-21 23:10 | Βλέπει το «GLASSWING toolkit» στο Tor | Tor |
| 2031-02-26 07:14 | Φωτογραφία της κάρτας του Jun Okafor | EXIF |
| 2031-02-27 17:10 | Ζητά από τον Jun τη βάρδια της 13/03 | email, xlsx |
| 2031-03-01 11:58 | +5.000 NEON από τον Rook | wallet, email, chat, ramen_menu.jpg |
| 2031-03-03 05:27 / 06:01 | Φωτογραφία αίθουσας ελέγχου → email στην Kira | EXIF, email |
| 2031-03-08 19:52–21:47 | Ramen Nebula: Wi-Fi επισκεπτών, φωτογραφία 20:04, hotspot k1ra | NetworkList, EXIF, ics |
| 2031-03-08 22:50 | Σύνδεση τηλεφώνου μέσω USB | setupapi |
| 2031-03-10 16:58 / 17:04 / 17:21 | RDP ως jokafor → hmi_share → εκτύπωση setpoints στο σπίτι | NTUSER, spool |
| 2031-03-12 20:30:44 | Λήψη του pluck_update_2031.zip | Firefox |
| 2031-03-12 20:47:03 | Πρώτη σύνδεση του SanDisk NEONDROP (E:) | setupapi, USBSTOR |
| 2031-03-12 20:52 | Αλλαγή στο hosts | FAT mtime |
| 2031-03-12 21:03:55 | Εκτέλεση του E:\pluck_update_2031.exe στο laptop (δοκιμή) | UserAssist, BAM |
| 2031-03-13 20:40 | Laptop στο ARCADIA-CORP (στον σταθμό) | NetworkList |
| 2031-03-13 20:58–21:05 | Το SanDisk στο laptop για τελευταία φορά | USBSTOR 0066/0067 |
| 2031-03-13 21:44 | «it's in. HMI-07 took the 'update'» | chat |
| 2031-03-14 02:00:04 | Το GLASSWING οπλίζεται (03:00 τοπική) | μνήμη PID 944 |
| 2031-03-14 02:12:09 | UNIT2 TRIP | μνήμη + email Halden |
| 2031-03-14 02:21 | «U2 TRIPPED…» (διαγράφηκε) | ελεύθερες σελίδες neonchat |
| 2031-03-14 02:47 | Φωτογραφία «east side dark» | EXIF |
| 2031-03-14 03:05:11 | +25.000 NEON | wallet, chat |
| 2031-03-14 08:02 | Ειδοποίηση διατήρησης στοιχείων από τον Halden | email |
| 2031-03-14 08:40–08:47 | Αναζητήσεις: διαγραφή / CCleaner / έκδοση | Firefox |
| 2031-03-14 09:15–09:22 | Κάδος → PowerShell (Remove-Item, wevtutil) → CCleaner | $I, BAM, ιστορικό |
| 2031-03-14 09:19:49–51 | Εκτελέσεις WEVTUTIL → 09:19:50 Security 1102 → 09:19:52 System 104 | Prefetch, evtx |
| 2031-03-14 10:02 / 10:10 / 10:30 | Πληρωμή κλινικής → «it's paid» → προσφορά Kurogane | wallet, email |
| 2031-03-14 11:00 | Event 6013, uptime 52200 s | System.evtx |
| 2031-03-14 22:50 | `letter_to_tobias.txt` | FAT |
| 2031-03-14 23:12 | Τελευταίος τερματισμός | ShutdownTime |

**Ερ. 66 — Πρόσωπα:** Mara = αυτή που το εκτέλεσε (εσωτερική απειλή). Kira = χειρίστρια/στρατολόγος, operator του GLASSWING. Rook = χρηματοδότης. Kurogane = πιθανός εντολέας/ωφελούμενος (σύσταση + προσφορά εργασίας· κίνητρο το συμβόλαιο ηλεκτροδότησης). Tobias = το κίνητρο, όχι συμμετέχων. **Jun Okafor = αθώος αλλά εκτεθειμένος** (φωτογραφία κάρτας, RDP με το όνομά του, αλλαγή βάρδιας). Halden = ερευνητής.

**Ερ. 67 — Πρόθεση:** αναζητήσεις για autorun από USB και για νομικές συνέπειες, αλλαγή βάρδιας, φωτογραφίες κάρτας και αίθουσας ελέγχου, ετικέτα NEONDROP, έλεγχος hash, δοκιμή με ανακατεύθυνση στο hosts, ο πίνακας με το σχέδιο. **Συνείδηση ενοχής:** διαγραφές μετά την ειδοποίηση διατήρησης, CCleaner, `wevtutil cl`, αναζητήσεις για διαγραφή και έκδοση, σβησμένα μηνύματα στο chat, η επιστολή στον Tobias («I did something tonight that I can't undo»).

**Ερ. 68 — Τι ΔΕΝ αποδεικνύεται:** ότι το USB μπήκε φυσικά στο HMI-07 φαίνεται μόνο από τη μνήμη και το chat. Δεν υπάρχουν logs του HMI ούτε πλάνα καμερών. Η εμπλοκή της Kurogane είναι **έμμεση** (cookie σύστασης και προσφορά εργασίας). Δεν ξέρουμε ποιοι είναι στην πραγματικότητα η Kira και ο Rook. Ο κώδικας του GLASSWING δεν υπάρχει στα τεκμήρια· υπάρχουν μόνο το configuration και το log του στη μνήμη.
</details>

---

## Σημειώσεις για τον διδάσκοντα

- **Παγίδες:** (1) οι ώρες του FAT είναι τοπικές, ενώ του registry και του Firefox είναι UTC· (2) το Autopsy δεν αναλύει τον Tor· (3) τα σβησμένα μηνύματα του chat υπάρχουν μόνο στις ελεύθερες σελίδες της SQLite· (4) το string του implant υπάρχει και σε UTF-16· (5) το έτος 2005 στη μνήμη είναι σκόπιμο· (6) η τρίτη εγγραφή του Κάδου είναι ψευδώς θετικό του Autopsy.
- **Βαθμολόγηση:** 68 ερωτήσεις, 1 μονάδα η καθεμία. Οι Ερ. 65–68 μετρούν ×3 (σύνθεση).
- **Επεκτάσεις:** ζητήστε από τους φοιτητές να μετατρέψουν το raw `.dd` του EV01 σε E01 με το FTK και να επαληθεύσουν τα hash. Ζητήστε τους επίσης να γράψουν κανόνα YARA που πιάνει τη συμβολοσειρά του implant και σε ASCII και σε UTF-16.

### Λίστα ελέγχου φοιτητή
- [ ] Hashes επαληθευμένα · ζώνη ώρας ρυθμισμένη
- [ ] Registry: σύστημα, χρήστης, USB, εκτυπωτές, Wi-Fi, εκτέλεση
- [ ] Web (Firefox + Tor χειροκίνητα), email, chat (μαζί με τα σβησμένα), πορτοφόλι
- [ ] EXIF/GPS, extension mismatch, διαγραμμένα/κρυφά αρχεία, Κάδος
- [ ] Event logs (System, Security, RDPClient, Partition, PowerShell) και Prefetch
- [ ] Volatility: διεργασίες, SIDs, yarascan (ASCII + wide)
- [ ] Συσχέτιση δίσκου ↔ μνήμης (serial USB, χρήστης, C2)
- [ ] Χρονολόγιο σε UTC και τελική αναφορά

## Αναπαραγωγή των τεκμηρίων

Ο φάκελος `generator/` (Python 3.11, Windows, χωρίς δικαιώματα διαχειριστή) περιέχει:
`gen_hives.py` (registry hives μέσω `RegLoadAppKey`), `build_case.py` + `gen_content.py` + `fat32.py` (εικόνα δίσκου), `inject_mem.py` (τοποθετεί τα στοιχεία στη μνήμη), `evtx.py` + `gen_evtx.py` (event logs, ελεγμένα με `Get-WinEvent` και python-evtx), `prefetch.py` + `gen_prefetch.py` (Prefetch v30/MAM, ελεγμένα με libscca και Autopsy), `fix_lnk.py` (αρχεία LNK). Η μνήμη βασίζεται στο δημόσιο δείγμα του Volatility Foundation `win-xp-laptop-2005-06-25.img`.

## Άδειες εικόνων και δεδομένων

**Φωτογραφίες (Wikimedia Commons), ενσωματωμένες στο EV01 με αλλαγές.** Οι φωτογραφίες σμικρύνθηκαν, κάποιες άλλαξαν χρωματικά (neon), και τους προστέθηκαν **φανταστικά** μεταδεδομένα EXIF/GPS για το σενάριο. Δεν δείχνουν τον φανταστικό σταθμό Helion-3.

| Αρχείο στο τεκμήριο | Πρωτότυπο | Δημιουργός | Άδεια |
|---|---|---|---|
| `IMG_20310225_174012.jpg` | [Bell Bend Nuclear Power Plant cooling towers from the east](https://commons.wikimedia.org/wiki/File:Bell_Bend_Nuclear_Power_Plant_cooling_towers_from_the_east.JPG) | Jakec | CC BY-SA 3.0 |
| `IMG_20310303_062744.jpg` (και το συνημμένο του email) | [Control Room of Chernobyl Nuclear Power Plant Unit 3](https://commons.wikimedia.org/wiki/File:Control_Room_of_Chernobyl_Nuclear_Power_Plant_Unit_3.jpg) | IAEA Imagebank | CC BY-SA 2.0 |
| `IMG_20310308_210455.jpg` | [(2005) Neon Reflections](https://commons.wikimedia.org/wiki/File:(2005)_Neon_Reflections_(5704607800).jpg) | Diego Torres Silvestre | CC BY 2.0 |

Οι τροποποιημένες εκδόσεις έργων CC BY-SA διατίθενται με την ίδια άδεια (CC BY-SA).

**Συνθετικές εικόνες.** Οι εικόνες `IMG_20310226_081433.jpg` (κάρτα πρόσβασης), `IMG_20310312_214001.jpg` (USB), `IMG_20310314_034702.jpg` (θέα της πόλης), `whiteboard_plan.png` και `kira_avatar.jpg` φτιάχτηκαν με Python/PIL για το σενάριο.

**Αντίγραφο μνήμης.** Το EV02 βασίζεται στο δημόσιο δείγμα του Volatility Foundation `win-xp-laptop-2005-06-25.img` (https://downloads.volatilityfoundation.org/volatility3/images/). Φανταστικές συμβολοσειρές του σεναρίου προστέθηκαν σε αχρησιμοποίητες περιοχές μνήμης των διεργασιών PID 944 και PID 2392. Όλα τα υπόλοιπα (διεργασίες, ο λογαριασμός «Sarah» κ.λπ.) προέρχονται από το αρχικό δείγμα.
