# Case "FIVE/NINE", Part 4: malware analysis (Mr. Robot)

[Ελληνικά](README_GR.md) | **English**

New York, May 2015. In [Lab 06](https://github.com/dr-skaragiannis/DFIR101-Digital-Forensics-and-Incident-Response/tree/main/Lab%2006/MrRobot) you examined the disk of the laptop `FSOC-ARCADE-02`, the arcade's network capture and the E Corp logs. The final report there ended with a gap: "*What `fuxsocy_cfg.exe` actually did. The binary is not in the evidence.*"

Now it is. The FBI found the "ROBOT" USB stick in a locker at the arcade, and Allsafe handed over the file it had quarantined from server CS30 on 15 April. As malware analysts, you have to explain what the two executables do, how they hide what they do, and whether their contents confirm or contradict the findings of Lab 06.

> **Fan-made and synthetic.** The case borrows names from the TV series *Mr. Robot* (USA Network, 2015–2019). Accounts, domains, IP addresses (RFC 5737 documentation ranges), passwords and text were written for this exercise. No material from the series is included.
>
> **The samples are harmless training programs.** They were written and compiled for this lab. They open no network connection, install no service or driver, run no command and delete no file. They only print what a real tool *would* do (a "dry run"). They do, however, use the same hiding techniques you meet in real malware: UPX packing, fake version info, XOR-protected strings, an activation-code check, an RC4-encrypted configuration, Base32 encoding, anti-debugging and dynamic API loading. Treat them like any unknown sample: in an isolated virtual machine.

## Contents

1. [The case](#the-case)
2. [Before you start](#before-you-start)
3. [Part A: Analysis walkthrough](#part-a-analysis-walkthrough)
4. [Part B: Exercises](#part-b-exercises)
5. [Part C: Results and conclusions](#part-c-results-and-conclusions)
6. [Files and limitations](#files-and-limitations)

## The case

| Evidence | Source | What we know from Lab 06 |
|---|---|---|
| **EV04** `samples/fuxsocy_cfg.exe` | "ROBOT" USB stick (`F:`), found at the arcade on 12 May | Run once from `F:` at **2015-05-11 02:12:30 UTC** (UserAssist, BAM). Darlene wrote on 8 May: "bring the stick with the cfg tool". |
| **EV05** `samples/svchost32.exe` | Allsafe quarantine, server CS30, path `C:\ecorp\fsociety\` | Installed as service `WinHelperSvc` at **2015-04-02 11:49:40 UTC** (event 7045). `cs30_conn.log` shows it connecting to **198.51.100.84** (Colby), while the firewall shows **203.0.113.22**. |

**The questions for the analysis:**

1. What kind of executables are these, how are they protected, and when were they compiled?
2. Who built them? Is there anything in the binary that links them to the laptop's user?
3. Who does `svchost32.exe` really talk to? Does that match the tampered log or the firewall?
4. What configuration does `fuxsocy_cfg.exe` hide, and how does it relate to the traffic to the Raspberry Pi and the DNS tunnel you saw in the PCAP?
5. Why was the tool run on the evening of 10 May, one day *after* the attack?

## Before you start

### Safety rules

- Work in a Windows 10/11 x64 virtual machine with **networking disabled** (or host-only) and take a snapshot before every run.
- Never run the samples on your own computer or on a lab computer outside the VM. The rule always applies, even when you are told a sample is harmless.
- Static analysis (Part A, steps 1–6) runs nothing. Dynamic analysis (step 7) happens only after the static analysis is complete.

### Files and tools

| File | Description |
|---|---|
| `samples/fuxsocy_cfg.exe` | EV04, the "cfg tool", x64, packed |
| `samples/svchost32.exe` | EV05, the CS30 `WinHelperSvc` service, x64 |
| `tools/pe_triage.py` | Static PE analysis with pefile (headers, sections, imports, version info, debug directory) |
| `tools/fivenine_decode.py` | XOR, arm-code and RC4 decoders. You find the parameters (key, addresses, length) yourself |
| `tools/memstrings.py` | Strings from the memory of a running process (same idea as System Informer → Memory → Strings) |
| `tools/DecompileToFile.java` | Script for Ghidra in headless mode |

| Tool | Version used | Purpose |
|---|---|---|
| [Detect It Easy](https://github.com/horsicq/Detect-It-Easy) (die, diec) | 4.0.0 | Packer/compiler detection, entropy, version info, debug directory |
| [pefile](https://github.com/erocarrera/pefile) + Python | 2024.8.26, Python 3.11 | Scriptable PE analysis |
| [UPX](https://github.com/upx/upx) | 5.3.1 | Unpacking (`upx -d`) |
| [010 Editor](https://www.sweetscape.com/010editor/) + `EXE.bt` | 17.0.2 | Structure analysis with a template |
| [Cutter](https://cutter.re/) (rizin) | 2.5.0 | Disassembly, graph, decompiler, strings, xrefs |
| [Ghidra](https://ghidra-sre.org/) | 12.2 (JDK 25) | Decompiler |
| [System Informer](https://systeminformer.sourceforge.io/) | 4.0 | Dynamic confirmation: process, signature, handles, memory |
| [CyberChef](https://gchq.github.io/CyberChef/) | web | Alternative way to do XOR, RC4, Base32 |

### Hashes (chain of custody)

| File | MD5 | SHA-256 |
|---|---|---|
| `fuxsocy_cfg.exe` | `7f86428f6527b14ef46e666baf80ca42` | `619a5128ab57c6a907c60b6d58abefaa017ada0141ad02b81c1c5686d7b12ce6` |
| `svchost32.exe` | `a9c461c65b577c57175681fb0463c59c` | `254fee39aa4d154d9165b64e2e6882680b4bc19b23d26443d33e3fda5ae75aeb` |

Compute them first, before you open the files with any tool:

```powershell
Get-FileHash .\samples\*.exe -Algorithm SHA256
Get-FileHash .\samples\*.exe -Algorithm MD5
```

### Preparing the workstation

```powershell
mkdir C:\Lab07\mr; cd C:\Lab07\mr
copy <repository folder>\Lab*07\MrRobot\samples\*.exe .
copy <repository folder>\Lab*07\MrRobot\tools\*.py .
python -m pip install pefile
# Detect It Easy, UPX, Cutter, Ghidra, System Informer: portable builds in C:\Lab07\tools
$env:PATH = "C:\Lab07\tools\upx;C:\Lab07\tools\die;" + $env:PATH
```

### How to load a file in each tool

| Tool | How |
|---|---|
| Detect It Easy (GUI) | `die.exe C:\Lab07\mr\fuxsocy_cfg.exe`, or drag the file onto the window. Tick **Advanced** so the heuristic rules are shown too. The **PE** button opens the detailed viewer (Sections, Import, Resources → Version, Debug, Entropy). |
| Detect It Easy (CLI) | `diec fuxsocy_cfg.exe` |
| pefile | `python pe_triage.py <file> [hdr] [sec] [imp] [ver] [dbg] [warn]` |
| UPX | `copy fuxsocy_cfg.exe fuxsocy_unpacked.exe`, then `upx -d fuxsocy_unpacked.exe`. Always work on a copy. |
| 010 Editor | File → Open, then Templates → Run Template → `EXE.bt`. From the command line: `010Editor.exe svchost32.exe -template:EXE.bt` |
| Cutter | Open File → choose the file → Analysis level **aaa** (auto analysis). Then: the **Functions** panel (left) and the **Disassembly**, **Graph**, **Decompiler** and **Strings** tabs. To go to a function or address, type its name (e.g. `fcn.1400016b3`) in the search box at the top. Right-click a string → *Show X-Refs* to see which function uses it. |
| Ghidra (GUI) | File → New Project → Import File → double-click → **Analyze** (defaults). Window → Functions, Search → For Strings, and the **Decompile** window next to the Listing. |
| Ghidra (headless) | `analyzeHeadless.bat C:\Lab07\ghidra_proj MR -import svchost32.exe -scriptPath C:\Lab07\ghidra_scripts -postScript DecompileToFile.java FUN_1400016b3 -deleteProject` |
| System Informer | Run as administrator. Start the sample from PowerShell, type its name in the search box, double-click the process → **General**, **Handles**, **Memory** tabs. |

## Part A: Analysis walkthrough

The order of the steps follows the methodology in the lab theory: first the identity of the file (triage), then removing the protection, then reading the code, and finally confirming by running it. The walkthrough shows the *method*. You find the specific values the exercises ask for yourself, in Part B.

### Step 1: First look with Detect It Easy

Open both files in DIE with **Advanced** ticked.

![DIE: fuxsocy_cfg.exe](screenshots/D01_die_fuxsocy_packed.png)

For `fuxsocy_cfg.exe` DIE detects **UPX**, and the heuristic rules add that section `UPX0` is RWX and that the entry point is in a non-code section. The *Time date stamp* field is shown in **your computer's time zone**, not in UTC. In the viewer, **PE → Entropy** shows that almost the whole file has entropy close to 8, i.e. compressed data:

![DIE: entropy](screenshots/D02_die_fuxsocy_entropy.png)

`svchost32.exe` is not packed, but DIE raises two heuristic warnings that deserve attention: *Fake or infected system file* and *Debug data: Contains Absolute PDB path*.

![DIE: svchost32.exe](screenshots/D04_die_svchost32.png)

The same analysis from the command line:

![diec](screenshots/P01_diec_both.png)

### Step 2: Structure of the packed file with pefile

```powershell
python pe_triage.py fuxsocy_cfg.exe warn hdr sec imp ver
```

![pefile: fuxsocy_cfg.exe](screenshots/P02_pefile_fuxsocy_packed.png)

What to check, in order:
- **Warnings:** pefile already warns about W+X sections and about imports "typical of packed executables".
- **Sections:** `UPX0` has `RawSize` 0 but a large `VirtSize`. It is empty on disk and is filled in memory at run time. `UPX1` has entropy close to 8.
- **Entry point:** it is in `UPX1`, i.e. in the unpacker stub, not in the program's own code.
- **Imports:** only a few functions (`LoadLibraryA`, `GetProcAddress`, `VirtualProtect`). The unpacker resolves the rest.
- **Version info:** what the file claims to be.

### Step 3: Unpacking

```powershell
copy fuxsocy_cfg.exe fuxsocy_unpacked.exe
upx -d fuxsocy_unpacked.exe
python pe_triage.py fuxsocy_unpacked.exe sec imp
```

![upx -d](screenshots/P03_upx_unpack.png)

After unpacking, the normal sections (`.text`, `.rdata`, `.data`, `.bss`) and the full import table appear. The first "suspicious" functions are already visible there, such as `IsDebuggerPresent` and `CheckRemoteDebuggerPresent`. The hash of the file produced by `upx -d` is **not** the same as the original executable before packing, so the IOC you record is always the hash of the sample as found.

### Step 4: Analysing svchost32.exe (headers, version info, debug directory)

```powershell
python pe_triage.py svchost32.exe hdr sec imp ver dbg
```

![pefile: svchost32.exe](screenshots/P04_pefile_svchost32.png)

The `[debug directory]` section shows a **CodeView (RSDS)** record. The linker writes there the path of the PDB file *on the computer where the build ran*. In DIE the same record is under **PE → Debug**:

![DIE: Debug](screenshots/D05_die_svchost32_pdb.png)

In 010 Editor, the `EXE.bt` template splits the file into structures (DOS header, NT header, section table, sections). The `.buildid` section (offset `9A00h`) holds the debug directory record:

![010 Editor](screenshots/E01_010_svchost32.png)

Look at the imports as well: there is no function from `advapi32.dll` (services, registry), even though the program pretends to be a service. This points to **dynamic loading** (`LoadLibraryA` + `GetProcAddress`), which you will confirm in the code.

![DIE: imports](screenshots/D07_die_svchost32_imports.png)

### Step 5: Reading the code with Cutter

Open `svchost32.exe` in Cutter (analysis level `aaa`). The file is stripped: functions are named `fcn.<address>`. Start from the strings:

![Cutter: Strings](screenshots/C01_cutter_svchost32_strings.png)

Among the readable strings (`advapi32.dll`, `OpenSCManagerA`, `CreateServiceA`, `netsvcs`, `Global\WinHelperSvc_00`) there is a run of meaningless sequences at addresses `0x14000a284` to `0x14000a3a9`. These are the encoded strings. The fact that `OpenSCManagerA` and `CreateServiceA` appear as text and not in the import table confirms dynamic loading.

The string `netsvcs` is used by one function only (right-click → *Show X-Refs*): `fcn.1400016b3`, which is `main`. The **Graph** shows its flow: check for the `-k netsvcs` arguments, create a mutex, then a series of calls to helper functions.

![Cutter: Graph](screenshots/C02_cutter_svchost32_main_graph.png)

The **Disassembly** tab shows the same instructions linearly, with comments for the arguments of API calls:

![Cutter: Disassembly](screenshots/C04_cutter_svchost32_main_disassembly.png)

Cutter's decompiler (jsdec) gives a first picture in pseudo-C:

![Cutter: Decompiler](screenshots/C03_cutter_svchost32_main_decompiler.png)

Function `fcn.1400014c0` is called many times with two arguments: an address in `.rdata` and a buffer. Its Graph shows a small loop with a single `xor` instruction:

![Cutter: XOR loop](screenshots/C05_cutter_svchost32_xdec_graph.png)

For `fuxsocy_cfg.exe` you **always work on the unpacked copy**. Its `main` (`fcn.140001b36`) is found from the string `license check failed`. The Graph shows the checks that come before any "useful" work:

![Cutter: fuxsocy main](screenshots/C06_cutter_fuxsocy_main_graph.png)

![Cutter: main decompiler](screenshots/C07_cutter_fuxsocy_main_decompiler.png)

### Step 6: Confirming with the Ghidra decompiler

Ghidra's decompiler recovers types and API names better than jsdec. Run it in the GUI or headless:

```powershell
$env:JAVA_HOME = "C:\Lab07\tools\jdk25\jdk-25.0.5.1+2"
analyzeHeadless.bat C:\Lab07\ghidra_proj MR -import C:\Lab07\mr\fuxsocy_unpacked.exe `
    -scriptPath C:\Lab07\ghidra_scripts -postScript DecompileToFile.java FUN_140001b36 -deleteProject
```

![Ghidra: fuxsocy_cfg main](screenshots/G03_ghidra_fuxsocy_main.png)

The output shows the order clearly: anti-debugging, the `--arm`/`--wipe` check, the code check in `FUN_1400016c6`, the mutex, decryption by `FUN_1400014c0` into a buffer at `DAT_14000f040`, and the choice of mode. Use these names to give the functions your own names (Cutter: `Rename`, Ghidra: `L`), such as `arm_ok`, `rc4`, `do_arm`, `do_wipe`.

### Step 7: Dynamic confirmation (VM only)

Only after you understand the code, run the samples in the VM with no network. Without the right arguments they do nothing, and that is already a finding:

![Run without a code](screenshots/T02_run_fuxsocy_decoy.png)

![Running svchost32.exe](screenshots/T05_run_svchost32.png)

While a sample is running (both wait 120 seconds), open it in System Informer: the **General** tab for the publisher and signature, the **Handles** tab filtered on `Mutant` for mutexes, and **Memory → Strings** (or `memstrings.py`) for the strings that now sit decrypted in memory.

![System Informer](screenshots/S01_si_fuxsocy_process.png)

## Part B: Exercises

For each answer record: **Finding, Tool, Address or file structure, Link to Lab 06**. The solutions are hidden. Try first on your own.

### Exercise 1: Identity and packing

Which of the two samples is packed, with which packer and version? Give three structural features from the pefile output that prove it independently of the DIE signature. What is the SHA-256 of the file produced by `upx -d`, and why does your report record the hash of the original sample as the IOC?

<details>
<summary>Solution</summary>

![DIE](screenshots/D01_die_fuxsocy_packed.png)
![pefile](screenshots/P02_pefile_fuxsocy_packed.png)
![upx](screenshots/P03_upx_unpack.png)

**`fuxsocy_cfg.exe`** is packed, with **UPX 5.31** (DIE: `Packer: UPX (5.31) [NRV, brute]`). Independently of the signature:
1. `UPX0` has **RawSize 0x0** and VirtSize 0xf000: empty on disk, filled in memory.
2. `UPX1` has **entropy 7.90** and **RWX** permissions, as does `UPX0`.
3. The **entry point (0x15530) is in `UPX1`**, not in a normal code section.
4. Only **5 imports** (`LoadLibraryA`, `GetProcAddress`, `VirtualProtect`, `ExitProcess`, `exit`), against 57 after unpacking.

The file produced by `upx -d` has SHA-256 `333bfe6a8dc9989803d9275418ba6aebbe5fbd13bc672a39f8477a3aec69e93c` (it may differ on your computer depending on the UPX version). The IOC is `619a5128…2ce6`, because that is the file on the USB stick, and the one an antivirus or EDR would find on another machine. The names `UPX0`/`UPX1` alone prove nothing, because they are easy to change.

`svchost32.exe` is not packed: normal sections, `.text` entropy 6.20, entry point in `.text`.
</details>

### Exercise 2: Compile time and timeline

What is the compile date and time of each sample in UTC? Why does DIE show a different time? Place both times on the Lab 06 timeline (installation of the `WinHelperSvc` service, Darlene's email, execution from `F:`). Could this value have been forged?

<details>
<summary>Solution</summary>

![pefile svchost32](screenshots/P04_pefile_svchost32.png)

| Sample | TimeDateStamp | UTC | EDT (UTC−4) |
|---|---|---|---|
| `svchost32.exe` | `0x551c7cd2` | **2015-04-01 23:18:42** | 1 Apr, 19:18:42 |
| `fuxsocy_cfg.exe` | `0x554d4995` | **2015-05-08 23:41:09** | 8 May, 19:41:09 |

DIE shows `2015-04-02 02:18:42` and `2015-05-09 02:41:09`, i.e. the same moment in the analyst's time zone (UTC+3). pefile gives the value in UTC.

Timeline:
- `svchost32.exe` was compiled **12 hours, 30 minutes and 58 seconds** before it was installed as a service on CS30 (7045, 2015-04-02 11:49:40 UTC) and before the Security log was cleared (1102, 11:52:14 UTC).
- `fuxsocy_cfg.exe` was compiled on the evening of 8 May, the day Darlene asked for "the stick with the cfg tool", and **one day before** day zero. It was run from `F:` at 2015-05-11 02:12:30 UTC.

The linker writes `TimeDateStamp`, but a hex editor changes it in seconds. Here the value is consistent with every independent piece of evidence (events, emails, UserAssist), and the same timestamp is in the debug directory record as well. Agreement between independent sources is what gives the finding its value, not the value on its own.
</details>

### Exercise 3: Masquerading

Record what each sample claims to be (version info) and the evidence that the claim is false. What does DIE's *Fake or infected system file* warning mean? What does the System Informer General tab show for the publisher?

<details>
<summary>Solution</summary>

![version fuxsocy](screenshots/D03_die_fuxsocy_version.png)
![version svchost32](screenshots/D06_die_svchost32_version.png)
![SI general](screenshots/S04_si_svchost32_general.png)
![SI general fuxsocy](screenshots/S02_si_fuxsocy_general.png)

| | `svchost32.exe` | `fuxsocy_cfg.exe` |
|---|---|---|
| CompanyName | Microsoft Corporation | Allsafe Cybersecurity |
| FileDescription | Host Process for Windows Services | Allsafe HVAC Telemetry Config |
| OriginalFilename | `svchost.exe` | `hvac_cfg.exe` |
| ProductName | Microsoft Windows Operating System | Allsafe EDR Sensor Tools |

Evidence against the claims:
1. **Name and location:** the real `svchost.exe` lives in `C:\Windows\System32`, not in `C:\ecorp\fsociety\`, and is not called `svchost32.exe`. The `OriginalFilename` (`svchost.exe`) does not match the file name.
2. **Signature:** neither file has a digital signature (empty security directory). Every operating-system file Microsoft ships is signed. System Informer shows the publisher as **(UNVERIFIED) Microsoft Corporation**: it copies the text from the version info but cannot verify it.
3. **Toolchain:** DIE detects **MinGW** and pefile shows a `.buildid` section. Microsoft files are built with MSVC and carry a Rich header.
4. An absolute **PDB path** in a user's personal folder (Exercise 4).

*Fake or infected system file* is a DIE heuristic: the version info claims to be a Microsoft system file, but the file's structure does not match a Microsoft build. `fuxsocy_cfg.exe` poses as an Allsafe tool, the company Elliot worked for, so it looks legitimate if someone sees it on the stick.
</details>

### Exercise 4: Who built svchost32.exe?

Find the PDB path in `svchost32.exe` with two different tools. Which user name does it contain, and which Lab 06 evidence does it link to? What does this finding prove, and what does it **not** prove?

<details>
<summary>Solution</summary>

![DIE Debug](screenshots/D05_die_svchost32_pdb.png)

Debug directory, type `IMAGE_DEBUG_TYPE_CODEVIEW`, `RSDS` record at offset `0x9A1C`:

**`C:\Users\elliot\fsoc\cs30\x64\Release\svchost32.pdb`**

- User **`elliot`** is the account on laptop `FSOC-ARCADE-02` (Lab 06, Q1.3).
- The folder `fsoc\cs30` names the group and the target, **before** the attack on CS30.
- The person who built the implant was also the Allsafe incident responder who "found" it and wrote the report against Colby.

What it does not prove: the PDB path is plain text and can hold any value (a false flag), like the timestamp. Its value is that it agrees with all the other evidence (user name, timeline, the IP from Exercise 5). It does not prove who was physically at the keyboard.
</details>

### Exercise 5: The hidden strings of svchost32.exe

Find the function that decodes the strings in Cutter or Ghidra. What are the algorithm and the key? Decode all the strings and answer:
- Which IP and port does the implant contact, and with which beacon interval?
- Which account and password are created, and which name does the driver hide?
- What is the FLAG?

Compare the IP with `cs30_conn.log` and the firewall's `kern.log` (Lab 06, Q3.6). Compute the gap between the two lines of `cs30_conn.log` (00:06:20 and 01:58:03 EDT). What do you conclude?

<details>
<summary>Solution</summary>

![Cutter XOR](screenshots/C05_cutter_svchost32_xdec_graph.png)
![Ghidra](screenshots/G01_ghidra_svchost32_xdec_main.png)
![Ghidra: API and commands](screenshots/G02_ghidra_svchost32_api_cmds.png)
![decode](screenshots/T01_xor_decode.png)

`fcn.1400014c0` reads byte by byte, **XORs with `0x4d`** and stops when the encoded byte is `0x4d` (i.e. when the result is 0, the end of the string). In CyberChef: *From Hex → XOR (key 4d, HEX)*. With the lab tool:

```powershell
python fivenine_decode.py xor svchost32.exe 0x4d
```

| Address | String | Meaning |
|---|---|---|
| `0x14000a3a8` | `203.0.113.22` | C2 (port 443 from the `printf`, interval `0x1a2f` = **6703 s**) |
| `0x14000a398` | `fsociety` | name prefix the driver hides |
| `0x14000a388` | `\\.\ecorpdiag` | device of the rootkit driver `ecorpdiag.sys` |
| `0x14000a360` | `C:\ecorp\fsociety\fsociety00.dat` | the "marker" file |
| `0x14000a320` | `net user ecorp_sync Sync!2015apr /add` | backdoor account |
| `0x14000a2e0` | `net localgroup Administrators ecorp_sync /add` | added to Administrators |
| `0x14000a2c0` | `attrib +h +s C:\ecorp\fsociety` | hide the folder |
| `0x14000a2a8` | `LEAVE ME HERE` | fsociety's "readme" |
| `0x14000a280` | `FSOC{r00tk1t_c2_w4s_n3v3r_c0lby}` | **FLAG** |

`fcn.1400014fb` decodes the flag into a stack buffer and wipes it immediately, without ever printing it. Only static analysis finds it.

Comparison with Lab 06:
- The account, the password, the `attrib` command and `LEAVE ME HERE` match the CS30 events 4688/4720/4732 exactly (Q3.3).
- The C2 IP is **203.0.113.22**, the arcade's public IP (Q2.4), the same one the firewall records. **Colby's IP 198.51.100.84 is nowhere in the binary.**
- 01:58:03 − 00:06:20 = 1 hour 51 minutes 43 seconds = **6703 s**, exactly the implant's beacon interval. The log lines are real beacons, but their destination was edited by hand (4663 WriteData and timestomp, Q3.5).

Conclusion: the binary itself proves that `cs30_conn.log` was forged and that the case against Colby was staged.
</details>

### Exercise 6: Anti-analysis and the activation code of fuxsocy_cfg.exe

Which anti-debugging techniques does `fuxsocy_cfg.exe` use, and what does it do when it detects a debugger? Which arguments does it accept? Find the function that checks the activation code (arm code), explain the algorithm and recover the code without brute force.

<details>
<summary>Solution</summary>

![Cutter arm disassembly](screenshots/C08_cutter_fuxsocy_arm_disassembly.png)
![Cutter arm graph](screenshots/C09_cutter_fuxsocy_arm_graph.png)
![Cutter arm decompiler](screenshots/C10_cutter_fuxsocy_arm_decompiler.png)
![Ghidra arm + rc4](screenshots/G04_ghidra_fuxsocy_arm_rc4.png)

**Anti-debugging:** `IsDebuggerPresent()` and `CheckRemoteDebuggerPresent(GetCurrentProcess(), &flag)`. If a debugger is found, the program prints the decoy *Allsafe HVAC Telemetry Config 1.2 - no supported device found.* and exits. The same message appears without arguments, so an analyst who simply runs it believes it is an innocent tool.

**Arguments:** `--arm <code>` or `--wipe <code>`.

**Code check** (`fcn.1400016c6`):
- the length must be **14** (`0xe`),
- for every position `i`: `code[i] XOR (0x33 + 7*i) == ARM_CHK[i]`, where `ARM_CHK` is 14 bytes at address **`0x14000b4a8`**.

Because XOR is reversible, `code[i] = ARM_CHK[i] XOR (0x33 + 7*i)`. The bytes at `0x14000b4a8` are `75 73 17 0d 62 18 14 2a 2e 5f 4b b2 b7 be`:

```powershell
python fivenine_decode.py arm 7573170d6218142a2e5f4bb2b7be
```

Result: **`FIVE-NINE-2200`**, the date 5/9 and the 22:00 time of day zero.

![arm + rc4](screenshots/T03_arm_decrypt.png)
</details>

### Exercise 7: The encrypted configuration

Which algorithm decrypts the configuration, with which key, from which address and with which length? Decrypt it. Map each field to a finding in the Lab 06 PCAP (Q2.10, Q2.12, Q2.13). What is the FLAG? Which encoding is used for the DNS queries?

<details>
<summary>Solution</summary>

![Cutter RC4 graph](screenshots/C11_cutter_fuxsocy_rc4_graph.png)
![Ghidra Base32 + wipe](screenshots/G05_ghidra_fuxsocy_b32_wipe.png)
![decrypt](screenshots/T03_arm_decrypt.png)

`fcn.1400014c0` is **RC4**. You recognise it by its structure (Ghidra):
1. a 256-iteration loop that fills an array with 0…255,
2. a second 256-iteration loop with `j = j + S[i] + key[i % keylen]` and a swap (KSA),
3. a loop over every byte with `i = i + 1`, `j = j + S[i]`, a swap, and `out = in XOR S[S[i] + S[j]]` (PRGA).

From the call in `main`: key = the arm-code argument (**`FIVE-NINE-2200`**, 14 bytes), data at **`0x14000b360`**, length **`0x142`** (322 bytes), output at `0x14000f040` (`.bss`).

```powershell
python fivenine_decode.py rc4 fuxsocy_unpacked.exe 0x14000b360 0x142 FIVE-NINE-2200
```

| Field | Value | Finding in Lab 06 |
|---|---|---|
| `relay` | `http://relay.smny1-hvac.net:8080/api/v1/task` | Q2.12: API at 203.0.113.50:8080 |
| `auth` | `samsepi0l:STLMTN-vault-b!` | Q2.12: HTTP Basic auth |
| `node`, `zone` | `SMNY1-PI`, `vault-b` | Q2.13: the Pi at Steel Mountain, Vault B |
| `action`, `target`, `suppress_bms_alarm` | `override`, `max`, `true` | Q2.13/Q2.14: heat to maximum, alarms suppressed |
| `at` | `2015-05-09T22:00:00-04:00` | Q2.13: scheduled for 22:00 EDT |
| `wipe_action`, `wipe_path` | `restore`, `/boot/thermo.py` | Q1.18: `Copy-Item thermo.py E:\boot\` |
| `dns`, `beacon` | `t.wr-relay.net`, `SAMSEPI0L READY STAGE1 ARMED` | Q2.10: DNS tunnel to the Dark Army |
| `flag` | **`FSOC{cfg_t00l_4rm5_th3_p1}`** | |

`fcn.14000160a` encodes `beacon` in **lowercase Base32** (alphabet `abcdefghijklmnopqrstuvwxyz234567`, no padding) and splits it into 30-character labels:

![arm run](screenshots/T04_run_fuxsocy_arm.png)

The names `00.knau2u2fkbetatbakjcucrczebjviq.t.wr-relay.net` and `01.khiuysaqksjvcui.t.wr-relay.net` are **exactly** the TXT queries in the PCAP at 01:20 UTC, and the JSON printed by `--arm` is byte for byte the body of `POST /api/v1/task` at 01:58:40 UTC. `fuxsocy_cfg.exe` is the tool that produced the attack on Steel Mountain.
</details>

### Exercise 8: Dynamic confirmation and the `--wipe` mode

Run (in the VM) `svchost32.exe -k netsvcs` and `fuxsocy_cfg.exe --arm <code>`. Which mutexes do they create? Which decrypted strings do you find in their memory, and in which section? What does the `--wipe` mode do, and how does it explain why the tool was run from `F:` on 10 May at 22:12 EDT? Why did that mode probably fail?

<details>
<summary>Solution</summary>

![SI fuxsocy handles](screenshots/S03_si_fuxsocy_handles.png)
![SI svchost32 handles](screenshots/S05_si_svchost32_handles.png)
![memstrings](screenshots/T06_memstrings.png)
![wipe](screenshots/T02_run_fuxsocy_decoy.png)

**Mutexes** (System Informer → Handles, type *Mutant*):
- `svchost32.exe`: `\BaseNamedObjects\WinHelperSvc_00` (in the code, `Global\WinHelperSvc_00`). The implant exits if the mutex already exists (`GetLastError() == 0xb7`, ERROR_ALREADY_EXISTS), so only one copy runs.
- `fuxsocy_cfg.exe`: `\BaseNamedObjects\fsoc_5-9_cfg`.

The `Global\` prefix in the code appears in System Informer as `\BaseNamedObjects\`. Mutex names are good IOCs for hunting on other hosts (e.g. Sysinternals `handle.exe -a WinHelperSvc_00` or an EDR rule).

**Memory:** while `fuxsocy_cfg.exe` runs, the whole configuration (including `auth` and `flag`) sits decrypted at `image base + 0xf040`, i.e. in the `.bss` section (Ghidra's `DAT_14000f040`). In `svchost32.exe` the IP `203.0.113.22` is at `image base + 0xf060`. The dynamic analysis confirms the static one without needing the code or the XOR key. This is the advantage of memory analysis against encryption.

**The `--wipe` mode** (`fcn.140001a4e`): it sends the Pi `{"node":"SMNY1-PI","action":"restore","path":"/boot/thermo.py"}` to restore the original script, then runs `cmd /c ping 127.0.0.1 -n 3 > nul & del /f /q "<the executable itself>"`. The `ping` is a 2–3 second delay so the process exits before the delete (**self-delete**, MITRE ATT&CK T1070.004).

The run on 10 May at 22:12 EDT fits `--wipe`: it sits among the other anti-forensic actions of that evening (deletions, `wevtutil cl`, the `hosts` change at 22:40). The executable was **not** deleted, though: it was found on the stick. The most likely explanation is that the Pi had been offline since 22:33 on 9 May (Q2.14, `504 node unreachable`), so the restore failed and the tool never reached the delete step. This is a **hypothesis**: the PCAP covers only 9 May, so there is no network capture for 10 May.
</details>

## Part C: Results and conclusions

### Summary (static analysis report)

| | EV05 `svchost32.exe` | EV04 `fuxsocy_cfg.exe` |
|---|---|---|
| Type | PE32+ x64 console, MinGW, stripped | PE32+ x64 console, MinGW, **UPX 5.31** |
| Compiled | 2015-04-01 23:18:42 UTC | 2015-05-08 23:41:09 UTC |
| Masquerade | "Microsoft, Host Process for Windows Services" | "Allsafe HVAC Telemetry Config" |
| Hiding | XOR `0x4d` strings, dynamic loading of service APIs | Packing, anti-debugging, arm code, RC4, Base32 |
| Function | CS30 backdoor service: C2 beacon, admin account, hidden folder, cooperation with a rootkit driver | Control tool for the Steel Mountain Pi: `--arm` (heat at 22:00, alarms suppressed, DNS beacon) and `--wipe` (restore, self-delete) |
| Attribution | PDB in `C:\Users\elliot\fsoc\cs30\` | Code and configuration match the PCAP from `elliot`'s laptop |

### Indicators of compromise (IOCs)

| Type | Value |
|---|---|
| SHA-256 | `619a5128ab57c6a907c60b6d58abefaa017ada0141ad02b81c1c5686d7b12ce6` (`fuxsocy_cfg.exe`) |
| SHA-256 | `254fee39aa4d154d9165b64e2e6882680b4bc19b23d26443d33e3fda5ae75aeb` (`svchost32.exe`) |
| imphash | `6e9af01054bda9884eebdd0a0fa41d68` (`svchost32.exe`) |
| IP:port | `203.0.113.22:443` (C2), `203.0.113.50:8080` (Pi relay) |
| Domain | `relay.smny1-hvac.net`, `t.wr-relay.net` |
| Mutex | `Global\WinHelperSvc_00`, `Global\fsoc_5-9_cfg` |
| Service / driver | `WinHelperSvc`, `ecorpdiag` (`\\.\ecorpdiag`) |
| Account | `ecorp_sync` / `Sync!2015apr` |
| Path | `C:\ecorp\fsociety\`, `C:\ecorp\fsociety\fsociety00.dat` |
| PDB | `C:\Users\elliot\fsoc\cs30\x64\Release\svchost32.pdb` |
| Credentials | `samsepi0l:STLMTN-vault-b!` |

### YARA rules

```yara
rule FIVE_NINE_WinHelperSvc
{
    meta:
        description = "CS30 WinHelperSvc implant (DFIR101 Lab 07 training sample)"
    strings:
        $svc  = "WinHelperSvc_00" ascii
        $arg  = "netsvcs" ascii
        $pdb  = "\\fsoc\\cs30\\" ascii
        $c2x  = { 7F 7D 7E 63 7D 63 7C 7C 7E 63 7F 7F 4D }   // "203.0.113.22" XOR 0x4d
    condition:
        uint16(0) == 0x5A4D and 3 of them
}

rule FIVE_NINE_fuxsocy_cfg
{
    meta:
        description = "fsociety HVAC cfg tool (DFIR101 Lab 07 training sample), packed or unpacked"
    strings:
        $upx  = "UPX!" ascii
        $ver  = "Allsafe HVAC Telemetry Config" wide
        $b32  = "abcdefghijklmnopqrstuvwxyz234567" ascii
        $mtx  = "fsoc_5-9_cfg" ascii
        $chk  = { 75 73 17 0D 62 18 14 2A 2E 5F 4B B2 B7 BE }
    condition:
        uint16(0) == 0x5A4D and (($ver and ($upx or $b32)) or $chk or $mtx)
}
```

Both rules were tested: each matches its sample (`fuxsocy_cfg.exe` packed and unpacked, `svchost32.exe`) and neither matches `C:\Windows\System32\svchost.exe` or `kernel32.dll`.

### Mapping to MITRE ATT&CK

| Technique | Where it shows |
|---|---|
| T1027.002 Software Packing | UPX on `fuxsocy_cfg.exe` |
| T1027 / T1140 Obfuscated Files, Deobfuscate/Decode | XOR `0x4d`, RC4, Base32 |
| T1036.005 Masquerading: Match Legitimate Name | `svchost32.exe`, Microsoft/Allsafe version info |
| T1622 Debugger Evasion | `IsDebuggerPresent`, `CheckRemoteDebuggerPresent` |
| T1543.003 Windows Service | `WinHelperSvc`, `-k netsvcs` |
| T1014 Rootkit | `\\.\ecorpdiag`, hiding `fsociety*` |
| T1136.001 Create Local Account | `ecorp_sync` |
| T1071.004 DNS (C2) | `t.wr-relay.net`, TXT queries |
| T1070.004 File Deletion | self-delete in `--wipe` |

### Conclusions

1. **`svchost32.exe` clears Terry Colby.** The implant is configured to contact only 203.0.113.22, the public IP of fsociety's arcade. Colby's IP is not in the code. The beacon interval (6703 s) matches the two lines of `cs30_conn.log` exactly, so the lines are genuine in time but forged in destination.
2. **The implant was built under the `elliot` account**, 12.5 hours before it was installed, in a folder named `fsoc\cs30`. The same person "discovered" it two weeks later as the incident responder.
3. **`fuxsocy_cfg.exe` is the tool of the Steel Mountain attack.** Its encrypted configuration holds the relay, the credentials, the override command and the 22:00 time, and it produces the PCAP traffic (POST and DNS tunnel) byte for byte.
4. **The Lab 06 gap is partly closed.** The run on 10 May was most likely the `--wipe` mode, part of the cover-up. The fact that the file survived on the stick shows the self-delete did not complete.
5. **Method:** no single indicator stands on its own. Timestamps, PDB paths, version info and names are easy to change. The attribution rests on the **agreement** between the code and independent evidence: Windows events, the firewall, the PCAP, the registry and files on the laptop.

**What is not proven:** who typed the commands, whether the `ecorpdiag.sys` driver really did what the implant implies (the driver file is not in the evidence), and what happened on the network on 10 May.

## Files and limitations

```
samples/       fuxsocy_cfg.exe (EV04), svchost32.exe (EV05)
tools/         pe_triage.py, fivenine_decode.py, memstrings.py, DecompileToFile.java
screenshots/   D* Detect It Easy, P* pefile/diec/UPX, E* 010 Editor, C* Cutter, G* Ghidra,
               T* execution and decoding, S* System Informer
Lab07_MrRobot_Malware_Analysis_GR.pdf, Lab07_MrRobot_Malware_Analysis_EN.pdf
```

- The samples were compiled with MinGW-w64 (GCC 16) for x64 and given a fixed `TimeDateStamp` and PDB path for the scenario. The source code is not published, so it does not give away the solutions.
- The Ghidra screenshots come from the Ghidra 12.2 decompiler in headless mode (`DecompileToFile.java`). In the GUI you see the same code in the Decompile window.
- IDA Free can be used instead of Ghidra (it needs a free account at my.hex-rays.com). The function addresses are the same.
- The UPX version affects the hash of the unpacked file, but not the addresses used in the exercises.
- The beacon interval, the account and the IP were chosen to agree with the Lab 06 evidence.
