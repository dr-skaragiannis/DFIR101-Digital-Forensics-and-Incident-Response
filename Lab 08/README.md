# Memory Forensics

> 🇬🇷 [Ελληνική έκδοση (Greek version)](README_GR.md)

Memory forensics is a crucial subfield in digital forensics, which involves acquisition and analysis of a computer's volatile memory or, in other words, the computer's RAM. The information stored in a computer's RAM can provide valuable insights into the state the system at the time of acquisition. The acquired memory is normally referred to as a memory dump, and can be particularly useful in identifying running processes, user credentials, network connections, registry keys, encryption keys, browser history, clipboard contents, and other valuable information.

In this lab, we'll explore the fundamentals of memory forensics, including techniques, and tools for collecting and analyzing memory dumps to support incident response, malware analysis, and other forensic investigations.

## Acquiring Memory Dumps

Acquiring evidence is always the initial step in any digital forensics investigation, and in memory forensics, this means acquiring a computer's volatile memory. There are several tools we can use for acquiring memory dumps on live machines, however, the most common ones include:

- DumpIt — a light-weight command-line utility for Windows.
- FTK Imager — a popular image forensics tool.
- Redline — a memory analysis tool developed by FireEye.


> 💡 To acquire a memory image from offline Windows machines, we can extract it from `%SystemDrive%/hiberfil.sys`, which contains a compressed memory image from the previous boot that is normally kept to provide faster boot-up times.

In this lab, we'll be using DumpIt to collect a memory dump file for analysis, which can be downloaded from [https://raw.githubusercontent.com/thimbleweed/All-In-USB/master/utilities/DumpIt/DumpIt.exe](https://raw.githubusercontent.com/thimbleweed/All-In-USB/master/utilities/DumpIt/DumpIt.exe).

> Note: Acquiring a memory dump can be a time-consuming process, so you may use the memory dump that is available for download at the link provided in the next section. 

When you have downloaded the tool, go ahead and double-click on the executable file. This will launch a command prompt that will ask you to confirm the memory capture by typing 'y' or 'n'. Type 'y' to confirm, and the tool will immediately initiate the memory capture process:

```
DumpIt - v1.3.2.20110401 - One click memory memory dumper
  Copyright (c) 2007 - 2011, Matthieu Suiche <http://www.msuiche.net>
  Copyright (c) 2010 - 2011, MoonSols <http://www.moonsols.com>

    Address space size:       19042140160 bytes (  18160 Mb)
    Free space size:         188405813248 bytes ( 179677 Mb)

    * Destination = \??\C:\Users\saadj\Downloads\DESKTOP-ABCDEFG-20230402-184706.raw

	  --> Are you sure you want to continue? [y/n]
		+ Processing...
```

As a result, the memory dump file will be saved in the same directory where the tool was launched.

> 💡 The memory dump file extension can vary depending on the tool used to create the dump. Some common extensions for memory dumps include `.raw`, `.mem`, `.vmem`, and `.bin`.

## Analyzing Memory Dumps

Analyzing memory dumps can provide valuable information about the state of a system at the time of memory dump acquisition, such as running processes, network connections, user credentials, browser history, encryption keys, any anything else that might have been present in the memory at the time of its acquisition, including any artifacts that may have been left by malware. This is especially useful in case of file-less malware that tend to reside inside the memory.

Enter [Volatility 3](https://github.com/volatilityfoundation/volatility3), the tool we'll be using to analyze memory dumps. It is open-source, written in Python, and the standard memory forensics framework used by investigators.

> ⚠️ **Volatility 3 only.** This lab and the [Mr. Robot case](MrRobot/README.md) use **Volatility 3**. Volatility 2 runs on Python 2, which reached end of life on 1 January 2020, and it is no longer developed. Do not install Python 2 or Volatility 2. The only exception in Lab 08 is the [MemLabs walkthrough](MemLabs/README.md), which uses the standalone Volatility 2.6 executable for Windows (no Python needed) and explains why. The examples below were run with Volatility 3 Framework **2.28.2**.

### Installing Volatility 3

Volatility 3 needs **Python 3.8 or newer**. The commands below follow the official installation instructions ([Volatility 3 README, "Installing"](https://github.com/volatilityfoundation/volatility3#installing)), which install the release published on PyPI. The installer adds a command called `vol`.

**Windows**

1. Install Python 3 from [python.org](https://www.python.org/downloads/windows/). In the first screen of the installer, tick **Add python.exe to PATH**. You can also install it from PowerShell with `winget install Python.Python.3.12`.
2. Open a new PowerShell window and run:
   ```powershell
   python -m pip install volatility3==2.28.2
   vol -h
   ```
3. If PowerShell says that `vol` is not recognized, the Python `Scripts` folder is not on your PATH. `pip` prints that folder in a warning during the installation (`WARNING: The script vol.exe is installed in '...' which is not on PATH`). Add it for the current session with `$env:Path += ";<that folder>"`, or reinstall Python with the PATH option ticked.

**Ubuntu / Debian**

Recent Ubuntu (23.04 and later) and Debian (12 and later) do not let `pip` install into the system Python (error `externally-managed-environment`). Use `pipx`, which puts each tool in its own environment:

```bash
sudo apt update
sudo apt install -y pipx
pipx ensurepath
pipx install volatility3==2.28.2
```

Close the terminal and open a new one, so that `~/.local/bin` is on your PATH, then check with `vol -h`.

**Other Linux distributions**

Install `pipx` with your package manager and continue as on Ubuntu:

| Distribution | Command |
|---|---|
| Fedora | `sudo dnf install pipx` |
| Arch / Manjaro | `sudo pacman -S python-pipx` |

```bash
pipx ensurepath
pipx install volatility3==2.28.2
vol -h
```

Without `pipx`, a virtual environment works on any distribution (on Debian/Ubuntu install `python3-venv` first):

```bash
python3 -m venv ~/vol3
~/vol3/bin/pip install volatility3==2.28.2
~/vol3/bin/vol -h
```

**Check the installation.** `vol -h` should start with the version line and list the plugins:

```
$ vol -h
Volatility 3 Framework 2.28.2
usage: vol.exe [-h] [-c CONFIG] [--parallelism [{processes,threads,off}]]
<SNIPPED>
```

> 💡 **Symbols.** Volatility 3 needs the symbol table of the exact kernel in the dump. For Windows it downloads the symbols from Microsoft automatically the first time it meets a new kernel, and caches them. So the first run needs an Internet connection and takes longer (you will see `Updating caches` and `Downloading` progress messages). For Linux and macOS dumps the symbol table must be provided separately, as in the [Mr. Robot case](MrRobot/README.md).

> 💡 **Optional.** The YARA plugins (`windows.vadyarascan`, `yarascan.YaraScan`) need one more package: `python -m pip install yara-python` (Windows) or `pipx inject volatility3 yara-python` (Linux with `pipx`). The rest of this lab does not need it.

### Getting the Memory Dump

You can either use DumpIt or FTK Imager to collect a memory dump, or download the dump I've already acquired from [https://drive.google.com/file/d/1Gwe4jbv5qXO5WXQ-2p4N24HP6thC7l4Z/view?usp=sharing](https://drive.google.com/file/d/1Gwe4jbv5qXO5WXQ-2p4N24HP6thC7l4Z/view?usp=sharing). The download is `memdump_sample.zip`; extract it to get `sample.mem`.

Every Volatility 3 command has the same shape: the dump with `-f`, then the plugin. Plugin names start with the operating system (`windows.`, `linux.`, `mac.`). Unlike Volatility 2, there is no `--profile`: Volatility 3 identifies the operating system on its own.

```
vol -f <memory dump> <plugin> [plugin options]
```

### Identifying the System

The `windows.info` plugin replaces Volatility 2's `imageinfo`. It finds the Windows kernel in the dump and prints its version:

```
$ vol -f sample.mem windows.info
Volatility 3 Framework 2.28.2

Variable	Value

Kernel Base	0xf80002603000
DTB	0x187000
Is64Bit	True
IsPAE	False
layer_name	0 WindowsIntel32e
memory_layer	1 FileLayer
KdVersionBlock	0xf800027f4068
Major/Minor	33036.65506
MachineType	19597
KeNumberProcessors	0
SystemTime	2023-04-02 15:04:02+00:00
NtSystemRoot	C:\Windows
NtMajorVersion	6
NtMinorVersion	1
<SNIPPED>
```

`NtMajorVersion 6` and `NtMinorVersion 1` mean Windows 7, 64-bit. Some values, however, make no sense: a machine with `KeNumberProcessors 0`, and a `Major/Minor` of `33036.65506`. Keep that in mind and list the processes.

### Listing Running Processes

The `windows.pslist` plugin walks the kernel's list of active processes:

```
$ vol -f sample.mem windows.pslist
Volatility 3 Framework 2.28.2

PID	PPID	ImageFileName	Offset(V)	Threads	Handles	SessionId	Wow64	CreateTime	ExitTime	File output

```

Empty. A Windows system without a single process is impossible, so the problem is in the analysis, not in the system. `windows.psscan` finds processes in a different way: it does not follow the kernel's list, it scans the whole dump for process structures:

```
$ vol -f sample.mem windows.psscan
Volatility 3 Framework 2.28.2

PID	PPID	ImageFileName	Offset(V)	Threads	Handles	SessionId	Wow64	CreateTime	ExitTime	File output

556	440	lsass.exe	0x349550	6	554	0	False	2023-04-02 14:55:53.000000 UTC	N/A	Disabled
544	440	services.exe	0x4c7b30	10	196	0	False	2023-04-02 14:55:53.000000 UTC	N/A	Disabled
2660	2128	DumpIt.exe	0x7ec060	2	51	1	True	2023-04-02 15:03:59.000000 UTC	N/A	Disabled
<SNIPPED>
```

The processes are there. So Volatility found the dump fine but is reading the kernel from the wrong place. `windows.modscan` scans for the kernel's list of loaded modules, which records where each driver starts:

```
$ vol -f sample.mem windows.modscan | Select-String "ntoskrnl|hal.dll"      # Linux: | grep -E "ntoskrnl|hal.dll"

0xff9e0e0	0xf8000264c000	0x5ea000	ntoskrnl.exe	\SystemRoot\system32\ntoskrnl.exe	Disabled
0xffa4940	0xf80002603000	0x49000	hal.dll	\SystemRoot\system32\hal.dll	Disabled
```

The kernel (`ntoskrnl.exe`) starts at `0xf8000264c000`. The address Volatility chose, `0xf80002603000`, is the start of `hal.dll`, the module loaded right before the kernel (`0xf80002603000 + 0x49000 = 0xf8000264c000`). Volatility searches for the kernel's debug signature and, starting from `hal.dll`, ran into the kernel that follows it. It then read every kernel structure at the wrong offset, which explains the zero processors and the empty process list.

> 📚 **Why does this matter?** Automatic tools make assumptions, and an assumption that goes wrong does not always produce an error. Here Volatility did not complain: it reported a kernel and returned an empty table. Always sanity-check the first results (a Windows machine has processes, a CPU, a sensible version) and, when something is off, confirm it with a plugin that works in a different way, as `psscan` did here.

We tell Volatility the right address through a configuration file. First we save the configuration Volatility built on its own:

```
vol -f sample.mem --save-config config.json windows.info
```

`config.json` stores the kernel address as a decimal number, in two keys (`kernel.offset` and `kernel.layer_name.kernel_virtual_offset`). Convert the two addresses with Python and replace the wrong number with the right one:

```
$ python -c "print(0xf80002603000, 0xf8000264c000)"
272678923546624 272678923845632
```

```powershell
# Windows (PowerShell)
(Get-Content config.json) -replace '272678923546624', '272678923845632' | Set-Content config.json
```

```bash
# Linux
sed -i 's/272678923546624/272678923845632/g' config.json
```

From now on, add `-c config.json` to every command. `windows.info` now shows the kernel at `0xf8000264c000`, 4 processors and version `15.7601` (Windows 7 SP1, build `7601.17514`), and `windows.pslist` works:

```
$ vol -c config.json -f sample.mem windows.pslist
Volatility 3 Framework 2.28.2

PID	PPID	ImageFileName	Offset(V)	Threads	Handles	SessionId	Wow64	CreateTime	ExitTime	File output

4	0	System	0xfa80003a7040	99	506	N/A	False	2023-04-02 14:55:52.000000 UTC	N/A	Disabled
292	4	smss.exe	0xfa800159c890	2	32	N/A	False	2023-04-02 14:55:52.000000 UTC	N/A	Disabled
376	360	csrss.exe	0xfa8002b74b30	10	396	0	False	2023-04-02 14:55:53.000000 UTC	N/A	Disabled
440	360	wininit.exe	0xfa8002bcc850	3	79	0	False	2023-04-02 14:55:53.000000 UTC	N/A	Disabled
448	432	csrss.exe	0xfa8002bd09e0	10	191	1	False	2023-04-02 14:55:53.000000 UTC	N/A	Disabled
496	432	winlogon.exe	0xfa8002c2d060	6	116	1	False	2023-04-02 14:55:53.000000 UTC	N/A	Disabled
544	440	services.exe	0xfa8002c67b30	10	196	0	False	2023-04-02 14:55:53.000000 UTC	N/A	Disabled
556	440	lsass.exe	0xfa8002c7b550	6	554	0	False	2023-04-02 14:55:53.000000 UTC	N/A	Disabled
564	440	lsm.exe	0xfa8002c7cb30	10	146	0	False	2023-04-02 14:55:53.000000 UTC	N/A	Disabled
656	544	svchost.exe	0xfa8002cdc2c0	12	362	0	False	2023-04-02 14:55:54.000000 UTC	N/A	Disabled
<SNIPPED>
```

The output includes the process ID (PID), the parent process ID (PPID), the process name, the offset of the process structure in memory, the number of threads and handles, and the creation and exit times.

Similarly, we can use the `windows.pstree` plugin to display the processes as a tree. Each `*` marks one level below the parent. This helps identify the parent of a specific process, which can reveal malicious processes that try to hide by masquerading as legitimate ones:

```
$ vol -c config.json -f sample.mem windows.pstree
Volatility 3 Framework 2.28.2

PID	PPID	ImageFileName	Offset(V)	Threads	Handles	SessionId	Wow64	CreateTime	ExitTime	Audit	Cmd	Path

4	0	System	0xfa80003a7040	99	506	N/A	False	2023-04-02 14:55:52.000000 UTC	N/A	-	-	-
* 292	4	smss.exe	0xfa800159c890	2	32	N/A	False	2023-04-02 14:55:52.000000 UTC	N/A	\Device\HarddiskVolume2\Windows\System32\smss.exe	<SNIPPED>
440	360	wininit.exe	0xfa8002bcc850	3	79	0	False	2023-04-02 14:55:53.000000 UTC	N/A	\Device\HarddiskVolume2\Windows\System32\wininit.exe	<SNIPPED>
* 544	440	services.exe	0xfa8002c67b30	10	196	0	False	2023-04-02 14:55:53.000000 UTC	N/A	\Device\HarddiskVolume2\Windows\System32\services.exe	<SNIPPED>
** 928	544	svchost.exe	0xfa8002d79b30	21	445	0	False	2023-04-02 14:55:54.000000 UTC	N/A	\Device\HarddiskVolume2\Windows\System32\svchost.exe	<SNIPPED>
*** 2104	928	dwm.exe	0xfa80030d7b30	4	92	1	False	2023-04-02 15:02:02.000000 UTC	N/A	\Device\HarddiskVolume2\Windows\System32\dwm.exe	<SNIPPED>
** 1820	544	SearchIndexer.	0xfa8002c36b30	16	662	0	False	2023-04-02 14:58:05.000000 UTC	N/A	\Device\HarddiskVolume2\Windows\System32\SearchIndexer.exe	<SNIPPED>
*** 2736	1820	SearchFilterHo	0xfa8003217060	7	105	0	False	2023-04-02 15:02:45.000000 UTC	N/A	\Device\HarddiskVolume2\Windows\System32\SearchFilterHost.exe	<SNIPPED>
<SNIPPED>
```

> 💡 Two command lines are handy for long tables. `vol -r csv ... > out.csv` writes the output as CSV, which opens in a spreadsheet. `| Select-String "name"` (PowerShell) or `| grep "name"` (Linux) keeps only the lines you care about.

### Listing Network Connections

To list the network connections and listening sockets at the time of the dump, we can use the `windows.netscan` plugin:

```
$ vol -c config.json -f sample.mem windows.netscan
Volatility 3 Framework 2.28.2

Offset	Proto	LocalAddr	LocalPort	ForeignAddr	ForeignPort	State	PID	Owner	Created

0x9c6010	UDPv4	0.0.0.0	0	*	0		320	svchost.exe	2023-04-02 14:56:00.000000 UTC
0x9c6010	UDPv6	::	0	*	0		320	svchost.exe	2023-04-02 14:56:00.000000 UTC
0xa24ecf0	TCPv4	-	49158	204.79.197.203	443	CLOSED	472	dllhost.exe	-
0xa34d90	TCPv4	0.0.0.0	49154	0.0.0.0	0	LISTENING	960	svchost.exe	-
0xa34d90	TCPv6	::	49154	::	0	LISTENING	960	svchost.exe	-
0x1176b90	UDPv4	0.0.0.0	3702	*	0		1348	svchost.exe	2023-04-02 14:56:06.000000 UTC
0x2e19540	TCPv4	0.0.0.0	49152	0.0.0.0	0	LISTENING	440	wininit.exe	-
<SNIPPED>
```

The output shows the protocol, local and remote addresses and ports, the state, the owning process and the creation time, similar to what `netstat` shows on a live system. `netscan` is a scanner like `psscan`, so it also finds closed connections. The `CLOSED` connection to `204.79.197.203:443` belongs to `dllhost.exe` with PID 472. In `windows.pslist` this process has an exit time of 15:04:04: it ended while DumpIt (started at 15:03:59) was still writing the dump, but its traces were still in memory.

### Listing Environment Variables

To list the environment variables of each process, we can use the `windows.envars` plugin. This can help identify variables set by malware:

```
$ vol -c config.json -f sample.mem windows.envars
Volatility 3 Framework 2.28.2

PID	Process	Block	Variable	Value

292	smss.exe	0x211430	Path	C:\Windows\System32
292	smss.exe	0x211430	SystemDrive	C:
292	smss.exe	0x211430	SystemRoot	C:\Windows
376	csrss.exe	0x2618f0	ComSpec	C:\Windows\system32\cmd.exe
376	csrss.exe	0x2618f0	FP_NO_HOST_CHECK	NO
376	csrss.exe	0x2618f0	NUMBER_OF_PROCESSORS	4
376	csrss.exe	0x2618f0	OS	Windows_NT
376	csrss.exe	0x2618f0	Path	C:\Windows\system32;C:\Windows;C:\Windows\System32\Wbem;C:\Windows\System32\WindowsPowerShell\v1.0\
376	csrss.exe	0x2618f0	PATHEXT	.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC
<SNIPPED>
```

Add `--pid <PID>` to see the variables of one process only.

### Other Plugins

`vol -h` lists every plugin, and `vol <plugin> -h` shows the options of one plugin:

```
$ vol -h
<SNIPPED>
    windows.cmdline.CmdLine
                        Lists process command line arguments.
    windows.dlllist.DllList
                        Lists the loaded DLLs in a particular windows memory
                        image.
    windows.dumpfiles.DumpFiles
                        Dumps cached file contents from Windows memory
                        samples.
    windows.filescan.FileScan
                        Scans for file objects present in a particular windows
                        memory image.
    windows.memmap.Memmap
                        Prints the memory map
<SNIPPED>
```

The full list, with a description of each plugin, is in the [Volatility 3 documentation](https://volatility3.readthedocs.io/en/latest/). If you read older guides written for Volatility 2, the table below maps the commands:

| Volatility 2 | Volatility 3 |
|---|---|
| `imageinfo`, `kdbgscan` | `windows.info` |
| `pslist`, `psscan`, `pstree` | `windows.pslist`, `windows.psscan`, `windows.pstree` |
| `cmdline`, `envars`, `dlllist` | `windows.cmdline`, `windows.envars`, `windows.dlllist` |
| `netscan` | `windows.netscan` |
| `filescan`, `dumpfiles` | `windows.filescan`, `windows.dumpfiles` |
| `memdump` | `windows.memmap --dump` |
| `cmdscan`, `consoles` | `windows.cmdscan`, `windows.consoles` (newer Windows only, they fail on Windows 7) |
| `hashdump` | `windows.hashdump` |
| `clipboard`, `iehistory` | No equivalent. Search the memory of the process, or the whole dump, for the text (see the exercise hints) |

> 💡 **Good starting points:** `windows.pslist` and `windows.pstree` (what was running), `windows.cmdline` (how each program was started), `windows.netscan` (who was talking to whom) and `windows.dlllist` (which libraries each process loaded). Start from these lists before moving on to specialised plugins.

## Conclusion

To conclude, memory forensics is a powerful technique in the field of digital forensics. By analyzing a memory dump, we can extract valuable information such as running processes, network connections, environment variables, and much more, which can help in identifying the root cause of an incident and help us maintain a proactive approach against potential security incidents in future.

Finally, while we have only covered the basics, there are lots of other methodologies left undiscussed in this lab, which I urge you to explore on your own. I highly recommend checking out the book [The Art of Memory Forensics](https://www.amazon.com/Art-Memory-Forensics-Detecting-Malware/dp/1118825098) as a starting point. Additionally, if you need to practice your memory forensics skills, you can check out [MemLabs](https://github.com/stuxnet999/MemLabs), a collection of educational, CTF-styled labs.

# Exercises

You work as a senior digital forensic investigator for an intelligence agency that specializes in investigating cybercriminals. Recently, they made a major breakthrough in a case against a notorious ransomware gang and were able to apprehend several members of the gang, including their leader. In the course of the arrest, the team acquired memory dumps of each of the gang members' computer.

It is suspected that the leader was using Windows 7 at the time, and had been hiding some secret information related to the gang's operations on his computer. Being a senior member of the team, the intelligence agency has trusted you with the memory dump of the leader's computer and has tasked you with finding the secret information which could potentially be hidden in the following places:

- It may have been copied to the clipboard.
- It may have been searched for on the internet.
- It may have been saved in an environment variable.
- It may have been executed as a command.
- It may have been drawn using MSPaint.

The secret information you are looking for is in the form of a flag with the format `flag{xxxx}`, where `xxxx` represents a set of alphanumeric characters that make up the flag. There are a total of 5 flags that you need to find. Good luck!

> 💡 **Hints for Volatility 3.** The challenge dump has the same problem as `sample.mem`: `windows.pslist` stays empty until you give Volatility the right kernel address. Find it with `windows.modscan` and fix `config.json` as shown above (the numbers are different for this dump). Each place on the list needs a different approach:
>
> - Environment variable: `windows.envars`.
> - Command: `windows.cmdline` shows how each program was started, not what was typed inside `cmd.exe`. `windows.consoles` and `windows.cmdscan` do not support Windows 7, so search the memory of the `cmd.exe` process with `windows.vadregexscan --pid <PID> --pattern <regex>`. The console keeps its text in UTF-16, where every character is followed by a zero byte: for example, `--pattern "e\x00c\x00h\x00o\x00"` finds `echo`.
> - Internet search: Volatility 3 has no browser history plugin. Search the memory of the Internet Explorer processes with `windows.vadregexscan`.
> - MSPaint: dump the memory of `mspaint.exe` with `windows.memmap --pid <PID> --dump` and open the `.dmp` file in GIMP as *Raw image data*. Change the width and offset until the drawing appears.
> - Clipboard: Volatility 3 has no clipboard plugin. The clipboard lives in kernel memory, outside any process, so search the whole dump for text: `strings` on Linux (`strings -el` for UTF-16) or Sysinternals [Strings](https://learn.microsoft.com/sysinternals/downloads/strings) on Windows.

The memory dump can be downloaded from [https://drive.google.com/file/d/1Gm7huRq0aa1is1dv0LqJcABcRYlS-Sqn/view?usp=sharing](https://drive.google.com/file/d/1Gm7huRq0aa1is1dv0LqJcABcRYlS-Sqn/view?usp=sharing).