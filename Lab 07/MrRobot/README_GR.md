# Υπόθεση «FIVE/NINE», Μέρος 4: ανάλυση κακόβουλου λογισμικού (Mr. Robot)

**Ελληνικά** | [English](README.md)

Νέα Υόρκη, Μάιος 2015. Στο [εργαστήριο 06](https://github.com/dr-skaragiannis/DFIR101-Digital-Forensics-and-Incident-Response/tree/main/Lab%2006/MrRobot) εξετάσατε τον δίσκο του laptop `FSOC-ARCADE-02`, την καταγραφή δικτύου του arcade και τα logs της E Corp. Η τελική αναφορά εκεί κατέληγε σε ένα κενό: «*Τι ακριβώς έκανε το `fuxsocy_cfg.exe`; Το εκτελέσιμο δεν υπάρχει στα τεκμήρια.*»

Τώρα υπάρχει. Το FBI βρήκε το USB stick «ROBOT» μέσα σε ένα ντουλάπι του arcade, και η Allsafe παρέδωσε το αρχείο που είχε θέσει σε καραντίνα από τον server CS30 στις 15 Απριλίου. Ως αναλυτές κακόβουλου λογισμικού, πρέπει να εξηγήσετε τι κάνουν τα δύο εκτελέσιμα, πώς κρύβουν τη λειτουργία τους, και αν αυτό που περιέχουν επιβεβαιώνει ή διαψεύδει τα ευρήματα του εργαστηρίου 06.

> **Fan-made και συνθετικό.** Το σενάριο δανείζεται ονόματα από τη σειρά *Mr. Robot* (USA Network, 2015–2019). Λογαριασμοί, domains, διευθύνσεις IP (περιοχές τεκμηρίωσης RFC 5737), κωδικοί και κείμενα γράφτηκαν για την άσκηση. Δεν περιέχεται υλικό της σειράς.
>
> **Τα δείγματα είναι ακίνδυνα εκπαιδευτικά προγράμματα.** Γράφτηκαν και μεταγλωττίστηκαν για αυτό το εργαστήριο. Δεν ανοίγουν σύνδεση δικτύου, δεν εγκαθιστούν υπηρεσίες ή drivers, δεν εκτελούν εντολές και δεν διαγράφουν αρχεία. Τυπώνουν μόνο τι *θα έκανε* ένα πραγματικό εργαλείο («dry run»). Περιέχουν όμως τις ίδιες τεχνικές απόκρυψης που συναντά κανείς σε πραγματικό κακόβουλο λογισμικό: packing με UPX, ψεύτικα version info, συμβολοσειρές κρυμμένες με XOR, έλεγχο κωδικού ενεργοποίησης, ρύθμιση κρυπτογραφημένη με RC4, κωδικοποίηση Base32, anti-debugging και δυναμική φόρτωση API. Τα αντιμετωπίζετε όπως κάθε άγνωστο δείγμα: σε απομονωμένη εικονική μηχανή.

## Περιεχόμενα

1. [Το σενάριο](#το-σενάριο)
2. [Πριν ξεκινήσετε](#πριν-ξεκινήσετε)
3. [Μέρος Α: Οδηγός ανάλυσης](#μέρος-α-οδηγός-ανάλυσης)
4. [Μέρος Β: Ασκήσεις](#μέρος-β-ασκήσεις)
5. [Μέρος Γ: Αποτελέσματα και συμπεράσματα](#μέρος-γ-αποτελέσματα-και-συμπεράσματα)
6. [Αρχεία και περιορισμοί](#αρχεία-και-περιορισμοί)

## Το σενάριο

| Τεκμήριο | Προέλευση | Τι γνωρίζουμε από το εργαστήριο 06 |
|---|---|---|
| **EV04** `samples/fuxsocy_cfg.exe` | USB stick «ROBOT» (`F:`), βρέθηκε στο arcade στις 12/05 | Εκτελέστηκε μία φορά από το `F:` στις **2015-05-11 02:12:30 UTC** (UserAssist, BAM). Η Darlene έγραψε στις 8/05: «φέρε το stick με το cfg tool». |
| **EV05** `samples/svchost32.exe` | Καραντίνα της Allsafe, server CS30, διαδρομή `C:\ecorp\fsociety\` | Εγκαταστάθηκε ως υπηρεσία `WinHelperSvc` στις **2015-04-02 11:49:40 UTC** (event 7045). Το `cs30_conn.log` δείχνει συνδέσεις του προς **198.51.100.84** (Colby), ενώ το firewall δείχνει **203.0.113.22**. |

**Τα ερωτήματα της ανάλυσης:**

1. Τι είδους εκτελέσιμα είναι, πώς προστατεύονται, και πότε μεταγλωττίστηκαν;
2. Ποιος τα δημιούργησε; Υπάρχει στο εκτελέσιμο στοιχείο που τα συνδέει με τον χρήστη του laptop;
3. Με ποιον επικοινωνεί πραγματικά το `svchost32.exe`; Συμφωνεί αυτό με το πειραγμένο log ή με το firewall;
4. Τι ρύθμιση κρύβει το `fuxsocy_cfg.exe`, και πώς σχετίζεται με την κίνηση προς το Raspberry Pi και το DNS tunnel που είδατε στο PCAP;
5. Γιατί εκτελέστηκε το εργαλείο στις 10 Μαΐου το βράδυ, μία ημέρα *μετά* την επίθεση;

## Πριν ξεκινήσετε

### Κανόνες ασφαλείας

- Εργάζεστε σε εικονική μηχανή Windows 10/11 x64 με **απενεργοποιημένο δίκτυο** (ή host-only) και snapshot πριν από κάθε εκτέλεση.
- Τα δείγματα δεν εκτελούνται ποτέ στον υπολογιστή σας ή σε υπολογιστή του εργαστηρίου εκτός VM. Η αρχή ισχύει πάντα, ακόμη και όταν σας λένε ότι ένα δείγμα είναι ακίνδυνο.
- Η στατική ανάλυση (Μέρος Α, βήματα 1–6) δεν εκτελεί τίποτα. Η δυναμική ανάλυση (βήμα 7) γίνεται μόνο αφού ολοκληρωθεί η στατική.

### Αρχεία και εργαλεία

| Αρχείο | Περιγραφή |
|---|---|
| `samples/fuxsocy_cfg.exe` | EV04, το «cfg tool», x64, packed |
| `samples/svchost32.exe` | EV05, η υπηρεσία `WinHelperSvc` του CS30, x64 |
| `tools/pe_triage.py` | Στατική ανάλυση PE με pefile (headers, sections, imports, version info, debug directory) |
| `tools/fivenine_decode.py` | Αποκωδικοποιητές XOR, arm code και RC4. Τις παραμέτρους (κλειδί, διευθύνσεις, μήκος) τις βρίσκετε εσείς |
| `tools/memstrings.py` | Συμβολοσειρές από τη μνήμη μιας διεργασίας που τρέχει (ισοδύναμο με System Informer → Memory → Strings) |
| `tools/DecompileToFile.java` | Script για το Ghidra σε headless λειτουργία |

| Εργαλείο | Έκδοση που χρησιμοποιήθηκε | Χρήση |
|---|---|---|
| [Detect It Easy](https://github.com/horsicq/Detect-It-Easy) (die, diec) | 4.0.0 | Αναγνώριση packer/compiler, εντροπία, version info, debug directory |
| [pefile](https://github.com/erocarrera/pefile) + Python | 2024.8.26, Python 3.11 | Scriptable ανάλυση PE |
| [UPX](https://github.com/upx/upx) | 5.3.1 | Unpacking (`upx -d`) |
| [010 Editor](https://www.sweetscape.com/010editor/) + `EXE.bt` | 17.0.2 | Ανάλυση δομής με template |
| [Cutter](https://cutter.re/) (rizin) | 2.5.0 | Disassembly, graph, decompiler, strings, xrefs |
| [Ghidra](https://ghidra-sre.org/) | 12.2 (JDK 25) | Decompiler |
| [System Informer](https://systeminformer.sourceforge.io/) | 4.0 | Δυναμική επιβεβαίωση: διεργασία, υπογραφή, handles, μνήμη |
| [CyberChef](https://gchq.github.io/CyberChef/) | web | Εναλλακτικός τρόπος για XOR, RC4, Base32 |

### Hashes (αλυσίδα κηδεμονίας)

| Αρχείο | MD5 | SHA-256 |
|---|---|---|
| `fuxsocy_cfg.exe` | `7f86428f6527b14ef46e666baf80ca42` | `619a5128ab57c6a907c60b6d58abefaa017ada0141ad02b81c1c5686d7b12ce6` |
| `svchost32.exe` | `a9c461c65b577c57175681fb0463c59c` | `254fee39aa4d154d9165b64e2e6882680b4bc19b23d26443d33e3fda5ae75aeb` |

Υπολογίστε τα πρώτα από όλα, πριν ανοίξετε τα αρχεία με οποιοδήποτε εργαλείο:

```powershell
Get-FileHash .\samples\*.exe -Algorithm SHA256
Get-FileHash .\samples\*.exe -Algorithm MD5
```

### Προετοιμασία του σταθμού εργασίας

```powershell
mkdir C:\Lab07\mr; cd C:\Lab07\mr
copy <φάκελος του αποθετηρίου>\Lab*07\MrRobot\samples\*.exe .
copy <φάκελος του αποθετηρίου>\Lab*07\MrRobot\tools\*.py .
python -m pip install pefile
# Detect It Easy, UPX, Cutter, Ghidra, System Informer: portable εκδόσεις σε C:\Lab07\tools
$env:PATH = "C:\Lab07\tools\upx;C:\Lab07\tools\die;" + $env:PATH
```

### Πώς φορτώνεται ένα αρχείο σε κάθε εργαλείο

| Εργαλείο | Τρόπος |
|---|---|
| Detect It Easy (GUI) | `die.exe C:\Lab07\mr\fuxsocy_cfg.exe` ή σύρετε το αρχείο στο παράθυρο. Ενεργοποιήστε το **Advanced** για να εμφανίζονται και οι ευρετικοί κανόνες. Το κουμπί **PE** ανοίγει τον αναλυτικό viewer (Sections, Import, Resources → Version, Debug, Entropy). |
| Detect It Easy (CLI) | `diec fuxsocy_cfg.exe` |
| pefile | `python pe_triage.py <αρχείο> [hdr] [sec] [imp] [ver] [dbg] [warn]` |
| UPX | `copy fuxsocy_cfg.exe fuxsocy_unpacked.exe` και `upx -d fuxsocy_unpacked.exe`. Δουλεύετε πάντα σε αντίγραφο. |
| 010 Editor | File → Open, και Templates → Run Template → `EXE.bt`. Από γραμμή εντολών: `010Editor.exe svchost32.exe -template:EXE.bt` |
| Cutter | Open File → επιλέξτε το αρχείο → Analysis level **aaa** (auto analysis). Μετά: παράθυρο **Functions** (αριστερά), καρτέλες **Disassembly**, **Graph**, **Decompiler**, **Strings**. Για να πάτε σε συνάρτηση ή διεύθυνση, γράψτε το όνομα (π.χ. `fcn.1400016b3`) στο πεδίο αναζήτησης πάνω δεξιά. Με δεξί κλικ σε συμβολοσειρά → *Show X-Refs* βλέπετε ποια συνάρτηση τη χρησιμοποιεί. |
| Ghidra (GUI) | File → New Project → Import File → διπλό κλικ → **Analyze** (προεπιλογές). Window → Functions, Search → For Strings, και το παράθυρο **Decompile** δίπλα στο Listing. |
| Ghidra (headless) | `analyzeHeadless.bat C:\Lab07\ghidra_proj MR -import svchost32.exe -scriptPath C:\Lab07\ghidra_scripts -postScript DecompileToFile.java FUN_1400016b3 -deleteProject` |
| System Informer | Εκτελέστε ως διαχειριστής. Ξεκινήστε το δείγμα από PowerShell, γράψτε το όνομά του στο πεδίο αναζήτησης, διπλό κλικ στη διεργασία → καρτέλες **General**, **Handles**, **Memory**. |

## Μέρος Α: Οδηγός ανάλυσης

Η σειρά των βημάτων ακολουθεί τη μεθοδολογία που περιγράφεται στη θεωρία του εργαστηρίου: πρώτα η ταυτότητα του αρχείου (triage), μετά η αφαίρεση της προστασίας, μετά η ανάγνωση του κώδικα, και τέλος η επιβεβαίωση με εκτέλεση. Στον οδηγό βλέπετε τη *μέθοδο*. Τις συγκεκριμένες τιμές που ζητούν οι ασκήσεις τις βρίσκετε εσείς στο Μέρος Β.

### Βήμα 1: Πρώτη αναγνώριση με Detect It Easy

Ανοίξτε και τα δύο αρχεία στο DIE με ενεργό το **Advanced**.

![DIE: fuxsocy_cfg.exe](screenshots/D01_die_fuxsocy_packed.png)

Για το `fuxsocy_cfg.exe` το DIE αναγνωρίζει **UPX** και, με τους ευρετικούς κανόνες, προσθέτει ότι το τμήμα `UPX0` έχει δικαιώματα RWX και ότι το entry point βρίσκεται σε τμήμα που δεν είναι κώδικας. Η ώρα στο πεδίο *Time date stamp* εμφανίζεται στη **ζώνη ώρας του υπολογιστή σας**, όχι σε UTC. Στον viewer **PE → Entropy** φαίνεται ότι σχεδόν όλο το αρχείο έχει εντροπία κοντά στο 8, δηλαδή συμπιεσμένα δεδομένα:

![DIE: εντροπία](screenshots/D02_die_fuxsocy_entropy.png)

Το `svchost32.exe` δεν είναι packed, αλλά το DIE βγάζει δύο ευρετικές ειδοποιήσεις που αξίζουν προσοχή: *Fake or infected system file* και *Debug data: Contains Absolute PDB path*.

![DIE: svchost32.exe](screenshots/D04_die_svchost32.png)

Η ίδια ανάλυση από γραμμή εντολών:

![diec](screenshots/P01_diec_both.png)

### Βήμα 2: Δομή του packed αρχείου με pefile

```powershell
python pe_triage.py fuxsocy_cfg.exe warn hdr sec imp ver
```

![pefile: fuxsocy_cfg.exe](screenshots/P02_pefile_fuxsocy_packed.png)

Τι ελέγχετε, με τη σειρά:
- **Warnings:** το pefile ήδη προειδοποιεί για τμήματα με W+X και για imports «τυπικά packed αρχείων».
- **Sections:** το `UPX0` έχει `RawSize` 0 αλλά μεγάλο `VirtSize`. Στον δίσκο είναι άδειο και γεμίζει στη μνήμη κατά την εκτέλεση. Το `UPX1` έχει εντροπία κοντά στο 8.
- **Entry point:** βρίσκεται στο `UPX1`, δηλαδή στον κώδικα του unpacker, όχι στον κώδικα του προγράμματος.
- **Imports:** μόνο λίγες συναρτήσεις (`LoadLibraryA`, `GetProcAddress`, `VirtualProtect`). Οι υπόλοιπες επιλύονται από τον unpacker.
- **Version info:** τι ισχυρίζεται το αρχείο ότι είναι.

### Βήμα 3: Unpacking

```powershell
copy fuxsocy_cfg.exe fuxsocy_unpacked.exe
upx -d fuxsocy_unpacked.exe
python pe_triage.py fuxsocy_unpacked.exe sec imp
```

![upx -d](screenshots/P03_upx_unpack.png)

Μετά το unpacking εμφανίζονται τα κανονικά τμήματα (`.text`, `.rdata`, `.data`, `.bss`) και ο πλήρης πίνακας imports. Ήδη από εκεί φαίνονται οι πρώτες «ύποπτες» συναρτήσεις, όπως `IsDebuggerPresent` και `CheckRemoteDebuggerPresent`. Το hash του αρχείου που παράγει το `upx -d` **δεν** είναι ίδιο με το αρχικό εκτελέσιμο πριν από το packing, γι' αυτό ως IOC καταγράφεται πάντα το hash του δείγματος όπως βρέθηκε.

### Βήμα 4: Ανάλυση του svchost32.exe (headers, version info, debug directory)

```powershell
python pe_triage.py svchost32.exe hdr sec imp ver dbg
```

![pefile: svchost32.exe](screenshots/P04_pefile_svchost32.png)

Η ενότητα `[debug directory]` δείχνει μια εγγραφή **CodeView (RSDS)**. Ο linker γράφει εκεί τη διαδρομή του αρχείου PDB *στον υπολογιστή όπου έγινε η μεταγλώττιση*. Στο DIE η ίδια εγγραφή φαίνεται στο **PE → Debug**:

![DIE: Debug](screenshots/D05_die_svchost32_pdb.png)

Στο 010 Editor, το template `EXE.bt` χωρίζει το αρχείο σε δομές (DOS header, NT header, πίνακας sections, sections). Το τμήμα `.buildid` (offset `9A00h`) περιέχει την εγγραφή του debug directory:

![010 Editor](screenshots/E01_010_svchost32.png)

Προσέξτε επίσης τα imports: δεν υπάρχει καμία συνάρτηση του `advapi32.dll` (υπηρεσίες, μητρώο), παρόλο που το πρόγραμμα παριστάνει υπηρεσία. Αυτό είναι ένδειξη **δυναμικής φόρτωσης** (`LoadLibraryA` + `GetProcAddress`), που θα επιβεβαιώσετε στον κώδικα.

![DIE: imports](screenshots/D07_die_svchost32_imports.png)

### Βήμα 5: Ανάγνωση του κώδικα με Cutter

Ανοίξτε το `svchost32.exe` στο Cutter (analysis level `aaa`). Το αρχείο είναι stripped: οι συναρτήσεις έχουν ονόματα της μορφής `fcn.<διεύθυνση>`. Ξεκινήστε από τις συμβολοσειρές:

![Cutter: Strings](screenshots/C01_cutter_svchost32_strings.png)

Ανάμεσα στις αναγνώσιμες συμβολοσειρές (`advapi32.dll`, `OpenSCManagerA`, `CreateServiceA`, `netsvcs`, `Global\WinHelperSvc_00`) υπάρχει μια σειρά από ακολουθίες χωρίς νόημα, στις διευθύνσεις `0x14000a284` έως `0x14000a3a9`. Αυτές είναι οι κωδικοποιημένες συμβολοσειρές. Το ότι οι `OpenSCManagerA` και `CreateServiceA` εμφανίζονται ως κείμενο και όχι στον πίνακα imports επιβεβαιώνει τη δυναμική φόρτωση.

Η συμβολοσειρά `netsvcs` χρησιμοποιείται από μία μόνο συνάρτηση (δεξί κλικ → *Show X-Refs*): την `fcn.1400016b3`, που είναι η `main`. Στο **Graph** φαίνεται η ροή της: έλεγχος παραμέτρων `-k netsvcs`, δημιουργία mutex, και μετά διαδοχικές κλήσεις σε βοηθητικές συναρτήσεις.

![Cutter: Graph](screenshots/C02_cutter_svchost32_main_graph.png)

Στην καρτέλα **Disassembly** βλέπετε τις ίδιες εντολές γραμμικά, με σχόλια για τα ορίσματα των κλήσεων API:

![Cutter: Disassembly](screenshots/C04_cutter_svchost32_main_disassembly.png)

Ο decompiler του Cutter (jsdec) δίνει μια πρώτη εικόνα σε ψευδο-C:

![Cutter: Decompiler](screenshots/C03_cutter_svchost32_main_decompiler.png)

Η συνάρτηση `fcn.1400014c0` καλείται πολλές φορές με δύο ορίσματα: μια διεύθυνση στο `.rdata` και ένα buffer. Στο Graph της φαίνεται ένας μικρός βρόχος με μία εντολή `xor`:

![Cutter: βρόχος XOR](screenshots/C05_cutter_svchost32_xdec_graph.png)

Για το `fuxsocy_cfg.exe` δουλεύετε **πάντα στο unpacked αντίγραφο**. Η `main` (`fcn.140001b36`) βρίσκεται από τη συμβολοσειρά `license check failed`. Το Graph δείχνει τους ελέγχους πριν από οποιαδήποτε «χρήσιμη» λειτουργία:

![Cutter: main του fuxsocy](screenshots/C06_cutter_fuxsocy_main_graph.png)

![Cutter: decompiler της main](screenshots/C07_cutter_fuxsocy_main_decompiler.png)

### Βήμα 6: Επιβεβαίωση με τον decompiler του Ghidra

Ο decompiler του Ghidra αναγνωρίζει τύπους και ονόματα API καλύτερα από το jsdec. Τρέξτε τον στο γραφικό περιβάλλον ή headless:

```powershell
$env:JAVA_HOME = "C:\Lab07\tools\jdk25\jdk-25.0.5.1+2"
analyzeHeadless.bat C:\Lab07\ghidra_proj MR -import C:\Lab07\mr\fuxsocy_unpacked.exe `
    -scriptPath C:\Lab07\ghidra_scripts -postScript DecompileToFile.java FUN_140001b36 -deleteProject
```

![Ghidra: main του fuxsocy_cfg](screenshots/G03_ghidra_fuxsocy_main.png)

Στην έξοδο φαίνεται καθαρά η σειρά: anti-debugging, έλεγχος `--arm`/`--wipe`, έλεγχος κωδικού από τη `FUN_1400016c6`, mutex, αποκρυπτογράφηση από τη `FUN_1400014c0` σε buffer στη διεύθυνση `DAT_14000f040`, και επιλογή λειτουργίας. Χρησιμοποιήστε τα ονόματα αυτά για να δώσετε δικά σας ονόματα στις συναρτήσεις (Cutter: `Rename`, Ghidra: `L`), όπως `arm_ok`, `rc4`, `do_arm`, `do_wipe`.

### Βήμα 7: Δυναμική επιβεβαίωση (μόνο στη VM)

Μόνο αφού έχετε καταλάβει τον κώδικα, εκτελέστε τα δείγματα στη VM, χωρίς δίκτυο. Χωρίς σωστά ορίσματα δεν κάνουν τίποτα, και αυτό είναι ήδη ένα εύρημα:

![Εκτέλεση χωρίς κωδικό](screenshots/T02_run_fuxsocy_decoy.png)

![Εκτέλεση του svchost32.exe](screenshots/T05_run_svchost32.png)

Όταν ένα δείγμα τρέχει (και τα δύο περιμένουν 120 δευτερόλεπτα), ανοίξτε το στο System Informer: καρτέλα **General** για τον εκδότη και την υπογραφή, καρτέλα **Handles** με φίλτρο `Mutant` για τα mutex, καρτέλα **Memory → Strings** (ή `memstrings.py`) για τις συμβολοσειρές που υπάρχουν πλέον αποκρυπτογραφημένες στη μνήμη.

![System Informer](screenshots/S01_si_fuxsocy_process.png)

## Μέρος Β: Ασκήσεις

Για κάθε απάντηση καταγράψτε: **Εύρημα, Εργαλείο, Διεύθυνση ή δομή του αρχείου, Σύνδεση με το εργαστήριο 06**. Οι λύσεις είναι κρυμμένες. Προσπαθήστε πρώτα μόνοι σας.

### Άσκηση 1: Ταυτότητα και packing

Ποιο από τα δύο δείγματα είναι packed, με ποιον packer και ποια έκδοση; Αναφέρετε τρία δομικά χαρακτηριστικά από την έξοδο του pefile που το αποδεικνύουν ανεξάρτητα από την υπογραφή του DIE. Ποιο είναι το SHA-256 του αρχείου που παράγει το `upx -d`, και γιατί η αναφορά σας καταγράφει ως IOC το hash του αρχικού δείγματος;

<details>
<summary>Λύση</summary>

![DIE](screenshots/D01_die_fuxsocy_packed.png)
![pefile](screenshots/P02_pefile_fuxsocy_packed.png)
![upx](screenshots/P03_upx_unpack.png)

Packed είναι το **`fuxsocy_cfg.exe`**, με **UPX 5.31** (DIE: `Packer: UPX (5.31) [NRV, brute]`). Ανεξάρτητα από την υπογραφή:
1. Το `UPX0` έχει **RawSize 0x0** και VirtSize 0xf000: άδειο στον δίσκο, γεμίζει στη μνήμη.
2. Το `UPX1` έχει **εντροπία 7.90** και δικαιώματα **RWX**, όπως και το `UPX0`.
3. Το **entry point (0x15530) βρίσκεται στο `UPX1`**, όχι σε κανονικό τμήμα κώδικα.
4. Μόνο **5 imports** (`LoadLibraryA`, `GetProcAddress`, `VirtualProtect`, `ExitProcess`, `exit`), ενώ μετά το unpacking είναι 57.

Το αρχείο που παράγει το `upx -d` έχει SHA-256 `333bfe6a8dc9989803d9275418ba6aebbe5fbd13bc672a39f8477a3aec69e93c` (στον δικό σας υπολογιστή μπορεί να διαφέρει ανάλογα με την έκδοση του UPX). Ως IOC καταγράφεται το `619a5128…2ce6`, γιατί αυτό είναι το αρχείο που υπάρχει στο USB stick και αυτό θα βρει ένα antivirus ή ένα EDR σε άλλο μηχάνημα. Τα ονόματα `UPX0`/`UPX1` από μόνα τους δεν αποδεικνύουν τίποτα, γιατί αλλάζουν εύκολα.

Το `svchost32.exe` δεν είναι packed: κανονικά τμήματα, εντροπία `.text` 6.20, entry point στο `.text`.
</details>

### Άσκηση 2: Χρόνος μεταγλώττισης και χρονολόγιο

Ποια είναι η ημερομηνία και ώρα μεταγλώττισης κάθε δείγματος σε UTC; Γιατί το DIE δείχνει διαφορετική ώρα; Τοποθετήστε τις δύο ώρες στο χρονολόγιο του εργαστηρίου 06 (εγκατάσταση της υπηρεσίας `WinHelperSvc`, email της Darlene, εκτέλεση από το `F:`). Μπορεί η τιμή αυτή να έχει πλαστογραφηθεί;

<details>
<summary>Λύση</summary>

![pefile svchost32](screenshots/P04_pefile_svchost32.png)

| Δείγμα | TimeDateStamp | UTC | EDT (UTC−4) |
|---|---|---|---|
| `svchost32.exe` | `0x551c7cd2` | **2015-04-01 23:18:42** | 01/04, 19:18:42 |
| `fuxsocy_cfg.exe` | `0x554d4995` | **2015-05-08 23:41:09** | 08/05, 19:41:09 |

Το DIE εμφανίζει `2015-04-02 02:18:42` και `2015-05-09 02:41:09`, δηλαδή την ίδια στιγμή στη ζώνη ώρας του υπολογιστή του αναλυτή (UTC+3). Το pefile δίνει την τιμή σε UTC.

Χρονολόγιο:
- `svchost32.exe` μεταγλωττίστηκε **12 ώρες, 30 λεπτά και 58 δευτερόλεπτα** πριν εγκατασταθεί ως υπηρεσία στο CS30 (7045, 2015-04-02 11:49:40 UTC) και πριν από τον καθαρισμό του Security log (1102, 11:52:14 UTC).
- `fuxsocy_cfg.exe` μεταγλωττίστηκε το βράδυ της 8ης Μαΐου, την ημέρα που η Darlene ζήτησε «το stick με το cfg tool», και **μία ημέρα πριν** από το day zero. Εκτελέστηκε από το `F:` στις 2015-05-11 02:12:30 UTC.

Το `TimeDateStamp` το γράφει ο linker, αλλά αλλάζει με έναν hex editor σε δευτερόλεπτα. Εδώ η τιμή είναι συνεπής με όλα τα ανεξάρτητα τεκμήρια (events, emails, UserAssist), και το ίδιο timestamp υπάρχει και στην εγγραφή του debug directory. Η συνέπεια ανάμεσα σε ανεξάρτητες πηγές είναι αυτό που δίνει αξία στο εύρημα, όχι η τιμή μόνη της.
</details>

### Άσκηση 3: Μεταμφίεση

Καταγράψτε τι ισχυρίζεται κάθε δείγμα ότι είναι (version info) και με ποια στοιχεία αποδεικνύετε ότι ο ισχυρισμός είναι ψευδής. Τι σημαίνει η ειδοποίηση *Fake or infected system file* του DIE; Τι δείχνει η καρτέλα General του System Informer για τον εκδότη;

<details>
<summary>Λύση</summary>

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

Στοιχεία που διαψεύδουν τους ισχυρισμούς:
1. **Όνομα και θέση:** το πραγματικό `svchost.exe` βρίσκεται στο `C:\Windows\System32`, όχι στο `C:\ecorp\fsociety\`, και δεν λέγεται `svchost32.exe`. Το `OriginalFilename` (`svchost.exe`) δεν ταιριάζει με το όνομα του αρχείου.
2. **Υπογραφή:** κανένα από τα δύο δεν έχει ψηφιακή υπογραφή (κενό security directory). Κάθε αρχείο του λειτουργικού που διανέμει η Microsoft είναι υπογεγραμμένο. Το System Informer γράφει τον εκδότη ως **(UNVERIFIED) Microsoft Corporation**: αντιγράφει το κείμενο από το version info, αλλά δεν μπορεί να το επαληθεύσει.
3. **Toolchain:** το DIE αναγνωρίζει **MinGW** και το pefile δείχνει τμήμα `.buildid`. Τα αρχεία της Microsoft χτίζονται με MSVC και έχουν Rich header.
4. **Διαδρομή PDB** σε προσωπικό φάκελο χρήστη (άσκηση 4).

Η ειδοποίηση *Fake or infected system file* είναι ευρετικός κανόνας του DIE: το version info δηλώνει αρχείο συστήματος της Microsoft, αλλά η δομή του αρχείου δεν ταιριάζει με αρχείο της Microsoft. Το `fuxsocy_cfg.exe` παριστάνει εργαλείο της Allsafe, της εταιρείας όπου εργαζόταν ο Elliot, ώστε να μοιάζει νόμιμο αν το δει κάποιος στο stick.
</details>

### Άσκηση 4: Ποιος έχτισε το svchost32.exe;

Βρείτε τη διαδρομή του PDB στο `svchost32.exe` με δύο διαφορετικά εργαλεία. Ποιο όνομα χρήστη περιέχει, και με ποιο τεκμήριο του εργαστηρίου 06 συνδέεται; Τι αποδεικνύει και τι **δεν** αποδεικνύει αυτό το εύρημα;

<details>
<summary>Λύση</summary>

![DIE Debug](screenshots/D05_die_svchost32_pdb.png)

Debug directory, τύπος `IMAGE_DEBUG_TYPE_CODEVIEW`, εγγραφή `RSDS` στο offset `0x9A1C`:

**`C:\Users\elliot\fsoc\cs30\x64\Release\svchost32.pdb`**

- Ο χρήστης **`elliot`** είναι ο λογαριασμός του laptop `FSOC-ARCADE-02` (εργαστήριο 06, Q1.3).
- Ο φάκελος `fsoc\cs30` ονομάζει την ομάδα και τον στόχο, **πριν** από την επίθεση στο CS30.
- Το ίδιο πρόσωπο που έχτισε το implant ήταν και ο incident responder της Allsafe που «το βρήκε» και έγραψε την αναφορά κατά του Colby.

Τι δεν αποδεικνύει: η διαδρομή PDB είναι απλό κείμενο και μπορεί να γραφτεί με οποιαδήποτε τιμή (false flag), όπως και το timestamp. Η αξία της είναι ότι συμφωνεί με όλα τα άλλα τεκμήρια (όνομα χρήστη, χρονολόγιο, IP της άσκησης 5). Δεν αποδεικνύει ποιος ήταν φυσικά μπροστά στο πληκτρολόγιο.
</details>

### Άσκηση 5: Οι κρυμμένες συμβολοσειρές του svchost32.exe

Βρείτε στο Cutter ή στο Ghidra τη συνάρτηση που αποκωδικοποιεί τις συμβολοσειρές. Ποιος είναι ο αλγόριθμος και το κλειδί; Αποκωδικοποιήστε όλες τις συμβολοσειρές και απαντήστε:
- Σε ποια IP και θύρα επικοινωνεί το implant, και με ποιο διάστημα beacon;
- Ποιος λογαριασμός και κωδικός δημιουργούνται, και ποιο όνομα κρύβει ο driver;
- Ποιο είναι το FLAG;

Συγκρίνετε την IP με το `cs30_conn.log` και το `kern.log` του firewall (εργαστήριο 06, Q3.6). Υπολογίστε τη διαφορά ανάμεσα στις δύο γραμμές του `cs30_conn.log` (00:06:20 και 01:58:03 EDT). Τι συμπεραίνετε;

<details>
<summary>Λύση</summary>

![Cutter XOR](screenshots/C05_cutter_svchost32_xdec_graph.png)
![Ghidra](screenshots/G01_ghidra_svchost32_xdec_main.png)
![Ghidra: API και εντολές](screenshots/G02_ghidra_svchost32_api_cmds.png)
![decode](screenshots/T01_xor_decode.png)

Η `fcn.1400014c0` διαβάζει byte προς byte, κάνει **XOR με το `0x4d`** και σταματά όταν το κωδικοποιημένο byte είναι `0x4d` (δηλαδή όταν το αποτέλεσμα είναι 0, το τέλος της συμβολοσειράς). Σε CyberChef: *From Hex → XOR (key 4d, HEX)*. Με το εργαλείο του εργαστηρίου:

```powershell
python fivenine_decode.py xor svchost32.exe 0x4d
```

| Διεύθυνση | Συμβολοσειρά | Σημασία |
|---|---|---|
| `0x14000a3a8` | `203.0.113.22` | C2 (θύρα 443 από το `printf`, διάστημα `0x1a2f` = **6703 s**) |
| `0x14000a398` | `fsociety` | πρόθεμα ονομάτων που κρύβει ο driver |
| `0x14000a388` | `\\.\ecorpdiag` | συσκευή του rootkit driver `ecorpdiag.sys` |
| `0x14000a360` | `C:\ecorp\fsociety\fsociety00.dat` | το αρχείο-«σημάδι» |
| `0x14000a320` | `net user ecorp_sync Sync!2015apr /add` | λογαριασμός backdoor |
| `0x14000a2e0` | `net localgroup Administrators ecorp_sync /add` | προσθήκη στους Administrators |
| `0x14000a2c0` | `attrib +h +s C:\ecorp\fsociety` | απόκρυψη φακέλου |
| `0x14000a2a8` | `LEAVE ME HERE` | το «readme» της fsociety |
| `0x14000a280` | `FSOC{r00tk1t_c2_w4s_n3v3r_c0lby}` | **FLAG** |

Το flag αποκωδικοποιείται από τη `fcn.1400014fb` σε buffer στη στοίβα και σβήνεται αμέσως, χωρίς να τυπωθεί ποτέ. Βρίσκεται μόνο με στατική ανάλυση.

Σύγκριση με το εργαστήριο 06:
- Ο λογαριασμός, ο κωδικός, η εντολή `attrib` και το `LEAVE ME HERE` ταιριάζουν ακριβώς με τα events 4688/4720/4732 του CS30 (Q3.3).
- Η IP του C2 είναι **203.0.113.22**, η δημόσια IP του arcade (Q2.4), η ίδια που καταγράφει το firewall. **Η IP 198.51.100.84 του Colby δεν υπάρχει πουθενά στο εκτελέσιμο.**
- 01:58:03 − 00:06:20 = 1 ώρα 51 λεπτά 43 δευτερόλεπτα = **6703 s**, ακριβώς το διάστημα beacon του implant. Οι γραμμές του log είναι πραγματικά beacons, αλλά ο προορισμός τους άλλαξε με το χέρι (4663 WriteData και timestomp, Q3.5).

Συμπέρασμα: το ίδιο το εκτελέσιμο αποδεικνύει ότι το `cs30_conn.log` πλαστογραφήθηκε και ότι η κατηγορία κατά του Colby ήταν στημένη.
</details>

### Άσκηση 6: Anti-analysis και κωδικός ενεργοποίησης του fuxsocy_cfg.exe

Ποιες τεχνικές anti-debugging χρησιμοποιεί το `fuxsocy_cfg.exe`, και τι κάνει όταν εντοπίσει debugger; Ποια ορίσματα δέχεται; Βρείτε τη συνάρτηση που ελέγχει τον κωδικό ενεργοποίησης (arm code), εξηγήστε τον αλγόριθμο και ανακτήστε τον κωδικό χωρίς brute force.

<details>
<summary>Λύση</summary>

![Cutter arm disassembly](screenshots/C08_cutter_fuxsocy_arm_disassembly.png)
![Cutter arm graph](screenshots/C09_cutter_fuxsocy_arm_graph.png)
![Cutter arm decompiler](screenshots/C10_cutter_fuxsocy_arm_decompiler.png)
![Ghidra arm + rc4](screenshots/G04_ghidra_fuxsocy_arm_rc4.png)

**Anti-debugging:** `IsDebuggerPresent()` και `CheckRemoteDebuggerPresent(GetCurrentProcess(), &flag)`. Αν βρεθεί debugger, το πρόγραμμα τυπώνει το δόλωμα *Allsafe HVAC Telemetry Config 1.2 - no supported device found.* και τερματίζει. Το ίδιο μήνυμα εμφανίζεται και χωρίς ορίσματα, ώστε ένας αναλυτής που απλώς το εκτελεί να πιστέψει ότι είναι αθώο εργαλείο.

**Ορίσματα:** `--arm <κωδικός>` ή `--wipe <κωδικός>`.

**Έλεγχος κωδικού** (`fcn.1400016c6`):
- το μήκος πρέπει να είναι **14** (`0xe`),
- για κάθε θέση `i`: `code[i] XOR (0x33 + 7*i) == ARM_CHK[i]`, όπου `ARM_CHK` είναι 14 bytes στη διεύθυνση **`0x14000b4a8`**.

Επειδή το XOR αντιστρέφεται, `code[i] = ARM_CHK[i] XOR (0x33 + 7*i)`. Τα bytes στο `0x14000b4a8` είναι `75 73 17 0d 62 18 14 2a 2e 5f 4b b2 b7 be`:

```powershell
python fivenine_decode.py arm 7573170d6218142a2e5f4bb2b7be
```

Αποτέλεσμα: **`FIVE-NINE-2200`**, δηλαδή η ημερομηνία 5/9 και η ώρα 22:00 του day zero.

![arm + rc4](screenshots/T03_arm_decrypt.png)
</details>

### Άσκηση 7: Η κρυπτογραφημένη ρύθμιση

Ποιος αλγόριθμος αποκρυπτογραφεί τη ρύθμιση, με ποιο κλειδί, από ποια διεύθυνση και με ποιο μήκος; Αποκρυπτογραφήστε τη. Αντιστοιχίστε κάθε πεδίο με ένα εύρημα του PCAP του εργαστηρίου 06 (Q2.10, Q2.12, Q2.13). Ποιο είναι το FLAG; Τι κωδικοποίηση χρησιμοποιείται για τα ερωτήματα DNS;

<details>
<summary>Λύση</summary>

![Cutter RC4 graph](screenshots/C11_cutter_fuxsocy_rc4_graph.png)
![Ghidra Base32 + wipe](screenshots/G05_ghidra_fuxsocy_b32_wipe.png)
![decrypt](screenshots/T03_arm_decrypt.png)

Η `fcn.1400014c0` είναι **RC4**. Αναγνωρίζεται από τη δομή της (Ghidra):
1. βρόχος 256 επαναλήψεων που γεμίζει έναν πίνακα με 0…255,
2. δεύτερος βρόχος 256 επαναλήψεων με `j = j + S[i] + key[i % keylen]` και ανταλλαγή (KSA),
3. βρόχος για κάθε byte με `i = i + 1`, `j = j + S[i]`, ανταλλαγή, `out = in XOR S[S[i] + S[j]]` (PRGA).

Από την κλήση στη `main`: κλειδί = το όρισμα του arm code (**`FIVE-NINE-2200`**, 14 bytes), δεδομένα στη διεύθυνση **`0x14000b360`**, μήκος **`0x142`** (322 bytes), αποτέλεσμα στο `0x14000f040` (`.bss`).

```powershell
python fivenine_decode.py rc4 fuxsocy_unpacked.exe 0x14000b360 0x142 FIVE-NINE-2200
```

| Πεδίο | Τιμή | Εύρημα στο εργαστήριο 06 |
|---|---|---|
| `relay` | `http://relay.smny1-hvac.net:8080/api/v1/task` | Q2.12: API στο 203.0.113.50:8080 |
| `auth` | `samsepi0l:STLMTN-vault-b!` | Q2.12: HTTP Basic auth |
| `node`, `zone` | `SMNY1-PI`, `vault-b` | Q2.13: ο Pi στο Steel Mountain, Vault B |
| `action`, `target`, `suppress_bms_alarm` | `override`, `max`, `true` | Q2.13/Q2.14: θέρμανση στο μέγιστο, σίγαση συναγερμών |
| `at` | `2015-05-09T22:00:00-04:00` | Q2.13: προγραμματισμός για τις 22:00 EDT |
| `wipe_action`, `wipe_path` | `restore`, `/boot/thermo.py` | Q1.18: `Copy-Item thermo.py E:\boot\` |
| `dns`, `beacon` | `t.wr-relay.net`, `SAMSEPI0L READY STAGE1 ARMED` | Q2.10: DNS tunnel προς τη Dark Army |
| `flag` | **`FSOC{cfg_t00l_4rm5_th3_p1}`** | |

Η `fcn.14000160a` κωδικοποιεί το `beacon` σε **Base32 με πεζά γράμματα** (αλφάβητο `abcdefghijklmnopqrstuvwxyz234567`, χωρίς padding) και το χωρίζει σε τμήματα των 30 χαρακτήρων:

![arm run](screenshots/T04_run_fuxsocy_arm.png)

Τα ονόματα `00.knau2u2fkbetatbakjcucrczebjviq.t.wr-relay.net` και `01.khiuysaqksjvcui.t.wr-relay.net` είναι **ακριβώς** τα ερωτήματα TXT του PCAP στις 01:20 UTC, και το JSON που τυπώνει η λειτουργία `--arm` είναι byte προς byte το σώμα του `POST /api/v1/task` στις 01:58:40 UTC. Το `fuxsocy_cfg.exe` είναι το εργαλείο που παρήγαγε την επίθεση στο Steel Mountain.
</details>

### Άσκηση 8: Δυναμική επιβεβαίωση και η λειτουργία `--wipe`

Εκτελέστε (στη VM) το `svchost32.exe -k netsvcs` και το `fuxsocy_cfg.exe --arm <κωδικός>`. Ποια mutex δημιουργούν; Ποιες αποκρυπτογραφημένες συμβολοσειρές βρίσκετε στη μνήμη τους, και σε ποιο τμήμα; Τι κάνει η λειτουργία `--wipe`, και πώς εξηγεί γιατί το εργαλείο εκτελέστηκε από το `F:` στις 10 Μαΐου, 22:12 EDT; Γιατί η λειτουργία αυτή πιθανότατα απέτυχε;

<details>
<summary>Λύση</summary>

![SI fuxsocy handles](screenshots/S03_si_fuxsocy_handles.png)
![SI svchost32 handles](screenshots/S05_si_svchost32_handles.png)
![memstrings](screenshots/T06_memstrings.png)
![wipe](screenshots/T02_run_fuxsocy_decoy.png)

**Mutex** (System Informer → Handles, τύπος *Mutant*):
- `svchost32.exe`: `\BaseNamedObjects\WinHelperSvc_00` (στον κώδικα `Global\WinHelperSvc_00`). Το implant τερματίζει αν το mutex υπάρχει ήδη (`GetLastError() == 0xb7`, ERROR_ALREADY_EXISTS), ώστε να τρέχει ένα μόνο αντίγραφο.
- `fuxsocy_cfg.exe`: `\BaseNamedObjects\fsoc_5-9_cfg`.

Το πρόθεμα `Global\` του κώδικα εμφανίζεται στο System Informer ως `\BaseNamedObjects\`. Τα ονόματα mutex είναι καλά IOC για αναζήτηση σε άλλους σταθμούς (π.χ. με Sysinternals `handle.exe -a WinHelperSvc_00` ή κανόνα EDR).

**Μνήμη:** όσο τρέχει το `fuxsocy_cfg.exe`, ολόκληρη η ρύθμιση (μαζί με τα `auth` και `flag`) βρίσκεται αποκρυπτογραφημένη στο `image base + 0xf040`, δηλαδή στο τμήμα `.bss` (η διεύθυνση `DAT_14000f040` του Ghidra). Στο `svchost32.exe` η IP `203.0.113.22` βρίσκεται στο `image base + 0xf060`. Η δυναμική ανάλυση επιβεβαιώνει τη στατική, χωρίς να χρειάζεται ο κωδικός ή το κλειδί XOR. Αυτό είναι το πλεονέκτημα του memory analysis απέναντι στην κρυπτογράφηση.

**Λειτουργία `--wipe`** (`fcn.140001a4e`): στέλνει στον Pi την εντολή `{"node":"SMNY1-PI","action":"restore","path":"/boot/thermo.py"}` για να επαναφέρει το αρχικό script, και μετά τρέχει `cmd /c ping 127.0.0.1 -n 3 > nul & del /f /q "<το ίδιο το εκτελέσιμο>"`. Το `ping` είναι καθυστέρηση 2–3 δευτερολέπτων, ώστε η διεργασία να τερματίσει πριν από τη διαγραφή (**self-delete**, MITRE ATT&CK T1070.004).

Η εκτέλεση της 10ης Μαΐου στις 22:12 EDT ταιριάζει με το `--wipe`: βρίσκεται ανάμεσα στις υπόλοιπες ενέργειες απόκρυψης ίχνων του ίδιου βραδιού (διαγραφές, `wevtutil cl`, αλλαγή του `hosts` στις 22:40). Το εκτελέσιμο **δεν** διαγράφηκε, όμως: βρέθηκε στο stick. Η πιθανότερη εξήγηση είναι ότι ο Pi ήταν ήδη εκτός δικτύου από τις 22:33 της 9ης Μαΐου (Q2.14, `504 node unreachable`), η επαναφορά απέτυχε και το εργαλείο δεν έφτασε ποτέ στο βήμα της διαγραφής. Αυτό είναι **υπόθεση**: το PCAP καλύπτει μόνο τις 9 Μαΐου, οπότε δεν υπάρχει καταγραφή δικτύου για τις 10 Μαΐου.
</details>

## Μέρος Γ: Αποτελέσματα και συμπεράσματα

### Περίληψη (αναφορά στατικής ανάλυσης)

| | EV05 `svchost32.exe` | EV04 `fuxsocy_cfg.exe` |
|---|---|---|
| Τύπος | PE32+ x64 console, MinGW, stripped | PE32+ x64 console, MinGW, **UPX 5.31** |
| Μεταγλώττιση | 2015-04-01 23:18:42 UTC | 2015-05-08 23:41:09 UTC |
| Μεταμφίεση | «Microsoft, Host Process for Windows Services» | «Allsafe HVAC Telemetry Config» |
| Απόκρυψη | Συμβολοσειρές XOR `0x4d`, δυναμική φόρτωση API υπηρεσιών | Packing, anti-debugging, arm code, RC4, Base32 |
| Λειτουργία | Backdoor υπηρεσία του CS30: C2 beacon, λογαριασμός διαχειριστή, κρυφός φάκελος, συνεργασία με rootkit driver | Εργαλείο ελέγχου του Pi στο Steel Mountain: `--arm` (θέρμανση στις 22:00, σίγαση συναγερμών, DNS beacon) και `--wipe` (επαναφορά, self-delete) |
| Απόδοση | PDB στο `C:\Users\elliot\fsoc\cs30\` | Κωδικός και ρύθμιση ταυτίζονται με τα PCAP του laptop του `elliot` |

### Δείκτες παραβίασης (IOCs)

| Τύπος | Τιμή |
|---|---|
| SHA-256 | `619a5128ab57c6a907c60b6d58abefaa017ada0141ad02b81c1c5686d7b12ce6` (`fuxsocy_cfg.exe`) |
| SHA-256 | `254fee39aa4d154d9165b64e2e6882680b4bc19b23d26443d33e3fda5ae75aeb` (`svchost32.exe`) |
| imphash | `6e9af01054bda9884eebdd0a0fa41d68` (`svchost32.exe`) |
| IP:θύρα | `203.0.113.22:443` (C2), `203.0.113.50:8080` (relay του Pi) |
| Domain | `relay.smny1-hvac.net`, `t.wr-relay.net` |
| Mutex | `Global\WinHelperSvc_00`, `Global\fsoc_5-9_cfg` |
| Υπηρεσία / driver | `WinHelperSvc`, `ecorpdiag` (`\\.\ecorpdiag`) |
| Λογαριασμός | `ecorp_sync` / `Sync!2015apr` |
| Διαδρομή | `C:\ecorp\fsociety\`, `C:\ecorp\fsociety\fsociety00.dat` |
| PDB | `C:\Users\elliot\fsoc\cs30\x64\Release\svchost32.pdb` |
| Credentials | `samsepi0l:STLMTN-vault-b!` |

### Κανόνες YARA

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

Οι δύο κανόνες δοκιμάστηκαν: ο καθένας ταιριάζει στο δείγμα του (`fuxsocy_cfg.exe` packed και unpacked, `svchost32.exe`) και κανένας δεν ταιριάζει στο `C:\Windows\System32\svchost.exe` ή στο `kernel32.dll`.

### Αντιστοίχιση με MITRE ATT&CK

| Τεχνική | Πού φαίνεται |
|---|---|
| T1027.002 Software Packing | UPX στο `fuxsocy_cfg.exe` |
| T1027 / T1140 Obfuscated Files, Deobfuscate/Decode | XOR `0x4d`, RC4, Base32 |
| T1036.005 Masquerading: Match Legitimate Name | `svchost32.exe`, version info Microsoft/Allsafe |
| T1622 Debugger Evasion | `IsDebuggerPresent`, `CheckRemoteDebuggerPresent` |
| T1543.003 Windows Service | `WinHelperSvc`, `-k netsvcs` |
| T1014 Rootkit | `\\.\ecorpdiag`, απόκρυψη `fsociety*` |
| T1136.001 Create Local Account | `ecorp_sync` |
| T1071.004 DNS (C2) | `t.wr-relay.net`, ερωτήματα TXT |
| T1070.004 File Deletion | self-delete στο `--wipe` |

### Συμπεράσματα

1. **Το `svchost32.exe` απαλλάσσει τον Terry Colby.** Το implant είναι ρυθμισμένο να επικοινωνεί μόνο με το 203.0.113.22, τη δημόσια IP του arcade της fsociety. Η IP του Colby δεν υπάρχει στον κώδικα. Το διάστημα beacon (6703 s) ταιριάζει ακριβώς με τις δύο γραμμές του `cs30_conn.log`, άρα οι γραμμές είναι γνήσιες ως προς τον χρόνο αλλά πλαστογραφημένες ως προς τον προορισμό.
2. **Το implant χτίστηκε στον λογαριασμό `elliot`**, 12,5 ώρες πριν από την εγκατάστασή του, σε φάκελο με όνομα `fsoc\cs30`. Ο ίδιος άνθρωπος το «ανακάλυψε» δύο εβδομάδες αργότερα ως incident responder.
3. **Το `fuxsocy_cfg.exe` είναι το εργαλείο της επίθεσης στο Steel Mountain.** Η κρυπτογραφημένη ρύθμισή του περιέχει τον relay, τα credentials, την εντολή override και την ώρα 22:00, και παράγει byte προς byte την κίνηση του PCAP (POST και DNS tunnel).
4. **Το κενό του εργαστηρίου 06 κλείνει μερικώς.** Η εκτέλεση της 10ης Μαΐου ήταν πιθανότατα η λειτουργία `--wipe`, μέρος της απόκρυψης ίχνων. Το ότι το αρχείο σώθηκε στο stick δείχνει ότι η αυτο-διαγραφή δεν ολοκληρώθηκε.
5. **Μεθοδολογικά:** καμία ένδειξη δεν στηρίζεται μόνη της. Timestamp, PDB, version info και ονόματα αλλάζουν εύκολα. Η απόδοση στηρίζεται στη **συμφωνία** του κώδικα με ανεξάρτητα τεκμήρια: events των Windows, firewall, PCAP, μητρώο και αρχεία του laptop.

**Τι δεν αποδεικνύεται:** ποιος πληκτρολόγησε τις εντολές, αν ο driver `ecorpdiag.sys` έκανε όντως αυτό που υπονοεί το implant (το αρχείο του driver δεν υπάρχει στα τεκμήρια), και τι έγινε στο δίκτυο στις 10 Μαΐου.

## Αρχεία και περιορισμοί

```
samples/       fuxsocy_cfg.exe (EV04), svchost32.exe (EV05)
tools/         pe_triage.py, fivenine_decode.py, memstrings.py, DecompileToFile.java
screenshots/   D* Detect It Easy, P* pefile/diec/UPX, E* 010 Editor, C* Cutter, G* Ghidra,
               T* εκτέλεση και αποκωδικοποίηση, S* System Informer
Lab07_MrRobot_Malware_Analysis_GR.pdf, Lab07_MrRobot_Malware_Analysis_EN.pdf
```

- Τα δείγματα μεταγλωττίστηκαν με MinGW-w64 (GCC 16) για x64 και πήραν σταθερό `TimeDateStamp` και διαδρομή PDB για τις ανάγκες του σεναρίου. Ο πηγαίος κώδικας δεν δημοσιεύεται, ώστε να μην αποκαλύπτει τις λύσεις.
- Τα στιγμιότυπα του Ghidra προέρχονται από τον decompiler του Ghidra 12.2 σε headless λειτουργία (`DecompileToFile.java`). Στο γραφικό περιβάλλον βλέπετε τον ίδιο κώδικα στο παράθυρο Decompile.
- Το IDA Free μπορεί να χρησιμοποιηθεί στη θέση του Ghidra (απαιτεί δωρεάν λογαριασμό στο my.hex-rays.com). Οι διευθύνσεις των συναρτήσεων είναι ίδιες.
- Η έκδοση του UPX επηρεάζει το hash του unpacked αρχείου, όχι όμως τις διευθύνσεις που χρησιμοποιούνται στις ασκήσεις.
- Το διάστημα beacon, ο λογαριασμός και η IP επιλέχθηκαν ώστε να συμφωνούν με τα τεκμήρια του εργαστηρίου 06.
