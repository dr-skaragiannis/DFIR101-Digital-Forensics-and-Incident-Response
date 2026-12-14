# MemLabs: Εργαστήριο Εξεταστικής Μνήμης με Volatility

> 🇬🇷 Οδηγός εργαστηρίου (walkthrough) στα ελληνικά για τις προκλήσεις [MemLabs](https://github.com/stuxnet999/MemLabs) του stuxnet999 (bi0s). Κάθε dump αναλύθηκε από την αρχή σε **Windows 11** με το **Volatility 2.6** και τα υπόλοιπα εργαλεία του οδηγού. Το κείμενο γράφτηκε **μετά** την ανάλυση, με βάση όσα πραγματικά βρήκαμε, μαζί με τα αδιέξοδα και τα ψευδώς θετικά. Όλες οι εικόνες προέρχονται από την πραγματική έξοδο των εντολών.

Το **MemLabs** είναι μια σειρά από επτά προκλήσεις τύπου CTF (Capture The Flag) πάνω στην **εξεταστική μνήμης** (memory forensics). Σε κάθε πρόκληση παίρνουμε ένα **memory dump**, δηλαδή ένα πλήρες αντίγραφο της RAM ενός υπολογιστή Windows 7, και ένα σύντομο σενάριο. Στόχος μας είναι να ανακαλύψουμε τι έκανε ο χρήστης (ή ο επιτιθέμενος) τη στιγμή της λήψης και να ανακτήσουμε τα κρυμμένα **flags**.

Ο οδηγός είναι γραμμένος ώστε να τον ακολουθήσετε **βήμα προς βήμα**, όπως θα δούλευε ένας ερευνητής: πρώτα γενικός έλεγχος (triage), μετά υποθέσεις και τέλος επιβεβαίωση. Σε κάθε βήμα εξηγούμε **τι** κάνουμε, **γιατί** το κάνουμε και **ποια έννοια** της εξεταστικής μνήμης βρίσκεται από πίσω.

## Πώς να διαβάσετε αυτόν τον οδηγό

Σε όλο το κείμενο χρησιμοποιούμε χρωματιστά πλαίσια με σταθερή σημασία:

> 🎯 **Εργασία:** κάτι που πρέπει να κάνετε **εσείς**. Προσπαθήστε πρώτα μόνοι σας και μετά διαβάστε τη λύση.

> 📚 **Έννοια:** θεωρία που χρειάζεται για να καταλάβετε το βήμα.

> 💡 **Συμβουλή:** πρακτική βοήθεια ή συντόμευση.

> ⚠️ **Προσοχή:** συνηθισμένο λάθος ή παγίδα.

> 🚩 **Flag:** η απάντηση που ανακτήσαμε.

> ❓ **Ερώτηση:** ερώτηση κατανόησης για συζήτηση ή για την αναφορά σας.

> ⚠️ **Σημείωση για τους εκπαιδευτές:** ο οδηγός περιέχει πλήρεις λύσεις. Για αξιολόγηση, δώστε στους φοιτητές μόνο το σενάριο και τα πλαίσια 🎯 κάθε Lab.

## Περιεχόμενα

1. [Μέρος Α: Προετοιμασία του εργαστηρίου](#μέρος-α-προετοιμασία-του-εργαστηρίου)
2. [Μέρος Β: Πώς λειτουργεί το Volatility](#μέρος-β-πώς-λειτουργεί-το-volatility)
3. [Μέρος Γ: Οι έρευνες βήμα προς βήμα](#μέρος-γ-οι-έρευνες-βήμα-προς-βήμα)
4. [Lab 0: Never Too Late Mister](#lab-0-never-too-late-mister)
5. [Lab 1: Beginner's Luck](#lab-1-beginners-luck)
6. [Lab 2: A New World](#lab-2-a-new-world)
7. [Lab 3: The Evil's Den](#lab-3-the-evils-den)
8. [Lab 4: Obsession](#lab-4-obsession)
9. [Lab 5: Black Tuesday](#lab-5-black-tuesday)
10. [Lab 6: The Reckoning](#lab-6-the-reckoning)
11. [Μέρος Δ: Σύνοψη, ασκήσεις και cheat sheet](#μέρος-δ-σύνοψη-ασκήσεις-και-cheat-sheet)

### Επισκόπηση των Labs

| Lab | Τίτλος | Δυσκολία | Profile | Flags | Βασικές τεχνικές |
|-----|--------|----------|---------|-------|------------------|
| 0 | Never Too Late Mister | Εισαγωγικό | Win7SP1x86 | 1 (2 μέρη) | pstree, cmdscan, consoles, σπάνιες envars, hashdump, XOR |
| 1 | Beginner's Luck | Εύκολο | Win7SP1x64 | 3 | sessions χρηστών, consoles, clipboard, memdump + ανάκτηση εικόνας, dumpfiles, hashdump |
| 2 | A New World | Εύκολο | Win7SP1x64 | 3 | δολώματα, σπάνιες envars, KeePass, ιστορικό Chrome |
| 3 | The Evil's Den | Μέτριο | Win7SP1x86 | 1 (2 μέρη) | psscan (τερματισμένες διεργασίες), dumpfiles, αντιστροφή script, steganography |
| 4 | Obsession | Μέτριο | Win7SP1x64 | 1 | sessions χρηστών, mftparser, resident δεδομένα NTFS |
| 5 | Black Tuesday | Μέτριο | Win7SP1x64 | 3 | pstree, malfind, iehistory, dumpfiles, ανάλυση εκτελέσιμου |
| 6 | The Reckoning | Μέτριο | Win7SP1x64 | 1 (2 μέρη) | consoles, σπάνιες envars, ιστορικό Chrome και Firefox, yarascan, επισκευή PNG |

---

# Μέρος Α: Προετοιμασία του εργαστηρίου

## Α.1 Δομή του φακέλου

Όλο το εργαστήριο βρίσκεται στον φάκελο `MemLabs`:

```text
MemLabs\
├── README.md                     ← αυτός ο οδηγός
├── MemLabs_Walkthrough_GR.pdf    ← ο ίδιος οδηγός σε PDF
├── images\                       ← οι εικόνες του οδηγού
├── scripts\                      ← μικρά βοηθητικά Python scripts
├── tools\                        ← Volatility 2.6 (standalone) και steghide
└── dumps\                        ← τα memory dumps (δεν ανεβαίνουν στο git)
    ├── Lab0\Challenge.raw
    ├── Lab1\MemoryDump_Lab1.raw
    ├── ...
    └── Lab6\MemoryDump_Lab6.raw
```

Όλες οι εντολές του οδηγού εκτελούνται από ένα παράθυρο **PowerShell** μέσα στον φάκελο `MemLabs\dumps`. Γι' αυτό στις εικόνες η γραμμή εντολών ξεκινά με `PS ...\MemLabs\dumps>`.

## Α.2 Εργαλεία

| Εργαλείο | Χρήση | Πού θα το βρείτε |
|----------|-------|------------------|
| **Volatility 2.6** (Windows standalone) | Η ανάλυση της μνήμης | `tools\volatility.exe` (από volatilityfoundation.org) |
| **7-Zip** | Αποσυμπίεση `.7z`, `.rar`, `.zip` με κωδικό | [7-zip.org](https://www.7-zip.org) |
| **Python 3** | Τα βοηθητικά scripts | [python.org](https://www.python.org) |
| **steghide 0.5.1** | Στεγανογραφία (Lab 3) | `tools\steghide\steghide.exe` |
| **KeePass 2** (προαιρετικά) | Άνοιγμα βάσης κωδικών (Lab 2) | [keepass.info](https://keepass.info) |

Οι βιβλιοθήκες Python που χρειάζονται τα scripts εγκαθίστανται με μία εντολή:

```powershell
python -m pip install pycryptodome pykeepass pefile capstone numpy pillow
```

Για να τρέχετε το Volatility από οπουδήποτε, προσθέστε τον φάκελο `tools` στο PATH της τρέχουσας συνεδρίας:

```powershell
cd ...\MemLabs\dumps
$env:Path += ";$PWD\..\tools"
volatility.exe -h
```

> 📚 **Έννοια: γιατί Volatility 2 και όχι 3;** Το MemLabs γράφτηκε για το Volatility 2.6, που χρησιμοποιεί **profiles** (περιγραφές των δομών δεδομένων κάθε έκδοσης των Windows). Το Volatility 3 βρίσκει μόνο του το λειτουργικό μέσω συμβόλων (PDB) της Microsoft, αλλά χρειάζεται σύνδεση στο internet για να κατεβάσει τα σύμβολα, δεν έχει ισοδύναμο του `iehistory` και τα `consoles`/`cmdscan` προστέθηκαν μόλις στις πρόσφατες εκδόσεις του. Όλα τα Labs λύνονται με το Volatility 2, όπως προτείνει και ο δημιουργός του MemLabs. Η standalone έκδοση για Windows είναι ένα ενιαίο `.exe` και δεν χρειάζεται εγκατάσταση Python 2.

## Α.3 Λήψη των memory dumps

Τα dumps φιλοξενούνται στο MEGA (Labs 1 έως 6) και στο Google Drive (Lab 0). Για να μη χρειάζεται browser, το script `scripts\megadl.py` κατεβάζει και αποκρυπτογραφεί αρχεία από δημόσιους συνδέσμους MEGA. Τα αρχεία στο MEGA είναι κρυπτογραφημένα με AES και το κλειδί βρίσκεται στο τέλος του συνδέσμου (μετά το δεύτερο `!`).

```powershell
cd ...\MemLabs\dumps
python ..\scripts\megadl.py "https://mega.nz/#!6l4BhKIb!l8ATZoliB_ULlvlkESwkPiXAETJEF7p91Gf9CWuQI70" .
& 'C:\Program Files\7-Zip\7z.exe' x -oLab1 MemLabs-Lab1.7z
```

| Lab | Σύνδεσμος | MD5 αρχείου `.raw` |
|-----|-----------|--------------------|
| 0 | Google Drive `1MjMGRiPzweCOdikO3DTaVfbdBK5kyynT` (`Challenge.tar.xz`) | |
| 1 | `https://mega.nz/#!6l4BhKIb!l8ATZoliB_ULlvlkESwkPiXAETJEF7p91Gf9CWuQI70` | `b9fec1a443907d870cb32b048bda9380` |
| 2 | `https://mega.nz/#!ChoDHaja!1XvuQd49c7-7kgJvPXIEAst-NXi8L3ggwienE1uoZTk` | `ddb337936a75153822baed718851716b` |
| 3 | `https://mega.nz/#!2ohlTAzL!1T5iGzhUWdn88zS1yrDJA06yUouZxC-VstzXFSRuzVg` | `ce4e7adc4efbf719888d2c87256d1da3` |
| 4 | `https://mega.nz/#!Tx41jC5K!ifdu9DUair0sHncj5QWImJovfxixcAY-gt72mCXmYrE` | `d2bc2f671bcc9281de5f73993de04df3` |
| 5 | `https://mega.nz/#!Ps5ViIqZ!UQtKmUuKUcqqtt6elP_9OJtnAbpwwMD7lVKN1iWGoec` | `9dd6cb1134c9b018020bad44f27394db` |
| 6 | `https://mega.nz/#!C0pjUKxI!LnedePAfsJvFgD-Uaa4-f1Tu0kl5bFDzW6Mn2Ng6pnM` | `405985dc8ab7651c65cdbc04cb22961c` |

> 💡 **Αντίγραφο στο GitHub:** όλα τα αρχεία του πίνακα (τα `MemLabs-Lab1.7z` έως `MemLabs-Lab6.7z` και το `Challenge.tar.xz` του Lab 0 ως `MemLabs-Lab0-Challenge.tar.xz`) υπάρχουν και στο [Release `lab08-evidence`](https://github.com/dr-skaragiannis/DFIR101-Digital-Forensics-and-Incident-Response/releases/tag/lab08-evidence) του repository, αν το MEGA ή το Google Drive δεν είναι διαθέσιμα.

> 🎯 **Εργασία Α.1:** Κατεβάστε και αποσυμπιέστε όλα τα dumps. Επαληθεύστε την ακεραιότητα κάθε αρχείου με `Get-FileHash -Algorithm MD5 Lab1\MemoryDump_Lab1.raw` και συγκρίνετε με τον πίνακα.

> 📚 **Έννοια: γιατί ελέγχουμε hash;** Στην ψηφιακή εγκληματολογία η **ακεραιότητα της απόδειξης** είναι το πρώτο πράγμα που τεκμηριώνουμε. Το hash (MD5, SHA-1, SHA-256) είναι το «δακτυλικό αποτύπωμα» του αρχείου: αν αλλάξει έστω ένα bit, το hash αλλάζει εντελώς. Έτσι αποδεικνύουμε ότι αναλύσαμε **ακριβώς** το αρχείο που συλλέχθηκε (chain of custody). Στο εργαστήριο, όλα τα hashes των αρχείων ταιριάζουν με τα επίσημα του MemLabs.

> 💡 **Συμβουλή:** Τα dumps πιάνουν περίπου 8 GB συνολικά (1 έως 1,5 GB το καθένα). Αφήστε τα `.7z` μέχρι να τελειώσετε, ώστε να μπορείτε να επαναφέρετε ένα dump αν το αλλοιώσετε κατά λάθος.

---

# Μέρος Β: Πώς λειτουργεί το Volatility

## Β.1 Τι περιέχει ένα memory dump

Ένα memory dump είναι μια εικόνα της **φυσικής μνήμης** (RAM) byte προς byte. Μέσα του βρίσκονται:

* οι δομές του **πυρήνα** των Windows (λίστες διεργασιών, νημάτων, οδηγών, ανοιχτών αρχείων),
* η **μνήμη κάθε διεργασίας** (κώδικας, heap, stack, ό,τι είχε φορτώσει ή πληκτρολογήσει ο χρήστης),
* η **cache αρχείων** (κομμάτια αρχείων που είχαν διαβαστεί από τον δίσκο),
* τμήματα του **Registry**, του **MFT** (πίνακας αρχείων NTFS), κωδικοί, κλειδιά, κείμενο από browsers και άλλα.

> 📚 **Έννοια: εικονική και φυσική μνήμη.** Κάθε διεργασία βλέπει τη δική της **εικονική** μνήμη (virtual address space). Ο επεξεργαστής μεταφράζει τις εικονικές διευθύνσεις σε **φυσικές** μέσω των πινάκων σελίδων (page tables), με αφετηρία τον καταχωρητή CR3 (το **DTB**, Directory Table Base). Το dump είναι φυσική μνήμη, άρα το Volatility πρέπει να «ξαναχτίσει» αυτή τη μετάφραση για να διαβάσει τη μνήμη κάθε διεργασίας. Γι' αυτό στην έξοδο βλέπουμε όρους όπως *Kernel AS* (Address Space) και *DTB*.

## Β.2 Η σύνταξη του Volatility 2

Κάθε εντολή έχει την ίδια μορφή:

```powershell
volatility.exe -f <dump> --profile=<profile> <plugin> [επιλογές plugin]
```

* `-f`: το αρχείο μνήμης.
* `--profile`: η έκδοση των Windows (π.χ. `Win7SP1x64`). Χωρίς σωστό profile το Volatility δεν ξέρει πού βρίσκονται τα πεδία των δομών.
* `<plugin>`: η ανάλυση που θέλουμε (π.χ. `pslist`).

Η εντολή `volatility.exe -h` εμφανίζει τις γενικές επιλογές και όλα τα διαθέσιμα plugins:

![Η βοήθεια του Volatility](images/intro_help.png)

**Τι βλέπουμε:** Στο πάνω μέρος είναι οι γενικές επιλογές και στη λίστα *Supported Plugin Commands* τα plugins. Με πορτοκαλί σημειώνουμε τέσσερα από αυτά που θα χρησιμοποιούμε συνέχεια: `cmdscan` (ιστορικό εντολών), `dumpfiles` (εξαγωγή αρχείων), `filescan` (εύρεση αρχείων) και `pslist` (λίστα διεργασιών). Για τις επιλογές ενός plugin γράφουμε π.χ. `volatility.exe dumpfiles -h`.

Με το `--info` βλέπουμε όλα τα profiles που υποστηρίζει η έκδοση:

![Τα διαθέσιμα profiles](images/intro_info.png)

**Τι βλέπουμε:** Για τα Windows 7 SP1 υπάρχουν profiles για 32-bit (`x86`) και 64-bit (`x64`) συστήματα, καθώς και παραλλαγές για συγκεκριμένες ενημερώσεις (`_23418`). Το σωστό profile το βρίσκουμε με το plugin `imageinfo`, όπως θα δούμε στο Lab 0.

## Β.3 Τα βασικά plugins

| Κατηγορία | Plugin | Τι κάνει |
|-----------|--------|----------|
| Ταυτοποίηση | `imageinfo`, `kdbgscan` | Προτείνουν profile, ώρα λήψης του dump |
| Διεργασίες | `pslist`, `pstree`, `psscan` | Λίστα, δέντρο και «κρυφές» ή τερματισμένες διεργασίες |
| Εντολές | `cmdscan`, `consoles`, `cmdline` | Ιστορικό cmd, περιεχόμενο κονσόλας, ορίσματα εκτέλεσης |
| Περιβάλλον | `envars`, `clipboard` | Μεταβλητές περιβάλλοντος, περιεχόμενο προχείρου |
| Αρχεία | `filescan`, `dumpfiles`, `mftparser` | Εύρεση και εξαγωγή αρχείων, εγγραφές MFT |
| Μνήμη διεργασίας | `memdump`, `procdump`, `yarascan`, `malfind` | Εξαγωγή μνήμης ή εκτελέσιμου, αναζήτηση μοτίβων, ύποπτος εκτελέσιμος κώδικας |
| Διαπιστευτήρια | `hashdump`, `lsadump` | NTLM hashes λογαριασμών, μυστικά LSA |
| Δίκτυο | `netscan` | Συνδέσεις TCP/UDP (Vista και νεότερα) |
| Browser | `iehistory` | Ιστορικό Internet Explorer / Explorer |

> 📚 **Έννοια: λίστες έναντι σάρωσης (scan).** Το `pslist` και τα παρόμοια plugins **ακολουθούν τις συνδεδεμένες λίστες** του πυρήνα (π.χ. τη λίστα `EPROCESS`). Τα `psscan` και `filescan` **σαρώνουν όλη τη μνήμη** για υπογραφές δομών (pool tags). Η σάρωση βρίσκει και αντικείμενα που έχουν αφαιρεθεί από τη λίστα, είτε επειδή τερμάτισαν είτε επειδή ένα rootkit τα έκρυψε. Η σύγκριση των δύο είναι κλασική τεχνική εντοπισμού κρυμμένου malware.

## Β.4 Μεθοδολογία ανάλυσης

Σε κάθε Lab θα ακολουθούμε την ίδια σειρά, που ταιριάζει και σε πραγματικά περιστατικά:

1. **Διαβάζουμε το σενάριο** και σημειώνουμε τις λέξεις-κλειδιά (στα CTF είναι υπαινιγμοί).
2. **Ταυτοποιούμε το σύστημα** με `imageinfo` (profile, ώρα).
3. **Διεργασίες**: `pslist` και `pstree`. Ποιες εφαρμογές έτρεχαν; Ποια διεργασία μοιάζει ύποπτη;
4. **Τι έκανε ο χρήστης**: `cmdline`, `cmdscan`, `consoles`, `iehistory`, `envars`.
5. **Αρχεία**: `filescan` για να βρούμε τα αρχεία που μας ενδιαφέρουν και `dumpfiles` για να τα εξαγάγουμε.
6. **Επεξεργασία των ευρημάτων** εκτός Volatility (αποκωδικοποίηση, αποσυμπίεση, ανάλυση εικόνας ή εκτελέσιμου).
7. **Τεκμηρίωση**: κάθε εύρημα με την εντολή που το έδωσε.

> 💡 **Συμβουλή:** Τα plugins που σαρώνουν όλη τη μνήμη (`filescan`, `mftparser`) αργούν. Αποθηκεύστε την έξοδο μία φορά σε αρχείο και ψάξτε μέσα του όσες φορές θέλετε:
> `volatility.exe -f Lab1\MemoryDump_Lab1.raw --profile=Win7SP1x64 filescan > Lab1\filescan.txt`
> `Select-String -Path Lab1\filescan.txt -Pattern 'Desktop|Documents'`

> ⚠️ **Προσοχή:** Το `dumpfiles` και το `memdump` χρειάζονται έναν **υπάρχοντα** φάκελο εξόδου (`-D`). Δημιουργήστε τον πρώτα: `New-Item -ItemType Directory Lab1\extracted`.

## Β.5 Γραφικά εργαλεία (GUI)

Το Volatility είναι εργαλείο γραμμής εντολών και έτσι θα το χρησιμοποιούμε σε όλο τον οδηγό, γιατί κάθε βήμα είναι σαφές και επαναλήψιμο. Υπάρχουν όμως και γραφικά περιβάλλοντα, χρήσιμα για πρώτη εξοικείωση:

| Εργαλείο | Τι είναι | Πότε να το χρησιμοποιήσετε |
|----------|----------|----------------------------|
| **Volatility Workbench v2.1** (PassMark, δωρεάν) | Γραφικό περιβάλλον για Windows **πάνω στο Volatility 2.6**. Επιλέγετε dump, profile και plugin από λίστες και η έξοδος εμφανίζεται σε παράθυρο, από όπου μπορεί να αποθηκευτεί. | Ίδια plugins με τον οδηγό (`pslist`, `cmdscan`, `consoles`, `filescan`, `dumpfiles`...). Βρίσκεται στο `tools\VolatilityWorkbench\`. |
| **Volatility Workbench v3** | Η ίδια εφαρμογή πάνω στο **Volatility 3** (τα plugins λέγονται π.χ. `windows.pslist`). | Για την Άσκηση 5 του Μέρους Δ (σύγκριση με το Volatility 3). |
| **MemProcFS** (Ulf Frisk, δωρεάν) | Δεν βασίζεται στο Volatility. «Προσαρτά» το dump ως δίσκο (π.χ. `M:\`), ώστε διεργασίες, αρχεία, Registry και ιστορικό να φαίνονται ως φάκελοι στον Explorer. Απαιτεί εγκατάσταση του οδηγού Dokany. | Για να «δείτε» τη μνήμη σαν σύστημα αρχείων και να συγκρίνετε με την έξοδο του Volatility. |

Χρήση του Volatility Workbench (τα ονόματα των κουμπιών μπορεί να διαφέρουν ελαφρά ανάλογα με την έκδοση):

1. Ανοίξτε το `tools\VolatilityWorkbench\VolatilityWorkbench.exe`.
2. Στο *Image file* επιλέξτε το dump, π.χ. `dumps\Lab1\MemoryDump_Lab1.raw`.
3. Επιλέξτε *Profile* (π.χ. *Windows 7 64bit service pack 1* για το `Win7SP1x64`). Το v2.1 δεν έχει `imageinfo`, οπότε
   το profile το βρίσκετε από τη γραμμή εντολών. Πατήστε *Get Process List* για τη λίστα διεργασιών.
4. Από τη λίστα *Command* επιλέξτε plugin (π.χ. `consoles`) και πατήστε *Run*.
5. Με *Save to file* αποθηκεύετε την έξοδο σε αρχείο για τεκμηρίωση.

Ολόκληρο το MemLabs λυμένο με το Workbench, μαζί με τα σφάλματα του v2.1 που δίνουν λάθος αποτελέσματα και τον τρόπο
να τα παρακάμψετε με το Workbench v3, θα βρείτε στο [`MemLabs_Workbench_Walkthrough_GR.pdf`](MemLabs_Workbench_Walkthrough_GR.pdf).
Τα ίδια Labs στο **M3MX**, ένα εργαλείο για browser πάνω στο Volatility 3 με εξαγωγή αρχείων, κανόνες YARA και αυτόματη
ανάλυση, θα βρείτε στο [`MemLabs_M3MX_Walkthrough_GR.pdf`](MemLabs_M3MX_Walkthrough_GR.pdf).

> 🎯 **Εργασία Β.1:** Επαναλάβετε με το Volatility Workbench τα βήματα triage του Lab 1 (`pslist`, `cmdscan`, `consoles`, `clipboard`). Συγκρίνετε την έξοδο με τις εικόνες του οδηγού. Τι κερδίζετε και τι χάνετε σε σχέση με τη γραμμή εντολών (π.χ. αναζήτηση με `Select-String`, αυτοματοποίηση, τεκμηρίωση);

> ⚠️ **Προσοχή:** Τα γραφικά εργαλεία εκτελούν ακριβώς τα ίδια plugins με το Volatility. Δεν βρίσκουν τίποτα περισσότερο, απλώς διευκολύνουν την επιλογή. Η ερμηνεία των αποτελεσμάτων παραμένει δουλειά του ερευνητή.

---

# Μέρος Γ: Οι έρευνες βήμα προς βήμα

Οι λύσεις που ακολουθούν **δεν είναι αντιγραφή έτοιμων writeups**. Κάθε dump το ανοίξαμε από την αρχή σε Windows, τρέξαμε μια ευρεία σειρά από plugins (triage), κρατήσαμε ό,τι έδειχνε κάτι ασυνήθιστο, κάναμε υποθέσεις και τις επιβεβαιώσαμε ή τις απορρίψαμε. Γι' αυτό σε κάθε Lab θα δείτε και **αδιέξοδα** και **ψευδώς θετικά** αποτελέσματα: έτσι μοιάζει μια πραγματική έρευνα.

Κάθε Lab έχει την ίδια δομή:

1. **Σενάριο** και 🎯 **εργασίες**. Σταματήστε εκεί και δοκιμάστε πρώτα μόνοι σας.
2. **Φάση 1, Triage**: τα γενικά plugins και τι μας έδειξαν.
3. **Φάση 2, Υποθέσεις**: τι υποψιαζόμαστε και γιατί.
4. **Φάση 3, Επιβεβαίωση**: εξαγωγή και ανάλυση των αποδεικτικών στοιχείων.
5. **Χρονολόγιο**, 🚩 **flags** και ❓ **ερωτήσεις**.

Στις εικόνες οι κρίσιμες γραμμές είναι **τονισμένες με πορτοκαλί** και τα `[...]` σημαίνουν ότι παραλείψαμε γραμμές για συντομία. Οι διαδρομές φακέλων έχουν συντομευτεί σε `C:\...\`.

> 💡 **Συμβουλή: η σειρά triage που ακολουθήσαμε σε όλα τα dumps.** `imageinfo` → `pslist` / `pstree` → `psscan` (σύγκριση με pslist) → `cmdline` → `cmdscan` / `consoles` → `envars` → `clipboard` → `iehistory` → `netscan` → `malfind` → `filescan`. Αποθηκεύουμε κάθε έξοδο σε αρχείο, ώστε να ψάχνουμε μέσα της χωρίς να ξανατρέχουμε το Volatility.

> ⚠️ **Προσοχή: δεν υπάρχει «συντόμευση».** Πριν αρχίσουμε δοκιμάσαμε να ψάξουμε απευθείας για `flag{` και `inctf{` μέσα στα αρχεία `.raw`. Σε **κανένα** dump δεν βρέθηκε ούτε μία εμφάνιση. Τα μυστικά είναι κωδικοποιημένα, κρυπτογραφημένα, συμπιεσμένα ή κρυμμένα σε εικόνες, οπότε χρειάζεται πραγματική ανάλυση.

---

# Lab 0: Never Too Late Mister

> **Σενάριο:** *My friend John is an "environmental" activist and a humanitarian. He hated the ideology of Thanos from the Avengers: Infinity War. He sucks at programming. He used too many variables while writing any program. One day, John gave me a memory dump and asked me to find out what he was doing while he took the dump. Can you figure it out for me?*

Ο φίλος μας ο John μάς έδωσε ένα dump και θέλουμε να μάθουμε **τι έκανε τη στιγμή της λήψης**. Σημειώνουμε τις λέξεις που ξεχωρίζουν: *"environmental"* σε εισαγωγικά, *Thanos*, *too many variables*, *sucks at programming*.

> 🎯 **Εργασία 0.1:** Ταυτοποιήστε το σύστημα (profile, ώρα λήψης).
>
> 🎯 **Εργασία 0.2:** Βρείτε τι εκτελούσε ο John και τι αποτέλεσμα έβγαλε.
>
> 🎯 **Εργασία 0.3:** Βρείτε στοιχεία που εξηγούν πώς «διαβάζεται» το αποτέλεσμα και ανακτήστε το flag.

## Φάση 1: Triage

### Ταυτοποίηση

```powershell
volatility.exe -f Lab0\Challenge.raw imageinfo
```

![imageinfo Lab 0](images/lab0_imageinfo.png)

**Τι βλέπουμε:** Το `imageinfo` βρήκε τη δομή **KDBG** και προτείνει profiles `Win7SP1x86_23418`, `Win7SP0x86`, `Win7SP1x86`. Όλα είναι **Windows 7 32-bit**. Διαλέγουμε `Win7SP1x86`. Η ώρα λήψης είναι **2018-10-23 08:30:51 UTC**.

> 📚 **Έννοια: KDBG.** Το KDBG (Kernel Debugger Block) είναι δομή του πυρήνα που χρησιμοποιεί ο debugger των Windows και περιέχει δείκτες προς τις λίστες διεργασιών και modules. Το Volatility τη χρησιμοποιεί ως «σημείο εισόδου». Αν οι προτάσεις είναι αντιφατικές, το `kdbgscan` δείχνει κάθε υποψήφιο KDBG και πόσες διεργασίες βρίσκει με το καθένα.

### Διεργασίες

```powershell
volatility.exe -f Lab0\Challenge.raw --profile=Win7SP1x86 pstree
```

![pstree Lab 0](images/lab0_pstree.png)

**Τι βλέπουμε:** Το `pstree` δείχνει τις διεργασίες ως δέντρο (κάθε τελεία είναι ένα επίπεδο κάτω από τον γονέα). Κάτω από το `explorer.exe` (PID 324), δηλαδή ό,τι άνοιξε ο ίδιος ο χρήστης, υπάρχουν μόνο δύο εφαρμογές: ένα `cmd.exe` (PID 2096, 08:30:18) και το `DumpIt.exe` (08:30:48), το εργαλείο που πήρε το dump. Άρα ο John δούλευε στη **γραμμή εντολών**. Το `psscan` δεν έδειξε επιπλέον (τερματισμένες ή κρυμμένες) διεργασίες.

### Τι πληκτρολόγησε

```powershell
volatility.exe -f Lab0\Challenge.raw --profile=Win7SP1x86 cmdscan
```

![cmdscan Lab 0](images/lab0_cmdscan.png)

**Τι βλέπουμε:** Το `cmdscan` ψάχνει δομές `_COMMAND_HISTORY` (το ιστορικό του cmd) στη μνήμη του `conhost.exe`. Η μόνη εντολή είναι:
`C:\Python27\python.exe C:\Users\hello\Desktop\demon.py.txt`. Ο John έτρεξε ένα Python script. Ο χρήστης του συστήματος λέγεται `hello`.

### Τι είδε στην οθόνη

```powershell
volatility.exe -f Lab0\Challenge.raw --profile=Win7SP1x86 consoles
```

![consoles Lab 0](images/lab0_consoles.png)

**Τι βλέπουμε:** Το `consoles` διαβάζει το **screen buffer** του παραθύρου, δηλαδή ό,τι εμφανιζόταν στην οθόνη. Το script τύπωσε `335d366f5d6031767631707f`: 24 χαρακτήρες, μόνο `0-9` και `a-f`, άρα πιθανότατα **12 bytes σε hex**. Τα μετατρέπουμε:

![hex Lab 0](images/lab0_hex.png)

Το αποτέλεσμα δεν είναι αναγνώσιμο. Τα δεδομένα έχουν υποστεί κι άλλο μετασχηματισμό.

### Μεταβλητές περιβάλλοντος

Το σενάριο τονίζει τη λέξη *"environmental"*. Το `envars` όμως βγάζει χιλιάδες γραμμές (κάθε διεργασία έχει δεκάδες μεταβλητές). Αντί να τις διαβάσουμε όλες, αφαιρούμε τις γνωστές μεταβλητές των Windows και μετράμε τι απομένει (τεχνική **least frequency of occurrence**: ό,τι είναι σπάνιο ή άγνωστο αξίζει προσοχή):

```powershell
volatility.exe -f Lab0\Challenge.raw --profile=Win7SP1x86 envars > Lab0\envars.txt
python ..\scripts\rare_envars.py Lab0\envars.txt
```

![rare envars Lab 0](images/lab0_rare.png)

**Τι βλέπουμε:** Εκτός από δύο μεταβλητές μιας υπηρεσίας telemetry των Windows (`Diagtrack*`), υπάρχει μία μεταβλητή που **δεν ανήκει στα Windows**: `Thanos = xor and password`, ορισμένη σε 31 διεργασίες (άρα μεταβλητή συστήματος). Το όνομα ταιριάζει με το σενάριο.

## Φάση 2: Υποθέσεις

Η τιμή *xor and password* μοιάζει με οδηγία σε δύο μέρη:

1. **xor**: η έξοδος του script είναι αποτέλεσμα XOR, άρα αντιστρέφεται με XOR.
2. **password**: το άλλο μέρος σχετίζεται με κωδικό. Στη μνήμη υπάρχουν τα hashes των κωδικών των λογαριασμών.

## Φάση 3: Επιβεβαίωση

### Πρώτο μέρος: XOR

> 📚 **Έννοια: XOR με κλειδί ενός byte.** Το XOR αντιστρέφεται με τον εαυτό του: `(x XOR k) XOR k = x`. Ένα κλειδί 1 byte έχει μόνο 256 τιμές, οπότε τις δοκιμάζουμε όλες (**brute force**) και κρατάμε ό,τι είναι αναγνώσιμο. Ο υπαινιγμός «too many variables» αφορά τον κακό κώδικα του John, όχι το κλειδί.

```powershell
python ..\scripts\xor_brute.py 335d366f5d6031767631707f
```

![xor Lab 0](images/lab0_xor.png)

**Τι βλέπουμε:** Το script κρατά μόνο αποτελέσματα με εκτυπώσιμους χαρακτήρες. Ένα μόνο έχει νόημα: με κλειδί **2** προκύπτει `1_4m_b3tt3r}`, που κλείνει με `}`, άρα είναι το **τέλος** ενός flag.

### Δεύτερο μέρος: ο κωδικός

```powershell
volatility.exe -f Lab0\Challenge.raw --profile=Win7SP1x86 hashdump
```

![hashdump Lab 0](images/lab0_hashdump.png)

**Τι βλέπουμε:** Μορφή `χρήστης:RID:LM:NTLM`. Το LM `aad3b435...` σημαίνει «χωρίς LM hash» και το NTLM `31d6cfe0...` σημαίνει **κενό κωδικό** (Administrator, Guest). Ο `hello` έχει NTLM `101da33f44e92c27835e64322d72e8b7`.

> 📚 **Έννοια: NTLM hash.** Είναι MD4 πάνω στον κωδικό σε UTF-16LE, **χωρίς salt**. Δεν «αποκρυπτογραφείται»: είτε μαντεύουμε κωδικούς και συγκρίνουμε (hashcat, John the Ripper), είτε αναζητούμε το hash σε βάσεις ήδη «σπασμένων» hashes (π.χ. crackstation.net). Η απουσία salt κάνει τις βάσεις αυτές πολύ αποτελεσματικές.

Ένας κωδικός 21 χαρακτήρων δεν σπάει με brute force σε λογικό χρόνο. Το συγκεκριμένο hash όμως υπάρχει στις δημόσιες βάσεις lookup (ο δημιουργός της πρόκλησης το είχε καταχωρήσει) και αντιστοιχεί στο `flag{you_are_good_but`. Ό,τι βρίσκουμε σε τρίτη υπηρεσία πρέπει να το **επαληθεύουμε** τοπικά:

```powershell
python ..\scripts\ntlm.py "flag{you_are_good_but"
```

![ntlm Lab 0](images/lab0_ntlm.png)

**Τι βλέπουμε:** Το hash που υπολογίσαμε είναι **ίδιο** με αυτό του `hashdump`. Η πρώτη μισή του flag επιβεβαιώθηκε.

## Χρονολόγιο

| Ώρα (UTC) | Γεγονός | Πηγή |
|-----------|---------|------|
| 08:30:04 | Σύνδεση χρήστη `hello` (εκκίνηση `explorer.exe`) | pstree |
| 08:30:18 | Άνοιγμα `cmd.exe` | pstree |
| μετά τις 08:30:18 | Εκτέλεση `python demon.py.txt`, έξοδος σε hex | cmdscan, consoles |
| 08:30:48 | Εκκίνηση `DumpIt.exe` | pstree |
| 08:30:51 | Λήψη του memory dump | imageinfo |

> 🚩 **Flag Lab 0:** `flag{you_are_good_but1_4m_b3tt3r}`

> ❓ **Ερώτηση 0.1:** Γιατί το `consoles` έδειξε την έξοδο του script ενώ το `cmdscan` όχι; Ποια δομή διαβάζει το καθένα;
>
> ❓ **Ερώτηση 0.2:** Το script λεγόταν `demon.py.txt`, αλλά δεν το βρήκαμε στη μνήμη. Πώς θα προσπαθούσατε να το ανακτήσετε (`filescan`, `mftparser`);

---

# Lab 1: Beginner's Luck

> **Σενάριο:** *My sister's computer crashed. We were very fortunate to recover this memory dump. Your job is get all her important files from the system. From what we remember, we suddenly saw a black window pop up with some thing being executed. When the crash happened, she was trying to draw something. Thats all we remember from the time of crash.* (3 flags)

Τρία στοιχεία από τις αναμνήσεις του αδελφού: ένα **μαύρο παράθυρο** που εκτέλεσε κάτι, η αδελφή **ζωγράφιζε**, και ζητούνται τα **σημαντικά αρχεία** της.

> 🎯 **Εργασία 1.1:** Τι εκτελέστηκε στο μαύρο παράθυρο;
>
> 🎯 **Εργασία 1.2:** Ανακτήστε τη ζωγραφιά.
>
> 🎯 **Εργασία 1.3:** Βρείτε και ανοίξτε τα σημαντικά αρχεία της αδελφής.

## Φάση 1: Triage

```powershell
volatility.exe -f Lab1\MemoryDump_Lab1.raw imageinfo
```

![imageinfo Lab 1](images/lab1_imageinfo.png)

**Τι βλέπουμε:** Windows 7 **64-bit** (`Win7SP1x64`), λήψη στις **2019-12-11 14:38:00 UTC**.

```powershell
volatility.exe -f Lab1\MemoryDump_Lab1.raw --profile=Win7SP1x64 pstree
```

![pstree Lab 1](images/lab1_pstree.png)

**Τι βλέπουμε:** Υπάρχουν **δύο** `explorer.exe`, δηλαδή **δύο συνδεδεμένοι χρήστες** (διαφορετικά sessions). Από το `envars` (μεταβλητή `USERNAME`) βλέπουμε ότι το `explorer.exe` 604 ανήκει στον **SmartNet** και το 2504 στην **Alissa Simpson**.

* Κάτω από τον SmartNet: `cmd.exe` (το μαύρο παράθυρο), `mspaint.exe` (η ζωγραφιά) και το `DumpIt.exe`.
* Κάτω από την Alissa: `WinRAR.exe`, ένα πρόγραμμα συμπίεσης αρχείων.

Η «αδελφή» είναι πιθανότατα η Alissa, και τα «σημαντικά αρχεία» της σχετίζονται με το WinRAR.

```powershell
volatility.exe -f Lab1\MemoryDump_Lab1.raw --profile=Win7SP1x64 cmdscan
volatility.exe -f Lab1\MemoryDump_Lab1.raw --profile=Win7SP1x64 consoles
```

![cmdscan Lab 1](images/lab1_cmdscan.png)

**Τι βλέπουμε:** Στο cmd πληκτρολογήθηκε μόνο `St4G3$1` («Stage 1»). Δεν είναι εντολή των Windows, άρα κάποιο πρόγραμμα ή batch με αυτό το όνομα.

![consoles Lab 1](images/lab1_consoles.png)

**Τι βλέπουμε:** Η εκτέλεση τύπωσε `ZmxhZ3t0aDFzXzFzX3RoM18xc3Rfc3Q0ZzMhIX0=` και *Press any key to continue*. Το αλφάβητο `A-Z a-z 0-9 + /` και το `=` στο τέλος είναι το αποτύπωμα του **Base64**.

Το `clipboard` έδωσε ένα επιπλέον στοιχείο:

```powershell
volatility.exe -f Lab1\MemoryDump_Lab1.raw --profile=Win7SP1x64 clipboard
```

![clipboard Lab 1](images/lab1_clipboard.png)

**Τι βλέπουμε:** Στο πρόχειρο του session 1 (SmartNet) υπάρχει κείμενο `St4G3$1`. Η εντολή είχε αντιγραφεί και επικολληθεί στο cmd. Είναι μια δεύτερη, ανεξάρτητη πηγή που επιβεβαιώνει το εύρημα του `cmdscan`.

> 💡 **Συμβουλή: ψευδώς θετικά του malfind.** Τρέξαμε και το `malfind` (ψάχνει περιοχές μνήμης με δικαίωμα εκτέλεσης που δεν αντιστοιχούν σε αρχείο, ένδειξη injected κώδικα). Έβγαλε αποτελέσματα στα `explorer.exe`, `svchost.exe` και `mspaint.exe`, αλλά όλες οι περιοχές ήταν σχεδόν μηδενικές, χωρίς κεφαλίδα `MZ` και χωρίς λογικό κώδικα. Τέτοια αποτελέσματα είναι **συνηθισμένα ψευδώς θετικά** στα Windows 7 και τα απορρίψαμε.

## Φάση 2: Υποθέσεις

1. Το Base64 της κονσόλας είναι το πρώτο flag.
2. Η ζωγραφιά βρίσκεται μέσα στη μνήμη του `mspaint.exe` (PID 2424), αφού ο καμβάς δεν είχε αποθηκευτεί.
3. Τα σημαντικά αρχεία της Alissa είναι το αρχείο που είχε ανοιχτό το WinRAR.

## Φάση 3: Επιβεβαίωση

### Flag 1: Base64

```powershell
[Text.Encoding]::ASCII.GetString([Convert]::FromBase64String('ZmxhZ3t0aDFzXzFzX3RoM18xc3Rfc3Q0ZzMhIX0='))
```

![base64 Lab 1](images/lab1_b64.png)

> 💡 **Συμβουλή:** Το `ZmxhZ3` είναι πάντα το Base64 του `flag{`. Αξίζει να το θυμάστε: σε επόμενα Labs θα το αναγνωρίζετε με μια ματιά.

> 🚩 **Flag 1:** `flag{th1s_1s_th3_1st_st4g3!!}`

### Flag 2: Ο καμβάς του Paint

> 📚 **Έννοια: εικόνες μέσα στη μνήμη.** Το Paint κρατά τον καμβά ως **ασυμπίεστο bitmap**: 4 bytes ανά pixel (μπλε, πράσινο, κόκκινο, alpha, δηλαδή **BGRA**), γραμμή μετά από γραμμή. Αν εξαγάγουμε τη μνήμη της διεργασίας και τη διαβάσουμε ως εικόνα με το **σωστό πλάτος**, η ζωγραφιά εμφανίζεται. Με λάθος πλάτος βγαίνει λοξή.

```powershell
New-Item -ItemType Directory Lab1\extracted
volatility.exe -f Lab1\MemoryDump_Lab1.raw --profile=Win7SP1x64 memdump -p 2424 -D Lab1\extracted
```

![memdump Lab 1](images/lab1_memdump.png)

**Τι βλέπουμε:** Το `2424.dmp` είναι περίπου 254 MB: όλες οι σελίδες μνήμης της διεργασίας που υπήρχαν στη RAM, η μία μετά την άλλη. Πού μέσα σε 254 MB είναι ο καμβάς;

Σκεφτήκαμε ως εξής: ένας λευκός καμβάς είναι γεμάτος pixels `FF FF FF`. Σαρώσαμε το αρχείο ανά 256 KB μετρώντας το ποσοστό των bytes `0xFF`. Περιοχές με 100% είναι εντελώς λευκές (άδειες), ενώ περιοχές με **90 έως 99%** είναι «λευκές με λίγο μελάνι». Η πρώτη τέτοια περιοχή ξεκινούσε στο offset `0x5c0000`. Για το πλάτος, το `find_width.py` συγκρίνει κάθε pixel με αυτό που βρίσκεται W θέσεις μετά: στο σωστό πλάτος, τα σημεία της γραμμής ταιριάζουν με αυτά της από κάτω.

```powershell
python ..\scripts\find_width.py Lab1\extracted\2424.dmp 0x5c0000
```

![find width Lab 1](images/lab1_findwidth.png)

**Τι βλέπουμε:** Ισχυρότερο πλάτος τα **615 pixels** (τα 1230 είναι απλώς το διπλάσιο). Αποδίδουμε 1100 γραμμές με αυτό το πλάτος:

```powershell
python ..\scripts\render_raw.py Lab1\extracted\2424.dmp 0x5c0000 615 1100 Lab1\extracted\paint_raw.png
```

![Ωμή απόδοση του καμβά](images/lab1_paint_raw.png)

**Τι βλέπουμε:** Δύο αντίγραφα του καμβά με ευανάγνωστη γραφή, αλλά **ανάποδα**. Ανάμεσά τους είναι άλλα δεδομένα της διεργασίας που δεν είναι εικόνα. Η αναστροφή συμβαίνει επειδή τα **DIB bitmaps** των Windows αποθηκεύονται από την κάτω γραμμή προς την πάνω (bottom-up). Αποδίδουμε μόνο τον δεύτερο καμβά, που ξεκινά στη γραμμή 335 (offset `0x5c0000 + 335 × 615 × 4 = 0x689324`), και τον αναστρέφουμε:

```powershell
python ..\scripts\render_raw.py Lab1\extracted\2424.dmp 0x689324 615 395 Lab1\extracted\paint_flag.png flip
```

![Η ζωγραφιά μετά την αναστροφή](images/lab1_paint_flag.png)

> 🚩 **Flag 2:** `flag{G00d_BoY_good_girL}`

> 💡 **Συμβουλή:** Το ίδιο γίνεται και γραφικά με το **GIMP**: μετονομάστε το `2424.dmp` σε `2424.data`, *File > Open*, τύπος *Raw image data*, *RGB Alpha*, πλάτος 615, και μετακινήστε το *Offset* μέχρι να δείτε τη γραφή. Μετά *Image > Flip Vertically*.

### Flag 3: Τα αρχεία της Alissa

```powershell
volatility.exe -f Lab1\MemoryDump_Lab1.raw --profile=Win7SP1x64 cmdline
```

![cmdline Lab 1](images/lab1_cmdline.png)

**Τι βλέπουμε:** Το WinRAR άνοιξε το `C:\Users\Alissa Simpson\Documents\Important.rar`. Το αρχείο δεν είναι στο dump ως «αρχείο», αλλά μπορεί να υπάρχει στην **cache** των Windows.

> 📚 **Έννοια: filescan και dumpfiles.** Όταν ανοίγει ένα αρχείο, ο πυρήνας δημιουργεί μια δομή `_FILE_OBJECT`. Το `filescan` τις βρίσκει σαρώνοντας τη μνήμη και τυπώνει τη **φυσική διεύθυνση** της καθεμιάς. Δίνοντας αυτή τη διεύθυνση στο `dumpfiles -Q`, εξάγουμε ό,τι από το περιεχόμενο του αρχείου είχε φορτωθεί στη cache.

```powershell
volatility.exe -f Lab1\MemoryDump_Lab1.raw --profile=Win7SP1x64 filescan > Lab1\filescan.txt
Select-String -Path Lab1\filescan.txt -Pattern 'Important'
```

![filescan Lab 1](images/lab1_filescan.png)

```powershell
volatility.exe -f Lab1\MemoryDump_Lab1.raw --profile=Win7SP1x64 dumpfiles -Q 0x3fa3ebc0 -D Lab1\extracted
Rename-Item Lab1\extracted\file.None.0xfffffa8001034450.dat Important.rar
& 'C:\Program Files\7-Zip\7z.exe' l -slt Lab1\extracted\Important.rar
```

![dumpfiles Lab 1](images/lab1_dumpfiles.png)

![rar list Lab 1](images/lab1_rarlist.png)

**Τι βλέπουμε (απόσπασμα):** Το RAR περιέχει το `flag3.png`, κρυπτογραφημένο με AES (`Encrypted = +`), και έχει **σχόλιο**: *Password is NTLM hash (in uppercase) of Alissa's account passwd.* Το hash το έχουμε ήδη τρόπο να το βρούμε:

```powershell
volatility.exe -f Lab1\MemoryDump_Lab1.raw --profile=Win7SP1x64 hashdump
```

![hashdump Lab 1](images/lab1_hashdump.png)

```powershell
& 'C:\Program Files\7-Zip\7z.exe' x -pF4FF64C8BAAC57D22F22EDC681055BA6 -oLab1\extracted\rar Lab1\extracted\Important.rar
```

![rar extract Lab 1](images/lab1_rarextract.png)

**Τι βλέπουμε:** *Everything is Ok*. Η προειδοποίηση οφείλεται στα μηδενικά που προσθέτει το `dumpfiles` στο τέλος (εξάγει ολόκληρες σελίδες των 4096 bytes).

![flag3 Lab 1](images/lab1_flag3.png)

> 🚩 **Flag 3:** `flag{w3ll_3rd_stage_was_easy}`

## Χρονολόγιο

| Ώρα (UTC) | Γεγονός | Πηγή |
|-----------|---------|------|
| 14:32:25 | Σύνδεση SmartNet (session 1) | pslist |
| 14:34:54 | Άνοιγμα `cmd.exe`, εκτέλεση `St4G3$1` | pslist, cmdscan, clipboard |
| 14:35:14 | Άνοιγμα Paint | pslist |
| 14:37:14 | Σύνδεση Alissa Simpson (session 2) | pslist, envars |
| 14:37:23 | Η Alissa ανοίγει το `Important.rar` | cmdline |
| 14:37:54 | Εκκίνηση `DumpIt.exe` από τον SmartNet | pslist |
| 14:38:00 | Λήψη του dump | imageinfo |

> ❓ **Ερώτηση 1.1:** Γιατί η εικόνα του Paint βγήκε ανάποδα; Τι θα βλέπατε με πλάτος 614 αντί για 615;
>
> ❓ **Ερώτηση 1.2:** Το `Important.rar` δεν υπάρχει στο dump ως αρχείο. Από πού ακριβώς το ανέκτησε το `dumpfiles`;

---

# Lab 2: A New World

> **Σενάριο:** *One of the clients of our company, lost the access to his system due to an unknown error. He is supposedly a very popular "environmental" activist. As a part of the investigation, he told us that his go to applications are browsers, his password managers etc. We hope that you can dig into this memory dump and find his important stuff and give it back to us.* (3 flags)

Ο πελάτης μάς λέει ότι χρησιμοποιεί **browsers** και **password managers** και ξαναεμφανίζεται η λέξη *"environmental"*.

> 🎯 **Εργασία 2.1:** Ελέγξτε τις μεταβλητές περιβάλλοντος.
>
> 🎯 **Εργασία 2.2:** Βρείτε τον password manager, τη βάση του και τρόπο να την ανοίξετε.
>
> 🎯 **Εργασία 2.3:** Ελέγξτε το ιστορικό του browser.

## Φάση 1: Triage

```powershell
volatility.exe -f Lab2\MemoryDump_Lab2.raw --profile=Win7SP1x64 pslist
```

![pslist Lab 2](images/lab2_pslist.png)

**Τι βλέπουμε:** `chrome.exe` (browser, με πολλές διεργασίες γιατί ο Chrome τρέχει κάθε καρτέλα χωριστά), `KeePass.exe` (password manager), `notepad.exe` και `cmd.exe`. Δύο `explorer.exe` ξανά: με το `envars` βρήκαμε ότι το 1064 είναι της **Alissa Simpson** και το 2664 του **SmartNet**. Ο Chrome και το cmd ανήκουν στον SmartNet, ενώ το KeePass και το Notepad στην Alissa.

Ξεκινάμε από το cmd, που στο Lab 1 είχε ενδιαφέρον:

```powershell
volatility.exe -f Lab2\MemoryDump_Lab2.raw --profile=Win7SP1x64 consoles
```

![consoles Lab 2](images/lab2_consoles.png)

**Τι βλέπουμε:** Ένα **δόλωμα**. Κάποιος έγραψε `Nothing here kids :)` και το cmd απάντησε ότι δεν είναι εντολή. Το σημειώνουμε ως αδιέξοδο και προχωράμε.

```powershell
volatility.exe -f Lab2\MemoryDump_Lab2.raw --profile=Win7SP1x64 cmdline
```

![cmdline Lab 2](images/lab2_cmdline_np.png)

**Τι βλέπουμε:** Το KeePass άνοιξε τη βάση `C:\Users\SmartNet\Secrets\Hidden.kdbx`. Ενδιαφέρον: και το **Notepad** άνοιξε το **ίδιο** αρχείο. Η Alissa προσπάθησε να δει τη βάση ως κείμενο. Μια βάση KeePass είναι κρυπτογραφημένη, οπότε το Notepad θα έδειχνε μόνο «σκουπίδια».

```powershell
volatility.exe -f Lab2\MemoryDump_Lab2.raw --profile=Win7SP1x64 envars > Lab2\envars.txt
python ..\scripts\rare_envars.py Lab2\envars.txt
```

![rare envars Lab 2](images/lab2_rare.png)

**Τι βλέπουμε:** Η `CHROME_CRASHPAD_PIPE_NAME` είναι φυσιολογική για τον Chrome. Η `NEW_TMP` όμως, που υπάρχει σε **50 διεργασίες**, έχει τιμή `C:\Windows\ZmxhZ3t...`. Το `ZmxhZ3` το αναγνωρίζουμε πια: Base64 του `flag{`.

```powershell
volatility.exe -f Lab2\MemoryDump_Lab2.raw --profile=Win7SP1x64 netscan
```

![netscan Lab 2](images/lab2_netscan.png)

**Τι βλέπουμε:** Ο Chrome είχε σύνδεση HTTPS (θύρα 443) προς `172.217.166.110`, μια διεύθυνση της Google. Οι συνδέσεις στο `127.0.0.1:2869` είναι τοπική υπηρεσία των Windows Media Player. Τίποτα ύποπτο στο δίκτυο, αλλά επιβεβαιώνει ότι ο Chrome ήταν ενεργός στο internet.

## Φάση 2: Υποθέσεις

1. Η `NEW_TMP` περιέχει το πρώτο flag σε Base64.
2. Η βάση `Hidden.kdbx` κρύβει το δεύτερο flag. Χρειαζόμαστε τον κύριο κωδικό της.
3. Το ιστορικό του Chrome ίσως οδηγεί στο τρίτο.

## Φάση 3: Επιβεβαίωση

### Flag 1: NEW_TMP

![base64 Lab 2](images/lab2_b64.png)

> 🚩 **Flag 1:** `flag{w3lc0m3_T0_$T4g3_!_Of_L4B_2}`

### Flag 2: Η βάση KeePass

Ψάχνουμε στο `filescan` τη βάση, ό,τι σχετίζεται με κωδικούς και το ιστορικό του Chrome:

```powershell
volatility.exe -f Lab2\MemoryDump_Lab2.raw --profile=Win7SP1x64 filescan > Lab2\filescan.txt
Select-String -Path Lab2\filescan.txt -Pattern 'Hidden.kdbx|Password|Default\\History$'
```

![filescan Lab 2](images/lab2_filescan.png)

**Τι βλέπουμε:** Εκτός από τη βάση και το ιστορικό, η αναζήτηση για «Password» βρήκε μια **εικόνα** `Password.png` στις Εικόνες της Alissa. Εξάγουμε και τα τρία:

```powershell
New-Item -ItemType Directory Lab2\extracted
volatility.exe -f Lab2\MemoryDump_Lab2.raw --profile=Win7SP1x64 dumpfiles -Q 0x3fb112a0 -D Lab2\extracted
volatility.exe -f Lab2\MemoryDump_Lab2.raw --profile=Win7SP1x64 dumpfiles -Q 0x3fce1c70 -D Lab2\extracted
volatility.exe -f Lab2\MemoryDump_Lab2.raw --profile=Win7SP1x64 dumpfiles -Q 0x3fcfb1d0 -D Lab2\extracted
```

![dumpfiles Lab 2](images/lab2_dumpfiles.png)

Τα αρχεία βγαίνουν με ονόματα `file.None.<διεύθυνση>.dat`. Τα αναγνωρίζουμε από τα **magic bytes** της αρχής τους (`Format-Hex αρχείο | Select -First 1`): `89 50 4E 47` για PNG, `03 D9 A2 9A` για KeePass, `SQLite format 3` για SQLite. Τα μετονομάζουμε σε `Password.png`, `Hidden.kdbx` και `History.sqlite`.

![Password.png](images/lab2_password.png)

Η εικόνα λέει «το flag δεν είναι εδώ». Κοιτώντας όμως ολόκληρη την εικόνα σε πλήρη ανάλυση, κάτω δεξιά υπάρχει μικρό κείμενο:

![Password.png λεπτομέρεια](images/lab2_password_crop.png)

**Τι βλέπουμε:** *Psst!! password is P4SSw0rd_123*. Δοκιμάζουμε αυτόν τον κωδικό στη βάση:

```powershell
python ..\scripts\kdbx_dump.py Lab2\extracted\Hidden.kdbx P4SSw0rd_123
```

![KeePass Lab 2](images/lab2_kdbx.png)

**Τι βλέπουμε:** Ο κωδικός ήταν σωστός. Οι τέσσερις εγγραφές της ομάδας *General* είναι δολώματα («nothing here bro»). Η πραγματική εγγραφή είναι στον **Κάδο Ανακύκλωσης** της βάσης (*Recycle Bin*, εγγραφή *Sabka Baap*): η «διαγραμμένη» εγγραφή υπάρχει ακόμη μέσα στο αρχείο.

> ⚠️ **Προσοχή:** Το αρχείο από το `dumpfiles` είναι 4096 bytes, ενώ η πραγματική βάση είναι 3422 bytes. Τα μηδενικά στο τέλος έκαναν τη βιβλιοθήκη `pykeepass` να αποτύχει στην αρχή (σφάλμα «Data must be padded to 16 byte boundary»). Το `kdbx_dump.py` αφαιρεί τα μηδενικά και βρίσκει το σωστό μέγεθος. Με το γραφικό KeePass ή το KeePassXC ανοίξτε την περικομμένη βάση.

> 🚩 **Flag 2:** `flag{w0w_th1s_1s_Th3_SeC0nD_ST4g3_!!}`

### Flag 3: Το ιστορικό του Chrome

> 📚 **Έννοια: artifacts των browsers.** Ο Chrome αποθηκεύει το ιστορικό στη βάση **SQLite** `History` (πίνακες `urls`, `visits`) με χρόνο σε μικροδευτερόλεπτα από 1/1/1601. Το Volatility 2 δεν έχει ενσωματωμένο plugin για τον Chrome, οπότε εξάγουμε τη βάση και τη διαβάζουμε με Python ή με το *DB Browser for SQLite*.

```powershell
python ..\scripts\chrome_history.py Lab2\extracted\History.sqlite | Select-Object -Last 6
```

![history Lab 2](images/lab2_history.png)

**Τι βλέπουμε:** Από τις 34 διευθύνσεις του ιστορικού, οι περισσότερες είναι ειδησεογραφικά sites και blogs. Μία ξεχωρίζει: ένας **φάκελος MEGA** (`#F!` = folder) στις 10:21:39, περίπου 17 λεπτά πριν από το dump (σε προηγούμενη χρήση του Chrome, αφού ο τρέχων Chrome ξεκίνησε στις 10:36:45). Τον κατεβάζουμε:

```powershell
python ..\scripts\megadl.py "https://mega.nz/#F!TrgSQQTS!H0ZrUzF0B-ZKNM3y9E76lg" Lab2\extracted
```

![megadl Lab 2](images/lab2_megadl.png)

Το `Important.zip` είναι κρυπτογραφημένο και το σχόλιό του λέει: *Password is SHA1(stage-3-FLAG) from Lab-1. Password is in lowercase.* Το Lab 2 συνδέεται με το Lab 1:

```powershell
$f='flag{w3ll_3rd_stage_was_easy}'
(Get-FileHash -Algorithm SHA1 -InputStream ([IO.MemoryStream]::new([Text.Encoding]::ASCII.GetBytes($f)))).Hash.ToLower()
& 'C:\Program Files\7-Zip\7z.exe' x -p6045dd90029719a039fd2d2ebcca718439dd100a -oLab2\extracted\zip Lab2\extracted\Important.zip
```

![sha1 Lab 2](images/lab2_sha1.png)

![zip Lab 2](images/lab2_zip.png)

![Important.png](images/lab2_important.png)

> 🚩 **Flag 3:** `flag{oK_So_Now_St4g3_3_is_DoNE!!}`

> ⚠️ **Προσοχή:** Σε πραγματική έρευνα, η λήψη αρχείων από συνδέσμους που βρέθηκαν στο ιστορικό ενός ύποπτου θέλει προσοχή: μπορεί να ειδοποιήσει τον κάτοχο, να αλλοιώσει αποδεικτικά ή να περιέχει malware. Γίνεται σε απομονωμένο περιβάλλον και με νομική κάλυψη.

## Χρονολόγιο

| Ώρα (UTC) | Γεγονός | Πηγή |
|-----------|---------|------|
| 10:21:39 | Επίσκεψη στον φάκελο MEGA | Chrome History |
| 10:36:05 | Σύνδεση Alissa Simpson | pslist, envars |
| 10:36:29 έως 10:36:45 | Σύνδεση SmartNet, cmd («Nothing here kids»), Chrome | pslist, consoles |
| 10:37:56 | Η Alissa ανοίγει το `Hidden.kdbx` με KeePass | cmdline |
| 10:38:20 | Η Alissa ανοίγει το ίδιο αρχείο με Notepad | cmdline |
| 10:38:46 | Λήψη του dump | imageinfo |

> ❓ **Ερώτηση 2.1:** Ποιο λάθος ασφάλειας της Alissa εκμεταλλευτήκαμε για να ανοίξουμε το KeePass; Τι άλλο θα ψάχνατε στη μνήμη του `KeePass.exe`;

---

# Lab 3: The Evil's Den

> **Σενάριο:** *A malicious script encrypted a very secret piece of information I had on my system. Can you recover the information for me please?* (1 flag σε 2 μέρη, χρειάζεται το πρώτο μισό για το δεύτερο, μορφή `inctf{...}`, απαιτείται το εργαλείο **steghide**)

Ένα κακόβουλο script «κρυπτογράφησε» μια πληροφορία. Η αναφορά στο **steghide** (εργαλείο στεγανογραφίας) δείχνει ότι κάτι θα κρύβεται σε εικόνα.

> 🎯 **Εργασία 3.1:** Βρείτε το script, πότε εκτελέστηκε και ποιο αρχείο παρήγαγε.
>
> 🎯 **Εργασία 3.2:** Αντιστρέψτε τη «κρυπτογράφηση».
>
> 🎯 **Εργασία 3.3:** Βρείτε την εικόνα και χρησιμοποιήστε το steghide.

## Φάση 1: Triage

```powershell
volatility.exe -f Lab3\MemoryDump_Lab3.raw imageinfo
```

![imageinfo Lab 3](images/lab3_imageinfo.png)

**Τι βλέπουμε:** Αυτή τη φορά **32-bit** σύστημα (`x86`). Χρησιμοποιούμε το πρώτο προτεινόμενο profile, `Win7SP1x86_23418`.

> ⚠️ **Προσοχή:** Μην αντιγράφετε το profile από το προηγούμενο Lab. Με λάθος profile το Volatility μπορεί να μη βγάλει τίποτα ή να βγάλει λάθος αποτελέσματα χωρίς προειδοποίηση.

```powershell
volatility.exe -f Lab3\MemoryDump_Lab3.raw --profile=Win7SP1x86_23418 cmdline
```

![cmdline Lab 3](images/lab3_cmdline.png)

**Τι βλέπουμε:** Δύο Notepad: το ένα έχει ανοιχτό το `evilscript.py` και το άλλο το `vip.txt`. Στο `pslist` δεν υπάρχει όμως κανένα `python.exe`. Το script εκτελέστηκε; Αν ναι, η διεργασία έχει **τερματίσει**.

> 📚 **Έννοια: pslist έναντι psscan.** Το `pslist` ακολουθεί τη λίστα των **ενεργών** διεργασιών του πυρήνα. Όταν μια διεργασία τερματίζει, αφαιρείται από τη λίστα, αλλά η δομή `EPROCESS` μένει στη μνήμη μέχρι να γραφτεί κάτι άλλο από πάνω. Το `psscan` σαρώνει **όλη** τη μνήμη για τέτοιες δομές και βρίσκει και τις τερματισμένες (με στήλη *Time exited*).

```powershell
volatility.exe -f Lab3\MemoryDump_Lab3.raw --profile=Win7SP1x86_23418 psscan
```

![psscan Lab 3](images/lab3_psscan.png)

**Τι βλέπουμε:** Το `psscan` βρήκε τρεις διεργασίες που **δεν** υπάρχουν στο `pslist`:

* `cmd.exe` (PID 1644), ανοιχτό από 09:46:02 έως 09:47:45.
* Δύο `python.exe` (PID 2284 στις 09:47:01 και PID 3632 στις 09:47:42), **παιδιά του cmd.exe 1644**, που τερμάτισαν στο ίδιο δευτερόλεπτο (σύντομα scripts).

Λίγα δευτερόλεπτα μετά (09:47:49 και 09:47:50) ανοίγουν τα δύο Notepad. Έχουμε λοιπόν την ακολουθία: cmd, δύο εκτελέσεις Python, κλείσιμο του cmd, άνοιγμα του script και του αποτελέσματος.

Μπορούμε να δούμε με ποια ορίσματα έτρεξε η Python;

```powershell
volatility.exe -f Lab3\MemoryDump_Lab3.raw --profile=Win7SP1x86_23418 cmdscan
```

![cmdscan Lab 3](images/lab3_cmdscan.png)

**Τι βλέπουμε:** Αδιέξοδο. Βρέθηκε μόνο το ιστορικό του `conhost` του DumpIt. Τα υπόλοιπα «αποτελέσματα» (`Cmd #1`, `Cmd #12` με `????...`) είναι σκουπίδια: το `cmdscan` σαρώνει τη μνήμη για δομές που **μοιάζουν** με ιστορικό και μερικές φορές πέφτει σε τυχαία δεδομένα. Το ιστορικό του cmd 1644 χάθηκε όταν έκλεισε. Ψάξαμε επίσης τη μνήμη για υπολείμματα της γραμμής εντολών `python ... evilscript` και για το κείμενο `inctf{`, χωρίς αποτέλεσμα. Το αρχικό μυστικό **δεν** σώζεται.

```powershell
volatility.exe -f Lab3\MemoryDump_Lab3.raw --profile=Win7SP1x86_23418 iehistory
```

![iehistory Lab 3](images/lab3_iehistory.png)

**Τι βλέπουμε:** Το ιστορικό του Explorer επιβεβαιώνει ότι ο χρήστης `hello` άνοιξε τα `evilscript.py`, `evilscript.py.py` και `vip.txt` από την Επιφάνεια Εργασίας.

## Φάση 2: Υποθέσεις

1. Το `evilscript.py` είναι το «κακόβουλο script» και το `vip.txt` το κρυπτογραφημένο αποτέλεσμα. Αν διαβάσουμε τον κώδικα, θα καταλάβουμε πώς να το αντιστρέψουμε.
2. Η αναφορά στο steghide σημαίνει ότι το δεύτερο μισό κρύβεται σε μια εικόνα JPEG, με κωδικό το πρώτο μισό.

## Φάση 3: Επιβεβαίωση

```powershell
volatility.exe -f Lab3\MemoryDump_Lab3.raw --profile=Win7SP1x86_23418 filescan > Lab3\filescan.txt
Select-String -Path Lab3\filescan.txt -Pattern 'Desktop\\(evilscript|vip|suspision)'
```

![filescan Lab 3](images/lab3_filescan.png)

**Τι βλέπουμε:** Ψάχνοντας στην Επιφάνεια Εργασίας του `hello` βρήκαμε τα δύο αρχεία και μια εικόνα JPEG με εύγλωττο όνομα, `suspision1.jpeg`. Το script εμφανίζεται ως `evilscript.py.py`: τα Windows έκρυβαν την επέκταση και ο χρήστης πρόσθεσε δεύτερη. Εξάγουμε και τα τρία:

```powershell
volatility.exe -f Lab3\MemoryDump_Lab3.raw --profile=Win7SP1x86_23418 dumpfiles -Q 0x3de1b5f0,0x3e727e50,0x04f34148 -D Lab3\extracted
```

![dumpfiles Lab 3](images/lab3_dumpfiles.png)

### Ανάλυση του script

![evilscript Lab 3](images/lab3_evil.png)

**Τι βλέπουμε:** Το script παίρνει κείμενο από τη γραμμή εντολών (`sys.argv[1]`), κάνει **XOR κάθε χαρακτήρα με 3**, το κωδικοποιεί σε **Base64** και το γράφει στο `vip.txt`. Αυτό εξηγεί και τις δύο εκτελέσεις της Python που είδαμε στο `psscan`. Δεν είναι πραγματική κρυπτογράφηση: δεν υπάρχει μυστικό κλειδί, οπότε αντιστρέφεται αμέσως με την αντίστροφη σειρά (Base64 decode και μετά XOR 3).

![vip.txt](images/lab3_vip.png)

> 🚩 **Πρώτο μισό:** `inctf{0n3_h4lf`

### Στεγανογραφία

> 📚 **Έννοια: στεγανογραφία.** Η στεγανογραφία **κρύβει την ύπαρξη** ενός μηνύματος, ενώ η κρυπτογραφία κρύβει το **περιεχόμενο**. Το steghide κρύβει δεδομένα στους συντελεστές DCT ενός JPEG, κρυπτογραφημένα με κωδικό. Η εικόνα φαίνεται απολύτως κανονική.

![suspision1.jpeg](images/lab3_suspision1.png)

```powershell
cd Lab3\extracted
Rename-Item file.None.0x843fcf38.dat suspision1.jpeg
& ..\..\..\tools\steghide\steghide.exe extract -sf suspision1.jpeg -p "inctf{0n3_h4lf"
$env:CYGWIN = "noglob"
& ..\..\..\tools\steghide\steghide.exe extract -sf suspision1.jpeg -p "inctf{0n3_h4lf"
Get-Content "secret text"
```

![steghide Lab 3](images/lab3_steghide.png)

**Τι βλέπουμε:** Η πρώτη προσπάθεια αποτυγχάνει με *could not extract any data with that passphrase*, παρότι ο κωδικός είναι σωστός. Μετά τη ρύθμιση `CYGWIN=noglob` η εξαγωγή πετυχαίνει και γράφει το αρχείο `secret text`.

> ⚠️ **Προσοχή (πρόβλημα που συναντήσαμε στην πράξη):** Στις πρώτες μας δοκιμές το steghide είτε απαντούσε «λάθος κωδικός» είτε κατέρρεε με `STATUS_ACCESS_VIOLATION`. Για να βρούμε την αιτία κάναμε δύο ελέγχους: κρύψαμε και ανακτήσαμε ένα δικό μας αρχείο με κωδικό `abc` (δούλεψε, άρα το εργαλείο λειτουργεί) και με κωδικό που περιέχει `{` (δούλεψε κι αυτό, γιατί η ίδια αλλοίωση συνέβαινε και στην απόκρυψη και στην ανάκτηση). Η αιτία: το steghide για Windows είναι χτισμένο με **Cygwin**, που επεξεργάζεται μόνο του τη γραμμή εντολών (**globbing**) και ερμηνεύει τα άγκιστρα `{ }`. Η μεταβλητή `CYGWIN=noglob` το απενεργοποιεί.

> 🚩 **Δεύτερο μισό:** `_1s_n0t_3n0ugh}`
>
> 🚩 **Flag Lab 3:** `inctf{0n3_h4lf_1s_n0t_3n0ugh}`

## Χρονολόγιο

| Ώρα (UTC) | Γεγονός | Πηγή |
|-----------|---------|------|
| 09:28:36 | Σύνδεση χρήστη `hello` | psscan |
| 09:45:43 | Εκκίνηση `DumpIt.exe` (περιμένει επιβεβαίωση y/n) | psscan, consoles |
| 09:46:02 | Άνοιγμα `cmd.exe` (PID 1644) | psscan |
| 09:47:01, 09:47:42 | Δύο εκτελέσεις `python.exe` από το cmd | psscan |
| 09:47:45 | Κλείσιμο του cmd | psscan |
| 09:47:49, 09:47:50 | Άνοιγμα `evilscript.py` και `vip.txt` στο Notepad | psscan, cmdline |
| 09:47:54 | Λήψη του dump (μετά την επιβεβαίωση y στο DumpIt) | imageinfo, consoles |

> ❓ **Ερώτηση 3.1:** Ποια είναι η διαφορά κωδικοποίησης, κρυπτογράφησης και στεγανογραφίας; Σε ποια κατηγορία ανήκει το `evilscript.py`;
>
> ❓ **Ερώτηση 3.2:** Χωρίς το `psscan`, θα ξέραμε ότι το script εκτελέστηκε δύο φορές; Ποια άλλη πηγή θα το επιβεβαίωνε (π.χ. Prefetch);

---

# Lab 4: Obsession

> **Σενάριο:** *My system was recently compromised. The Hacker stole a lot of information but he also deleted a very important file of mine. I have no idea on how to recover it. The only evidence we have, at this point of time is this memory dump. Please help me.* (1 flag, μορφή `inctf{...}`)

Ο πελάτης έχασε ένα **διαγραμμένο** αρχείο. Τα διαγραμμένα αρχεία συνήθως δεν έχουν ανοιχτό `FILE_OBJECT`, οπότε το `filescan` δεν αρκεί.

> 🎯 **Εργασία 4.1:** Βρείτε ποιοι χρήστες ήταν συνδεδεμένοι και ποιος είναι ο «πελάτης».
>
> 🎯 **Εργασία 4.2:** Βρείτε ποια αρχεία είχε στην Επιφάνεια Εργασίας του και ποια είναι δολώματα.
>
> 🎯 **Εργασία 4.3:** Ανακτήστε το περιεχόμενο του διαγραμμένου αρχείου.

## Φάση 1: Triage

```powershell
volatility.exe -f Lab4\MemoryDump_Lab4.raw --profile=Win7SP1x64 pslist
```

![pslist Lab 4](images/lab4_pslist.png)

**Τι βλέπουμε:** Ελάχιστες εφαρμογές χρήστη: δύο `explorer.exe`, το `DumpIt.exe` και οι **Sticky Notes** (`StikyNot.exe`). Τα `cmdscan`, `consoles`, `clipboard`, `iehistory` και `netscan` δεν έδωσαν τίποτα χρήσιμο. Ποιοι είναι οι δύο χρήστες;

```powershell
volatility.exe -f Lab4\MemoryDump_Lab4.raw --profile=Win7SP1x64 hashdump
volatility.exe -f Lab4\MemoryDump_Lab4.raw --profile=Win7SP1x64 envars -p 1944,3012,2432,2624
```

![hashdump Lab 4](images/lab4_hashdump.png)

![users Lab 4](images/lab4_users.png)

**Τι βλέπουμε:** Υπάρχουν δύο λογαριασμοί, ο **eminem** και ο **SlimShady**. Ο eminem (explorer 1944) πήρε το dump με το DumpIt. Ο **SlimShady** (explorer 3012) είναι ο δεύτερος συνδεδεμένος χρήστης και αυτός έτρεχε τις Sticky Notes.

```powershell
volatility.exe -f Lab4\MemoryDump_Lab4.raw --profile=Win7SP1x64 psscan
```

![psscan Lab 4](images/lab4_psscan.png)

**Τι βλέπουμε:** Το `psscan` βρήκε τερματισμένα `LogonUI.exe` και `csrss.exe` από 07:29:51 έως 07:29:59. Είναι τα ίχνη της **οθόνης σύνδεσης**: το σύστημα πέρασε από οθόνη σύνδεσης (π.χ. «Εναλλαγή χρήστη») λίγο πριν από το dump.

> 💡 **Συμβουλή:** Το DumpIt ξεκίνησε στις 07:29:25, πριν συνδεθεί ο SlimShady (07:29:36), αλλά το dump ολοκληρώθηκε στις 07:30:00. Το DumpIt περιμένει επιβεβαίωση `y/n` πριν ξεκινήσει, οπότε η μνήμη αποτυπώνεται μετά την επιβεβαίωση.

## Φάση 2: Υποθέσεις

1. Ο «πελάτης» είναι ο **SlimShady**, ο χρήστης που δούλευε (Sticky Notes), και το διαγραμμένο αρχείο ήταν δικό του.
2. Αν το αρχείο ήταν μικρό, το περιεχόμενό του μπορεί να βρίσκεται μέσα στο **MFT**.

## Φάση 3: Επιβεβαίωση

> 📚 **Έννοια: MFT και resident αρχεία.** Στο NTFS κάθε αρχείο έχει μια εγγραφή 1024 bytes στον **Master File Table**. Η εγγραφή περιέχει attributes: `$STANDARD_INFORMATION` (χρονοσφραγίδες), `$FILE_NAME` (όνομα) και `$DATA` (περιεχόμενο). Όταν ένα αρχείο είναι **μικρό** (περίπου κάτω από 700 bytes), το περιεχόμενο αποθηκεύεται **μέσα στην ίδια την εγγραφή** (*resident*). Όταν διαγράφεται ένα αρχείο, η εγγραφή σημαδεύεται ως ελεύθερη, αλλά τα δεδομένα μένουν μέχρι να επαναχρησιμοποιηθεί. Σελίδες του MFT βρίσκονται και στη cache της μνήμης, όπου τις βρίσκει το `mftparser`.

Εξάγουμε όλες τις εγγραφές του MFT που βρίσκονται στη μνήμη (σε αρχείο, γιατί είναι πάνω από 170.000 γραμμές) και φτιάχνουμε μια λίστα με ό,τι βρισκόταν στις Επιφάνειες Εργασίας **όλων** των χρηστών:

```powershell
volatility.exe -f Lab4\MemoryDump_Lab4.raw --profile=Win7SP1x64 mftparser > Lab4\mft.txt
Select-String -Path Lab4\mft.txt -Pattern 'Users\\[^\\]+\\Desktop\\[^\\]+$' | % { ($_.Line -split '\s{2,}')[-1] } | Sort -Unique
```

![desktops Lab 4](images/lab4_desktops.png)

**Τι βλέπουμε:** Κάθε αρχείο εμφανίζεται δύο φορές: με το σύντομο όνομα DOS 8.3 (`GALF~1.JPE`) και με το πλήρες (`galf.jpeg`).

* Στον **eminem** υπάρχουν τα `galf.jpeg` ("flag" ανάποδα), `Screenshot1.png`, `Flag not here.bmp` και ο φάκελος του DumpIt.
* Στον **SlimShady** υπάρχει ένα μόνο αρχείο: **`Important.txt`**.

Πρώτα ελέγχουμε τα αρχεία του eminem, που φαίνονται «δελεαστικά»:

```powershell
volatility.exe -f Lab4\MemoryDump_Lab4.raw --profile=Win7SP1x64 dumpfiles -Q 0x3e8ad250,0x3e8d19e0 -D Lab4\extracted
```

![dumpfiles Lab 4](images/lab4_dumpfiles.png)

![galf.jpeg](images/lab4_galf.png)

![Screenshot1.png](images/lab4_screenshot1.png)

**Τι βλέπουμε:** Μια εικόνα του Joker και μια σελίδα της Google: **δολώματα**, όπως και το `Flag not here.bmp`. Το `Screenshot1.png` είναι επίσης **κομμένο** (μόνο οι πρώτες 334 γραμμές του υπήρχαν στη μνήμη), καλό παράδειγμα ότι η μνήμη συχνά κρατά μόνο **μέρη** αρχείων. Ας δούμε την εγγραφή του `Important.txt`:

```powershell
Select-String -Path Lab4\mft.txt -Pattern 'Important.txt' -Context 13,30
```

![mftparser Lab 4](images/lab4_mft.png)

**Τι βλέπουμε:** Η εγγραφή 60583 αφορά το `Users\SlimShady\Desktop\Important.txt`, δημιουργημένο στις 2019-06-27 13:14:13 και τροποποιημένο στις 13:26:12. Στο `$DATA` βρίσκεται το **ίδιο το περιεχόμενο**: χαρακτήρες ανάμεσα σε πολλές αλλαγές γραμμής (`0d 0a`), ώστε να μη φαίνεται με μια ματιά. Αν κρατήσουμε μόνο τους χαρακτήρες της δεξιάς στήλης: `i n ct f{1 _is _n0t _EQu4l _7o_2_bUt _th1s _d0s3nt _m4ke _s3n s3}`.

> ⚠️ **Προσοχή:** Η εγγραφή εμφανίζεται ως `In Use & File`. Το Volatility διαβάζει το αντίγραφο της σελίδας του MFT που ήταν στη μνήμη, το οποίο μπορεί να είναι παλαιότερο από τη διαγραφή. Σε κάθε περίπτωση, το περιεχόμενο επέζησε μέσα στην εγγραφή του MFT και όχι ως ανοιχτό αρχείο, γι' αυτό το `filescan` δεν το βρίσκει.

> 🚩 **Flag Lab 4:** `inctf{1_is_n0t_EQu4l_7o_2_bUt_th1s_d0s3nt_m4ke_s3ns3}`

## Χρονολόγιο

| Ώρα (UTC) | Γεγονός | Πηγή |
|-----------|---------|------|
| 2019-06-27 13:14:13 | Δημιουργία `Important.txt` (SlimShady) | mftparser |
| 2019-06-27 13:26:12 | Τελευταία τροποποίηση `Important.txt` | mftparser |
| 2019-06-27 13:26:50 | Δημιουργία `Flag not here.bmp` (eminem) | mftparser |
| 2019-06-29 07:28:44 | Σύνδεση eminem | pslist |
| 07:29:25 | Εκκίνηση DumpIt (eminem) | pslist |
| 07:29:36 | Σύνδεση SlimShady, Sticky Notes | pslist, envars |
| 07:30:00 | Λήψη του dump | imageinfo |

> ❓ **Ερώτηση 4.1:** Γιατί δεν μπορούσαμε να βρούμε το `Important.txt` με το `filescan`; Θα το βρίσκαμε στο MFT αν ήταν 50 KB;

---

# Lab 5: Black Tuesday

> **Σενάριο:** *We received this memory dump from our client recently. Someone accessed his system when he was not there and he found some rather strange files being accessed. Find those files and they might be useful. I quote his exact statement, "The names were not readable. They were composed of alphabets and numbers but I wasn't able to make out what exactly it was." Also, he noticed his most loved application that he always used crashed every time he ran it. Was it a virus?* (3 flags, το flag του σταδίου 1 χρειάζεται για το στάδιο 2)

Κάποιος μπήκε στο σύστημα του πελάτη. Αναζητούμε αρχεία με ονόματα από **γράμματα και αριθμούς** και μια αγαπημένη εφαρμογή που **κρασάρει**.

> 🎯 **Εργασία 5.1:** Βρείτε τα αρχεία με τα δυσανάγνωστα ονόματα (στάδιο 1).
>
> 🎯 **Εργασία 5.2:** Βρείτε το αρχείο που ανοίγει με το flag του σταδίου 1 (στάδιο 2).
>
> 🎯 **Εργασία 5.3:** Εξετάστε την εφαρμογή που κρασάρει (στάδιο 3).

## Φάση 1: Triage

```powershell
volatility.exe -f Lab5\MemoryDump_Lab5.raw --profile=Win7SP1x64 pslist
```

![pslist Lab 5](images/lab5_pslist.png)

**Τι βλέπουμε:** Ένα μοτίβο που επαναλαμβάνεται τρεις φορές: ένα `NOTEPAD.EXE` (με **κεφαλαία**) και αμέσως μετά ένα `WerFault.exe` (Windows Error Reporting, ο μηχανισμός αναφοράς σφαλμάτων). Είναι η «αγαπημένη εφαρμογή που κρασάρει». Η στήλη **Wow64 = 1** δείχνει ότι το `NOTEPAD.EXE` είναι πρόγραμμα **32-bit**, ενώ το πραγματικό Notepad των Windows 7 x64 είναι 64-bit, όπως το κανονικό `notepad.exe` (PID 2744, Wow64 = 0) που τρέχει δίπλα.

```powershell
volatility.exe -f Lab5\MemoryDump_Lab5.raw --profile=Win7SP1x64 pstree
```

![pstree Lab 5](images/lab5_pstree.png)

**Τι βλέπουμε:** Τα `NOTEPAD.EXE`, το `WinRAR.exe` και το `notepad.exe` ξεκίνησαν από το `explorer.exe` 1580 (χρήστης **SmartNet**, από το `envars`). Τα `WerFault.exe` **δεν** είναι παιδιά του NOTEPAD.EXE αλλά ενός `svchost.exe` (PID 2632). Είναι η υπηρεσία Windows Error Reporting, που ξεκίνησε στις 03:47:54, το ίδιο δευτερόλεπτο με το πρώτο crash.

```powershell
volatility.exe -f Lab5\MemoryDump_Lab5.raw --profile=Win7SP1x64 cmdline
```

![cmdline Lab 5](images/lab5_cmdline.png)

**Τι βλέπουμε:** Το ψεύτικο `NOTEPAD.EXE` τρέχει από τον φάκελο `C:\Users\SmartNet\Videos\`. Ένα πρόγραμμα με όνομα εκτελέσιμου των Windows σε φάκελο χρήστη είναι κλασική ένδειξη **masquerading** (MITRE ATT&CK T1036). Το WinRAR άνοιξε το `SW1wb3J0YW50.rar`: γράμματα και αριθμοί, δηλαδή Base64 του «Important».

```powershell
volatility.exe -f Lab5\MemoryDump_Lab5.raw --profile=Win7SP1x64 malfind
```

![malfind Lab 5](images/lab5_malfind.png)

**Τι βλέπουμε:** Το `malfind` ψάχνει περιοχές μνήμης που επιτρέπουν εκτέλεση και εγγραφή (`PAGE_EXECUTE_READWRITE`) χωρίς να αντιστοιχούν σε αρχείο, γιατί έτσι μοιάζει συνήθως ο injected κώδικας. Βρήκε μία τέτοια περιοχή στο `WerFault.exe`, αλλά είναι σχεδόν όλη μηδενικά, χωρίς κεφαλίδα `MZ` και χωρίς λογικό κώδικα. Το ίδιο ίσχυε για όλα τα υπόλοιπα αποτελέσματα (`explorer`, `svchost`, `dllhost`). Το συμπέρασμα: **δεν υπάρχει code injection**. Το ύποπτο πρόγραμμα είναι το ίδιο το `NOTEPAD.EXE`.

> 💡 **Συμβουλή: memory smear.** Η ώρα του `imageinfo` είναι 03:47:57, αλλά δύο `NOTEPAD.EXE` ξεκίνησαν **μετά** (03:48:00 και 03:48:15). Η λήψη μνήμης δεν είναι στιγμιαία: όσο το DumpIt διάβαζε τη RAM, το σύστημα συνέχιζε να λειτουργεί. Γι' αυτό ένα dump μπορεί να περιέχει γεγονότα λίγο μεταγενέστερα της «επίσημης» ώρας του.

## Φάση 2: Υποθέσεις

1. Τα «δυσανάγνωστα» αρχεία είναι ονόματα σε Base64. Τα αρχεία που άνοιξε ο χρήστης καταγράφονται στο ιστορικό του Explorer.
2. Το `SW1wb3J0YW50.rar` ανοίγει με το flag του σταδίου 1.
3. Το ψεύτικο `NOTEPAD.EXE` κρύβει κάτι στον κώδικά του.

## Φάση 3: Επιβεβαίωση

### Flag 1: Το ιστορικό του Explorer

> 📚 **Έννοια: iehistory.** Ο Internet Explorer και ο **Windows Explorer** χρησιμοποιούν την ίδια βιβλιοθήκη (WinINet) και καταγράφουν όχι μόνο ιστοσελίδες αλλά και **τοπικά αρχεία** που ανοίγει ο χρήστης (`file:///`). Το `iehistory` ανακτά αυτές τις εγγραφές από τη μνήμη των διεργασιών.

```powershell
volatility.exe -f Lab5\MemoryDump_Lab5.raw --profile=Win7SP1x64 iehistory
```

![iehistory Lab 5](images/lab5_iehistory.png)

**Τι βλέπουμε:** Μία μόνο εγγραφή: η **Alissa Simpson** (από τη δική της συνεδρία, explorer 1396) άνοιξε ένα `.bmp` στο `C:\Windows\AppPatch\`, έναν φάκελο συστήματος όπου ο χρήστης δεν έχει λόγο να αποθηκεύει εικόνες. Το όνομα ξεκινά με `ZmxhZ3`. Λείπει το padding `==`, οπότε το προσθέτουμε:

![base64 Lab 5](images/lab5_b64.png)

> 🚩 **Flag 1:** `flag{!!_w3LL_d0n3_St4g3-1_0f_L4B_5_D0n3_!!}`

> 💡 **Συμβουλή:** Το MemLabs σημειώνει ότι αν βρείτε `_L4B_3_D0n3_!!` στο flag, πρέπει να το αλλάξετε σε `_L4B_5_D0n3_!!`. Στο dump που αναλύσαμε το flag είχε ήδη τη σωστή μορφή.

### Flag 2: Το RAR

```powershell
volatility.exe -f Lab5\MemoryDump_Lab5.raw --profile=Win7SP1x64 filescan > Lab5\filescan.txt
Select-String -Path Lab5\filescan.txt -Pattern '\.rar|Videos\\NOTEPAD'
volatility.exe -f Lab5\MemoryDump_Lab5.raw --profile=Win7SP1x64 dumpfiles -Q 0x3eed56f0,0x3ee9d070 -D Lab5\extracted
```

![dumpfiles Lab 5](images/lab5_dumpfiles.png)

**Τι βλέπουμε:** Για το `NOTEPAD.EXE` βρέθηκαν τρία αντίγραφα: `ImageSectionObject` (το εκτελέσιμο όπως φορτώθηκε στη μνήμη, `.img`), `DataSectionObject` (όπως είναι στον δίσκο, `.dat`) και `SharedCacheMap` (`.vacb`). Για ανάλυση προτιμούμε το `.dat`.

```powershell
Rename-Item Lab5\extracted\file.None.0xfffffa80010b44f0.dat SW1wb3J0YW50.rar
& 'C:\Program Files\7-Zip\7z.exe' x '-pflag{!!_w3LL_d0n3_St4g3-1_0f_L4B_5_D0n3_!!}' -oLab5\extracted\rar Lab5\extracted\SW1wb3J0YW50.rar
```

![rar Lab 5](images/lab5_rar.png)

![Stage2.png](images/lab5_stage2.png)

> 🚩 **Flag 2:** `flag{W1th_th1s_$taGe_2_1s_c0mPL3T3_!!}`

> ⚠️ **Προσοχή:** Στο PowerShell βάζουμε τον κωδικό σε **μονά** εισαγωγικά, γιατί περιέχει `$`, `!` και `{ }` που αλλιώς τα ερμηνεύει το shell.

### Flag 3: Γιατί κρασάρει το NOTEPAD.EXE

Η εικόνα του σταδίου 2 λέει ότι είναι το «τελευταίο flag». Δεν έχουμε όμως εξηγήσει ακόμη το πρόγραμμα που κρασάρει.

```powershell
Rename-Item Lab5\extracted\file.None.0xfffffa8000f886e0.dat NOTEPAD.EXE
```

![file Lab 5](images/lab5_file.png)

**Τι βλέπουμε:** Ξεκινά με `MZ`, άρα είναι εκτελέσιμο PE (69.632 bytes). Ψάξαμε για αναγνώσιμα strings και δεν βρήκαμε τίποτα σχετικό. Όταν ένα πρόγραμμα δεν έχει έτοιμες τις συμβολοσειρές του, συχνά τις **χτίζει κατά την εκτέλεση**. Κάνουμε disassembly λίγο μετά το σημείο εκκίνησης (entry point `0x739d`):

```powershell
python ..\scripts\disasm.py Lab5\extracted\NOTEPAD.EXE 0x74bb 22
```

![disasm Lab 5](images/lab5_disasm.png)

**Τι βλέπουμε:** Ζευγάρια `mov eax, 0x62` και `push eax`. Κάθε τιμή είναι χαρακτήρας ASCII (`0x62` = `b`, `0x69` = `i`, `0x30` = `0`, `0x73` = `s`, `0x7b` = `{` ...) που σπρώχνεται στη **στοίβα** ένας-ένας. Η τεχνική λέγεται **stack strings** και τη χρησιμοποιεί το malware για να κρύβει συμβολοσειρές από το `strings` και τα antivirus. Το script μαζεύει όλους τους χαρακτήρες αυτόματα:

```powershell
python ..\scripts\stack_strings.py Lab5\extracted\NOTEPAD.EXE
```

![stack strings Lab 5](images/lab5_stack.png)

Μετά τα `push` ο κώδικας εκτελεί `pop ecx; pop ecx; ret`. Η εντολή `ret` παίρνει ως διεύθυνση επιστροφής μία από τις τιμές της στοίβας (δηλαδή χαρακτήρες του flag), οπότε ο επεξεργαστής πηγαίνει σε άκυρη διεύθυνση. **Αυτή είναι η αιτία του crash**, και γι' αυτό ξεκινά το `WerFault.exe` κάθε φορά.

> 🚩 **Flag 3:** `bi0s{M3m_l4B5_OVeR_!}`

## Χρονολόγιο

| Ώρα (UTC) | Γεγονός | Πηγή |
|-----------|---------|------|
| 03:43:19 | Σύνδεση Alissa Simpson | pslist, envars |
| μέχρι 03:46 | Η Alissa ανοίγει το `ZmxhZ3...bmp` στο AppPatch | iehistory |
| 03:46:49 | Σύνδεση SmartNet | pslist, envars |
| 03:47:13 | Ο SmartNet ανοίγει το `SW1wb3J0YW50.rar` | cmdline |
| 03:47:39 | Εκκίνηση DumpIt | pslist |
| 03:47:53 / 03:48:00 / 03:48:15 | Τρεις εκτελέσεις του ψεύτικου `NOTEPAD.EXE`, τρία crashes | pslist, pstree |
| 03:47:57 | Ώρα του dump (η λήψη συνεχιζόταν) | imageinfo |

> ❓ **Ερώτηση 5.1:** Αναφέρετε τρεις ενδείξεις από `pslist`, `pstree` και `cmdline` που κάνουν το `NOTEPAD.EXE` ύποπτο, χωρίς να το ανοίξετε.
>
> ❓ **Ερώτηση 5.2:** Γιατί τα αποτελέσματα του `malfind` εδώ είναι ψευδώς θετικά; Τι θα περιμένατε να δείτε σε πραγματικό injected κώδικα;

---

# Lab 6: The Reckoning

> **Σενάριο:** *We received this memory dump from the Intelligence Bureau Department. They say this evidence might hold some secrets of the underworld gangster David Benjamin. This memory dump was taken from one of his workers whom the FBI busted earlier this week. Your job is to go through the memory dump and see if you can figure something out. FBI also says that David communicated with his workers via the internet so that might be a good place to start.* (1 flag σε 2 μέρη, μορφή `inctf{...}`)

Το dump προέρχεται από έναν «εργάτη» του **David Benjamin**, που επικοινωνούσε μέσω **internet**.

> 🎯 **Εργασία 6.1:** Βρείτε τι έκανε ο χρήστης στη γραμμή εντολών και αξιοποιήστε το.
>
> 🎯 **Εργασία 6.2:** Ανοίξτε το προστατευμένο αρχείο (δεύτερο μισό).
>
> 🎯 **Εργασία 6.3:** Ακολουθήστε την επικοινωνία στους browsers μέχρι το πρώτο μισό.

## Φάση 1: Triage

```powershell
volatility.exe -f Lab6\MemoryDump_Lab6.raw --profile=Win7SP1x64 pslist
```

![pslist Lab 6](images/lab6_pslist.png)

**Τι βλέπουμε:** Ένας χρήστης, **Jaffa**, με δύο browsers (**Chrome** και **Firefox**), ένα **WinRAR** και ένα **cmd**. Το dump είναι 1,5 GB.

```powershell
volatility.exe -f Lab6\MemoryDump_Lab6.raw --profile=Win7SP1x64 consoles
```

![consoles Lab 6](images/lab6_consoles.png)

**Τι βλέπουμε:** Ο χρήστης έγραψε `whoami` (απάντηση `virus-pc\jaffa`) και μετά `env`. Το `env` είναι εντολή Linux για τις **μεταβλητές περιβάλλοντος** και δεν υπάρχει στα Windows (εκεί είναι `set`). Ο χρήστης έψαχνε κάτι στις μεταβλητές περιβάλλοντος. Ακολουθούμε τον υπαινιγμό:

```powershell
volatility.exe -f Lab6\MemoryDump_Lab6.raw --profile=Win7SP1x64 envars > Lab6\envars.txt
python ..\scripts\rare_envars.py Lab6\envars.txt
```

![rare envars Lab 6](images/lab6_rare.png)

**Τι βλέπουμε:** Μια μεταβλητή με το εύγλωττο όνομα `RAR password` και τιμή `easypeasyvirus`, σε 19 διεργασίες του χρήστη.

```powershell
volatility.exe -f Lab6\MemoryDump_Lab6.raw --profile=Win7SP1x64 cmdline
```

![cmdline Lab 6](images/lab6_cmdline.png)

**Τι βλέπουμε:** Το WinRAR είχε ανοιχτό το `C:\Users\Jaffa\Desktop\pr0t3ct3d\flag.rar` («protected»).

## Φάση 2: Υποθέσεις

1. Το `flag.rar` ανοίγει με τον κωδικό `easypeasyvirus`.
2. Η επικοινωνία με τον David έγινε μέσω browser. Θα ελέγξουμε το ιστορικό **και των δύο** browsers.

## Φάση 3: Επιβεβαίωση

### Δεύτερο μισό: flag.rar

```powershell
volatility.exe -f Lab6\MemoryDump_Lab6.raw --profile=Win7SP1x64 filescan > Lab6\filescan.txt
Select-String -Path Lab6\filescan.txt -Pattern 'flag.rar|Default\\History$'
```

![filescan Lab 6](images/lab6_filescan.png)

```powershell
volatility.exe -f Lab6\MemoryDump_Lab6.raw --profile=Win7SP1x64 dumpfiles -Q 0x5fcfc4b0,0x5da5a610 -D Lab6\extracted
& 'C:\Program Files\7-Zip\7z.exe' x -peasypeasyvirus -oLab6\extracted\rar Lab6\extracted\flag.rar
```

![dumpfiles Lab 6](images/lab6_dumpfiles.png)

![rar Lab 6](images/lab6_rar.png)

![flag2.png](images/lab6_flag2.png)

> 🚩 **Δεύτερο μισό:** `aN_Am4zINg_!_i_gU3Ss???_}`

### Πρώτο μισό: Chrome

```powershell
python ..\scripts\chrome_history.py Lab6\extracted\History.sqlite | Select-String 'pastebin|docs.google|mega'
```

![history Lab 6](images/lab6_history.png)

**Τι βλέπουμε:** Ανάμεσα σε 195 διευθύνσεις (ειδήσεις, αυτοκίνητα, προγραμματισμός) δύο είναι ασυνήθιστες:

* Ένα **Google Doc**, ανοιγμένο μέσω redirect με `source=hangouts`: κάποιος έστειλε τον σύνδεσμο σε συνομιλία Hangouts.
* Ένα **ιδιωτικό pastebin** (*Private Paste*), που δεν είναι πλέον προσβάσιμο.

Το Google Doc υπάρχει ακόμη. Περιέχει σελίδες κειμένου «Lorem ipsum» και, κρυμμένο ανάμεσα στις παραγράφους, έναν σύνδεσμο:

```powershell
(Invoke-WebRequest 'https://docs.google.com/document/d/1lptcksPt1l_w7Y29V4o6vkEnHToAPqiCkgNNZfS9rCk/export?format=txt').Content -split '\s' | Select-String 'mega'
```

![gdoc Lab 6](images/lab6_gdoc.png)

**Τι βλέπουμε:** Ο σύνδεσμος MEGA **δεν έχει κλειδί**. Τα αρχεία στο MEGA είναι κρυπτογραφημένα και το κλειδί μπαίνει στον σύνδεσμο μετά το δεύτερο `!`. Ο αποστολέας έστειλε το κλειδί από άλλο κανάλι. Ποιο;

### Πρώτο μισό: Firefox

Μέχρι τώρα κοιτάξαμε μόνο τον Chrome. Ο Firefox όμως έτρεχε κι αυτός, και ο Firefox κρατά το ιστορικό του στο `places.sqlite`:

```powershell
Select-String -Path Lab6\filescan.txt -Pattern 'places.sqlite'
volatility.exe -f Lab6\MemoryDump_Lab6.raw --profile=Win7SP1x64 dumpfiles -Q 0x5fc27830,0x53fdb30 -D Lab6\firefox
```

![dumpfiles Firefox Lab 6](images/lab6_ffdump.png)

**Τι βλέπουμε:** Για τη βάση `places.sqlite` το Volatility έγραψε μόνο το αντίγραφο της cache (`SharedCacheMap`, αρχείο `.vacb`) και για το `places.sqlite-wal` (το **Write-Ahead Log**, όπου το SQLite γράφει τις πιο πρόσφατες αλλαγές πριν τις περάσει στη βάση) και τα δύο αντίγραφα. Μετονομάζουμε το `.vacb` σε `places.sqlite` και το `.dat` του WAL σε `places.sqlite-wal`, στον ίδιο φάκελο, ώστε το SQLite να εφαρμόσει τις αλλαγές αυτόματα:

```powershell
python ..\scripts\firefox_history.py Lab6\firefox\places.sqlite mail.google.com/mail/u
```

![Firefox history Lab 6](images/lab6_ffhist.png)

**Τι βλέπουμε:** Στον Firefox ήταν ανοιχτό το Gmail του **davidbenjamin939@gmail.com**, δηλαδή του ίδιου του David. Οι τίτλοι των μηνυμάτων που άνοιξε είναι *Key*, *key*, *Mega Drive Key* και ένα μήνυμα με **θέμα** `zyWxCjCYYSEMA-hZe552qWVXiPwa5TecODbjnsscMIU`, που μοιάζει πολύ με κλειδί MEGA (43 χαρακτήρες Base64). Το επιβεβαιώνουμε ψάχνοντας το κείμενο των email μέσα στη μνήμη των διεργασιών του Firefox:

> 📚 **Έννοια: yarascan.** Το YARA είναι γλώσσα περιγραφής μοτίβων. Το plugin `yarascan` ψάχνει ένα μοτίβο στη μνήμη διεργασιών και αναφέρει σε **ποια διεργασία** και σε ποια διεύθυνση βρέθηκε. Με `-p` περιορίζουμε την αναζήτηση σε συγκεκριμένα PIDs, που είναι πολύ πιο γρήγορο από σάρωση όλης της μνήμης.

```powershell
volatility.exe -f Lab6\MemoryDump_Lab6.raw --profile=Win7SP1x64 yarascan -p 2080,2860,3016,2968,3316 -Y "KEY IS"
```

![yarascan Lab 6](images/lab6_yarascan_ff.png)

**Τι βλέπουμε:** 28 αποτελέσματα, όλα στη διεργασία `firefox.exe` 3016 (η καρτέλα του Gmail). Το κείμενο του email είναι `THE KEY IS zyWxCjCYYSEMA-hZe552qWVXiPwa5TecODbjnsscMIU`: ίδιο με το θέμα που βρήκαμε στο ιστορικό. Δύο ανεξάρτητες πηγές συμφωνούν.

Ενώνουμε το ID του αρχείου από το Google Doc με το κλειδί από το Gmail:

```powershell
python ..\scripts\megadl.py "https://mega.nz/#!SrxQxYTQ!zyWxCjCYYSEMA-hZe552qWVXiPwa5TecODbjnsscMIU" Lab6\extracted
```

![megadl Lab 6](images/lab6_megadl.png)

### Επισκευή του PNG

Το `flag_.png` δεν ανοίγει σε κανένα πρόγραμμα προβολής εικόνων. Εξετάζουμε την κεφαλίδα του:

```powershell
python ..\scripts\fix_png.py Lab6\extracted\flag_.png Lab6\extracted\flag_fixed.png
```

![fix png Lab 6](images/lab6_fixpng.png)

> 📚 **Έννοια: δομή PNG.** Ένα PNG ξεκινά με την υπογραφή `89 50 4E 47 0D 0A 1A 0A` και ακολουθούν **chunks**: μήκος (4 bytes), τύπος (4 χαρακτήρες), δεδομένα, CRC. Το πρώτο chunk **πρέπει** να είναι το `IHDR` (διαστάσεις, βάθος χρώματος). Το κεφαλαίο πρώτο γράμμα σημαίνει «κρίσιμο chunk». Εδώ το `IHDR` είχε γίνει `iHDR` και οι αναγνώστες PNG απέρριπταν το αρχείο. Η διόρθωση ενός byte αρκεί (μπορεί να γίνει και με hex editor όπως HxD).

![flag_fixed.png](images/lab6_flag1.png)

> 🚩 **Πρώτο μισό:** `inctf{thi5_cH4LL3Ng3_!s_g0nn4_b3_?_`
>
> 🚩 **Flag Lab 6:** `inctf{thi5_cH4LL3Ng3_!s_g0nn4_b3_?_aN_Am4zINg_!_i_gU3Ss???_}`

## Χρονολόγιο

| Ώρα (UTC) | Γεγονός | Πηγή |
|-----------|---------|------|
| 2019-08-16 15:41:43 | Ανάγνωση email «Key» στο Gmail του David | Firefox history |
| 2019-08-18 09:11:23 | Άνοιγμα του Google Doc από Hangouts | Chrome history |
| 2019-08-18 10:36:39 | Ανάγνωση email με θέμα το κλειδί MEGA | Firefox history |
| 2019-08-19 14:17:16 | Ανάγνωση email «Mega Drive Key» | Firefox history |
| 2019-08-19 14:40:19 έως 14:41:08 | Σύνδεση Jaffa, cmd (`whoami`, `env`), Chrome, Firefox | pslist, consoles |
| 14:41:43 | Άνοιγμα `flag.rar` στο WinRAR | pslist, cmdline |
| 14:41:58 | Λήψη του dump | imageinfo |

> ❓ **Ερώτηση 6.1:** Το κλειδί MEGA δεν ήταν σε κανένα αρχείο στον δίσκο του εργάτη, αλλά βρέθηκε στη μνήμη και στο ιστορικό του browser. Τι μας λέει αυτό για τη σημασία της συλλογής μνήμης πριν τον τερματισμό ενός συστήματος;
>
> ❓ **Ερώτηση 6.2:** Αν είχαμε ελέγξει μόνο τον Chrome, πού θα είχαμε κολλήσει; Τι μάθημα βγαίνει για το triage όταν υπάρχουν πολλές εφαρμογές του ίδιου τύπου;

---

# Μέρος Δ: Σύνοψη, ασκήσεις και cheat sheet

## Δ.1 Συγκεντρωτικός πίνακας flags

| Lab | Flag | Από πού |
|-----|------|---------|
| 0 | `flag{you_are_good_but1_4m_b3tt3r}` | hashdump + consoles/XOR |
| 1 | `flag{th1s_1s_th3_1st_st4g3!!}` | consoles + Base64 |
| 1 | `flag{G00d_BoY_good_girL}` | memdump του mspaint |
| 1 | `flag{w3ll_3rd_stage_was_easy}` | filescan/dumpfiles + hashdump |
| 2 | `flag{w3lc0m3_T0_$T4g3_!_Of_L4B_2}` | envars + Base64 |
| 2 | `flag{w0w_th1s_1s_Th3_SeC0nD_ST4g3_!!}` | KeePass + Password.png |
| 2 | `flag{oK_So_Now_St4g3_3_is_DoNE!!}` | Chrome History + MEGA |
| 3 | `inctf{0n3_h4lf_1s_n0t_3n0ugh}` | evilscript + steghide |
| 4 | `inctf{1_is_n0t_EQu4l_7o_2_bUt_th1s_d0s3nt_m4ke_s3ns3}` | mftparser |
| 5 | `flag{!!_w3LL_d0n3_St4g3-1_0f_L4B_5_D0n3_!!}` | iehistory + Base64 |
| 5 | `flag{W1th_th1s_$taGe_2_1s_c0mPL3T3_!!}` | dumpfiles RAR |
| 5 | `bi0s{M3m_l4B5_OVeR_!}` | stack strings στο NOTEPAD.EXE |
| 6 | `inctf{thi5_cH4LL3Ng3_!s_g0nn4_b3_?_aN_Am4zINg_!_i_gU3Ss???_}` | consoles/envars, Chrome, Firefox, yarascan, PNG |

## Δ.2 Τι μάθαμε

* Η μνήμη περιέχει πληροφορίες που **δεν υπάρχουν στον δίσκο**: ό,τι εμφανίστηκε σε κονσόλα, μεταβλητές περιβάλλοντος, περιεχόμενο εφαρμογών (Paint, Gmail), κλειδιά και κωδικούς.
* Τα **διαγραμμένα** αρχεία μπορούν να ανακτηθούν από το MFT όταν είναι μικρά (resident).
* Ένα εύρημα σπάνια είναι η τελική απάντηση: τα στοιχεία **συνδέονται** (ένα hash γίνεται κωδικός, ένα flag γίνεται κλειδί, ένα link χρειάζεται ένα email).
* Τα ευρήματα του Volatility συχνά χρειάζονται **επεξεργασία** με άλλα εργαλεία: αποκωδικοποίηση, ανάλυση εκτελέσιμου, επισκευή αρχείων.

## Δ.3 Ασκήσεις για παράδοση

> 🎯 **Άσκηση 1 (χρονολόγιο):** Για το Lab 1, φτιάξτε χρονολόγιο με όλα τα γεγονότα που βρήκατε (εκκίνηση διεργασιών, ώρα λήψης). Ποια σειρά ενεργειών του χρήστη προκύπτει; Χρησιμοποιήστε και το plugin `timeliner`.

> 🎯 **Άσκηση 2 (κρυφές διεργασίες):** Εκτελέστε `pslist` και `psscan` στο Lab 5 και συγκρίνετε. Ποιες διεργασίες εμφανίζονται μόνο στο `psscan` και γιατί;

> 🎯 **Άσκηση 3 (δίκτυο):** Εκτελέστε `netscan` στο Lab 6. Με ποιες απομακρυσμένες διευθύνσεις επικοινωνούσαν ο Chrome και ο Firefox; Ταιριάζουν με το ιστορικό;

> 🎯 **Άσκηση 4 (IOCs):** Για το Lab 5, γράψτε μια σύντομη αναφορά περιστατικού με τους δείκτες παραβίασης (Indicators of Compromise): διαδρομή και hash (`Get-FileHash`) του ψεύτικου `NOTEPAD.EXE`, ονόματα αρχείων, χρόνους.

> 🎯 **Άσκηση 5 (Volatility 3):** Επαναλάβετε το Lab 2 με το Volatility 3 (`vol -f Lab2\MemoryDump_Lab2.raw windows.pslist`, `windows.envars`, `windows.cmdline`, `windows.filescan`, `windows.dumpfiles`). Ποιες διαφορές βλέπετε στη σύνταξη και στην έξοδο;

## Δ.4 Cheat sheet

| Στόχος | Εντολή |
|--------|--------|
| Profile | `volatility.exe -f X.raw imageinfo` |
| Διεργασίες | `... --profile=P pslist` / `pstree` / `psscan` |
| Ορίσματα εκτέλεσης | `... cmdline` |
| Εντολές κονσόλας | `... cmdscan` και `... consoles` |
| Μεταβλητές περιβάλλοντος | `... envars` |
| Hashes κωδικών | `... hashdump` |
| Εύρεση αρχείων | `... filescan > fs.txt` και `Select-String -Path fs.txt -Pattern ...` |
| Εξαγωγή αρχείου | `... dumpfiles -Q <offset> -D <φάκελος>` |
| Μνήμη διεργασίας | `... memdump -p <PID> -D <φάκελος>` |
| Εκτελέσιμο διεργασίας | `... procdump -p <PID> -D <φάκελος>` |
| Ιστορικό Explorer/IE | `... iehistory` |
| Εγγραφές MFT | `... mftparser > mft.txt` |
| Αναζήτηση μοτίβου | `... yarascan -Y "κείμενο"` |
| Συνδέσεις δικτύου | `... netscan` |

## Δ.5 Πηγές

* MemLabs: [github.com/stuxnet999/MemLabs](https://github.com/stuxnet999/MemLabs)
* Volatility 2, Command Reference: [github.com/volatilityfoundation/volatility/wiki/Command-Reference](https://github.com/volatilityfoundation/volatility/wiki/Command-Reference)
* Volatility 3: [github.com/volatilityfoundation/volatility3](https://github.com/volatilityfoundation/volatility3)
* M. H. Ligh, A. Case, J. Levy, A. Walters, *The Art of Memory Forensics*, Wiley, 2014.
* MITRE ATT&CK, T1036 Masquerading: [attack.mitre.org/techniques/T1036](https://attack.mitre.org/techniques/T1036/)
