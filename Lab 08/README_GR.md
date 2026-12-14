# Ψηφιακή Εξεταστική Μνήμης (Memory Forensics)

> 🇬🇷 Ελληνική έκδοση του [Lab 08 — Memory Forensics](README.md)

Η εξεταστική της μνήμης (memory forensics) είναι ένα κρίσιμο υποπεδίο του ψηφιακού εντοπισμού αδικημάτων, το οποίο περιλαμβάνει την απόκτηση και την ανάλυση της εύθραυστης μνήμης ενός υπολογιστή ή, με άλλα λόγια, της RAM του υπολογιστή. Οι πληροφορίες που αποθηκεύονται στη RAM ενός υπολογιστή μπορούν να προσφέρουν πολύτιμες πληροφορίες για την κατάσταση του συστήματος τη στιγμή της απόκτησης. Το αποκτημένο αρχείο μνήμης αναφέρεται συνήθως ως **memory dump** (αποτύπωμα μνήμης) και μπορεί να είναι ιδιαίτερα χρήσιμο για την ταυτοποίηση εκτελούμενων διεργασιών, διαπιστευτηρίων χρηστών (user credentials), δικτυακών συνδέσεων, κλειδιών μητρώου (registry keys), κλειδιών κρυπτογράφησης, ιστορικού περιήγησης browser, περιεχομένου προχείρου (clipboard) και άλλων πολύτιμων πληροφοριών.

> 📚 **Γιατί η μνήμη έχει τόσο μεγάλη σημασία;** Η RAM είναι **εύθραυστη μνήμη** (volatile): ό,τι βρίσκεται μέσα της σβήνει μόλις το σύστημα κλείσει ή επανεκκινηθεί. Αυτό σημαίνει δύο πράγματα: (1) ότι δεν αφήνει μόνιμα ίχνη στο δίσκο — πολλές επιθέσεις, ιδίως τα λεγόμενα **fileless malware**, εκτελούνται αποκλειστικά μέσα στη μνήμη και δεν αφήνουν μόνιμο αρχείο στο δίσκο — και (2) ότι, αν δεν προλάβει κάποιος να τη συλλέξει πριν το κλείσιμο, η απόδειξη χάνεται για πάντα. Γι' αυτό στην πραγματική έρευνα η συλλογή μνήμης είναι συχνά **το πρώτο πράγμα** που κάνει ο ερευνητής, πριν ακόμη και αποσυνδέσει το σύστημα από τροφοδοσία.

Σε αυτό το εργαστήριο, θα εξερευνήσουμε τα θεμέλια της εξεταστικής μνήμης, συμπεριλαμβανομένων τεχνικών και εργαλείων για τη συλλογή και ανάλυση memory dumps που υποστηρίζουν την ανταπόκριση σε περιστατικά (incident response), την ανάλυση malware και άλλες εξεταστικές έρευνες.

## Απόκτηση Memory Dumps

Η απόκτηση των αποδεικτικών στοιχείων είναι πάντα το αρχικό βήμα σε κάθε έρευνα ψηφιακού εντοπισμού αδικημάτων, και στην εξεταστική μνήμης αυτό σημαίνει την απόκτηση της εύθραυστης μνήμης ενός υπολογιστή. Υπάρχουν αρκετά εργαλεία που μπορούμε να χρησιμοποιήσουμε για την απόκτηση memory dumps σε ζωντανά μηχανήματα, ωστόσο τα πιο συνηθισμένα περιλαμβάνουν:

- DumpIt — ένα ελαφρύ εργαλείο γραμμής εντολών για Windows.
- FTK Imager — ένα δημοφιλές εργαλείο εξεταστικής εικόνων (image forensics).
- Redline — ένα εργαλείο ανάλυσης μνήμης που αναπτύχθηκε από τη FireEye.


> 💡 Για να αποκτήσουμε μια εικόνα μνήμης από offline συστήματα Windows, μπορούμε να την εξαγάγουμε από το `%SystemDrive%/hiberfil.sys`, το οποίο περιέχει μια συμπιεσμένη εικόνα μνήμης από την προηγούμενη εκκίνηση που κανονικά διατηρείται για να προσφέρει ταχύτερες εκκινήσεις του συστήματος.

> 📚 **Σημείωση για το hiberfil.sys:** Αυτό το αρχείο δεν είναι πλήρης αντιγραφή της μνήμης — είναι συμπιεσμένη και, ανάλογα με τις ρυθμίσεις εξοικονόμησης ενέργειας, μπορεί να μην περιέχει όλα τα δεδομένα. Παρ' όλα αυτά, είναι ένα εξαιρετικά χρήσιμο ευρήματα όταν δεν υπάρχει ζωντανή πρόσβαση στο μηχάνημα, αφού μας δίνει μια "φωτογραφία" της μνήμης τη στιγμή του τελευταίου hibernate.

Σε αυτό το εργαστήριο, θα χρησιμοποιήσουμε το DumpIt για να συλλέξουμε ένα αρχείο memory dump για ανάλυση, το οποίο μπορεί να ληφθεί από το [https://raw.githubusercontent.com/thimbleweed/All-In-USB/master/utilities/DumpIt/DumpIt.exe](https://raw.githubusercontent.com/thimbleweed/All-In-USB/master/utilities/DumpIt/DumpIt.exe).

> ⏱️ **Σημείωση:** Η απόκτηση ενός memory dump μπορεί να είναι διαδικασία που απαιτεί πολύ χρόνο, οπότε μπορείτε να χρησιμοποιήσετε το memory dump που είναι διαθέσιμο για λήψη από τον σύνδεσμο που παρέχεται στην επόμενη ενότητα.

> ⚠️ **Προσοχή:** Η συλλογή μνήμης από ζωντανό σύστημα αλλάζει ελάχιστα τη μνήμη εκείνη τη στιγμή (το ίδιο το εργαλείο καταναλώνει μνήμη), οπότε η εικόνα δεν είναι 100% ακριβής απεικόνιση της πριν κατάστασης. Επίση, είναι κρίσιμο να ληφθεί το dump **πριν** το κλείσιμο ή την επανεκκίνηση του συστήματος· μετά την επανεκκίνηση, η εύθραυστη μνήμη έχει χαθεί οριστικά.

Όταν έχετε κατεβάσει το εργαλείο, κάντε διπλό κλικ στο εκτελέσιμο αρχείο. Αυτό θα εκκινήσει ένα command prompt που θα σας ζητήσει να επιβεβαιώσετε τη σύλλημη μνήμης πληκτρολογώντας 'y' ή 'n'. Πληκτρολογήστε 'y' για να επιβεβαιώσετε, και το εργαλείο θα ξεκινήσει αμέσως τη διαδικασία συλλογής της μνήμης:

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

Ως αποτέλεσμα, το αρχείο memory dump θα αποθηκευτεί στον ίδιο κατάλογο από τον οποίο εκκινήθηκε το εργαλείο.

> 💡 Η επέκταση του αρχείου memory dump μπορεί να διαφέρει ανάλογα με το εργαλείο που χρησιμοποιήθηκε για τη δημιουργία του dump. Ορισμένες συνηθισμένες επεκτάσεις για memory dumps περιλαμβάνουν `.raw`, `.mem`, `.vmem` και `.bin`.

## Ανάλυση Memory Dumps

Η ανάλυση memory dumps μπορεί να παρέχει πολύτιμες πληροφορίες για την κατάσταση ενός συστήματος τη στιγμή της απόκτησης του memory dump, όπως εκτελούμενες διεργασίες, δικτυακές συνδέσεις, διαπιστευτήρια χρηστών, ιστορικό περιήγησης, κλειδιά κρυπτογράφησης και οτιδήποτε άλλο μπορεί να βρισκόταν στη μνήμη τη στιγμή της απόκτησης, συμπεριλαμβανομένων τυχόν ίχνων (artifacts) που μπορεί να άφησε κάποιο malware. Αυτό είναι ιδιαίτερα χρήσιμο στην περίπτωση fileless malware, τα οποία τείνουν να εγκαθίστανται μέσα στη μνήμη.

> 🔤 **Τι είναι fileless malware;** Κακόβουλα προγράμματα που δεν γράφουν (ή γράφουν ελάχιστα) αρχεία στο δίσκο· εκτελούνται αποκλειστικά μέσα στη RAM, συχνά μέσω συσκευών του συστήματος όπως PowerShell, WMI ή σενάρια σε γλώσσες σεναρίων. Επειδή «δεν υπάρχει αρχείο» να σαρώσει ένα αντιίο, η εξεταστική μνήμης είναι συχνά ο **μόνος** τρόπος να τα εντοπίσετε.

Το εργαλείο που θα χρησιμοποιήσουμε για την ανάλυση είναι το [Volatility 3](https://github.com/volatilityfoundation/volatility3). Είναι ανοιχτού κώδικα, γραμμένο σε Python, και το βασικό εργαλείο εξεταστικής μνήμης που χρησιμοποιούν οι ερευνητές.

> ⚠️ **Μόνο Volatility 3.** Αυτό το εργαστήριο και η [υπόθεση Mr. Robot](MrRobot/README.md) χρησιμοποιούν το **Volatility 3**. Το Volatility 2 τρέχει σε Python 2, που έπαψε να υποστηρίζεται την 1η Ιανουαρίου 2020, και δεν αναπτύσσεται πια. Μην εγκαταστήσετε ούτε Python 2 ούτε Volatility 2. Η μόνη εξαίρεση στο Lab 08 είναι ο [οδηγός του MemLabs](MemLabs/README.md), που χρησιμοποιεί το αυτόνομο εκτελέσιμο του Volatility 2.6 για Windows (χωρίς Python) και εξηγεί γιατί. Τα παραδείγματα που ακολουθούν έτρεξαν με το Volatility 3 Framework **2.28.2**.

### Εγκατάσταση του Volatility 3

Το Volatility 3 θέλει **Python 3.8 ή νεότερη**. Οι εντολές ακολουθούν την επίσημη οδηγία εγκατάστασης ([README του Volatility 3, ενότητα "Installing"](https://github.com/volatilityfoundation/volatility3#installing)), που εγκαθιστά την έκδοση του PyPI. Η εγκατάσταση προσθέτει την εντολή `vol`.

**Windows**

1. Εγκαταστήστε την Python 3 από το [python.org](https://www.python.org/downloads/windows/). Στην πρώτη οθόνη του installer τσεκάρετε το **Add python.exe to PATH**. Εναλλακτικά, από το PowerShell: `winget install Python.Python.3.12`.
2. Ανοίξτε νέο παράθυρο PowerShell και τρέξτε:
   ```powershell
   python -m pip install volatility3==2.28.2
   vol -h
   ```
3. Αν το PowerShell απαντήσει ότι δεν αναγνωρίζει το `vol`, ο φάκελος `Scripts` της Python δεν είναι στο PATH. Το `pip` τυπώνει τη διαδρομή του σε μια προειδοποίηση κατά την εγκατάσταση (`WARNING: The script vol.exe is installed in '...' which is not on PATH`). Προσθέστε τον για την τρέχουσα συνεδρία με `$env:Path += ";<διαδρομή>"` ή ξαναεγκαταστήστε την Python με τσεκαρισμένη την επιλογή του PATH.

**Ubuntu / Debian**

Οι πρόσφατες εκδόσεις (Ubuntu 23.04 και μετά, Debian 12 και μετά) δεν αφήνουν το `pip` να γράψει στην Python του συστήματος (σφάλμα `externally-managed-environment`). Χρησιμοποιήστε το `pipx`, που βάζει κάθε εργαλείο στο δικό του περιβάλλον:

```bash
sudo apt update
sudo apt install -y pipx
pipx ensurepath
pipx install volatility3==2.28.2
```

Κλείστε το τερματικό και ανοίξτε καινούργιο, ώστε να μπει το `~/.local/bin` στο PATH, και ελέγξτε με `vol -h`.

**Άλλες διανομές Linux**

Εγκαταστήστε το `pipx` από τον διαχειριστή πακέτων της διανομής και συνεχίστε όπως στο Ubuntu:

| Διανομή | Εντολή |
|---|---|
| Fedora | `sudo dnf install pipx` |
| Arch / Manjaro | `sudo pacman -S python-pipx` |

```bash
pipx ensurepath
pipx install volatility3==2.28.2
vol -h
```

Χωρίς `pipx`, ένα virtual environment δουλεύει σε κάθε διανομή (στο Debian/Ubuntu χρειάζεται πρώτα το πακέτο `python3-venv`):

```bash
python3 -m venv ~/vol3
~/vol3/bin/pip install volatility3==2.28.2
~/vol3/bin/vol -h
```

**Έλεγχος.** Το `vol -h` τυπώνει πρώτα την έκδοση και μετά τις επιλογές και τα plugins:

```
$ vol -h
Volatility 3 Framework 2.28.2
usage: vol.exe [-h] [-c CONFIG] [--parallelism [{processes,threads,off}]]
<SNIPPED>
```

> 💡 **Σύμβολα.** Το Volatility 3 χρειάζεται τον πίνακα συμβόλων του συγκεκριμένου πυρήνα που έχει το dump. Για τα Windows τον κατεβάζει μόνο του από τη Microsoft την πρώτη φορά που συναντά έναν πυρήνα και τον κρατά στην cache. Η πρώτη εκτέλεση λοιπόν θέλει σύνδεση στο Internet και αργεί (θα δείτε μηνύματα `Updating caches` και `Downloading`). Για dumps από Linux και macOS ο πίνακας συμβόλων δίνεται χωριστά, όπως στην [υπόθεση Mr. Robot](MrRobot/README.md).

> 💡 **Προαιρετικά.** Τα plugins YARA (`windows.vadyarascan`, `yarascan.YaraScan`) θέλουν ένα ακόμα πακέτο: `python -m pip install yara-python` στα Windows ή `pipx inject volatility3 yara-python` στο Linux με `pipx`. Το υπόλοιπο εργαστήριο δεν το χρειάζεται.

### Το memory dump

Μπορείτε να συλλέξετε δικό σας dump με το DumpIt ή το FTK Imager ή να κατεβάσετε αυτό που έχω ήδη πάρει από το [https://drive.google.com/file/d/1Gwe4jbv5qXO5WXQ-2p4N24HP6thC7l4Z/view?usp=sharing](https://drive.google.com/file/d/1Gwe4jbv5qXO5WXQ-2p4N24HP6thC7l4Z/view?usp=sharing). Το αρχείο λέγεται `memdump_sample.zip` και, όταν το αποσυμπιέσετε, δίνει το `sample.mem`.

Κάθε εντολή του Volatility 3 έχει την ίδια μορφή: το dump με το `-f` και μετά το plugin. Τα ονόματα των plugins ξεκινούν με το λειτουργικό (`windows.`, `linux.`, `mac.`). Σε αντίθεση με το Volatility 2, δεν υπάρχει `--profile`: το Volatility 3 αναγνωρίζει μόνο του το λειτουργικό.

```
vol -f <memory dump> <plugin> [επιλογές του plugin]
```

### Αναγνώριση του συστήματος

Το plugin `windows.info` κάνει τη δουλειά του `imageinfo` του Volatility 2. Βρίσκει τον πυρήνα των Windows μέσα στο dump και τυπώνει την έκδοσή του:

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

Τα `NtMajorVersion 6` και `NtMinorVersion 1` σημαίνουν Windows 7, 64 bit. Κάποιες τιμές όμως δεν βγάζουν νόημα: υπολογιστής με `KeNumberProcessors 0`, δηλαδή χωρίς επεξεργαστή, και `Major/Minor` ίσο με `33036.65506`. Κρατήστε το στο μυαλό σας και πάμε στις διεργασίες.

### Απαρίθμηση εκτελούμενων διεργασιών

Το plugin `windows.pslist` διατρέχει τη λίστα ενεργών διεργασιών του πυρήνα:

```
$ vol -f sample.mem windows.pslist
Volatility 3 Framework 2.28.2

PID	PPID	ImageFileName	Offset(V)	Threads	Handles	SessionId	Wow64	CreateTime	ExitTime	File output

```

Άδειο. Σύστημα Windows χωρίς καμία διεργασία δεν υπάρχει, άρα το πρόβλημα είναι στην ανάλυση και όχι στο σύστημα. Το `windows.psscan` βρίσκει διεργασίες με άλλον τρόπο: δεν ακολουθεί τη λίστα του πυρήνα, σαρώνει όλο το dump για δομές διεργασιών:

```
$ vol -f sample.mem windows.psscan
Volatility 3 Framework 2.28.2

PID	PPID	ImageFileName	Offset(V)	Threads	Handles	SessionId	Wow64	CreateTime	ExitTime	File output

556	440	lsass.exe	0x349550	6	554	0	False	2023-04-02 14:55:53.000000 UTC	N/A	Disabled
544	440	services.exe	0x4c7b30	10	196	0	False	2023-04-02 14:55:53.000000 UTC	N/A	Disabled
2660	2128	DumpIt.exe	0x7ec060	2	51	1	True	2023-04-02 15:03:59.000000 UTC	N/A	Disabled
<SNIPPED>
```

Οι διεργασίες είναι εκεί. Το Volatility διάβασε σωστά το dump, αλλά ψάχνει τον πυρήνα σε λάθος σημείο. Το `windows.modscan` σαρώνει για τη λίστα modules του πυρήνα, όπου είναι γραμμένο πού ξεκινά κάθε driver:

```
$ vol -f sample.mem windows.modscan | Select-String "ntoskrnl|hal.dll"      # Linux: | grep -E "ntoskrnl|hal.dll"

0xff9e0e0	0xf8000264c000	0x5ea000	ntoskrnl.exe	\SystemRoot\system32\ntoskrnl.exe	Disabled
0xffa4940	0xf80002603000	0x49000	hal.dll	\SystemRoot\system32\hal.dll	Disabled
```

Ο πυρήνας (`ntoskrnl.exe`) ξεκινά στη `0xf8000264c000`. Η διεύθυνση που διάλεξε το Volatility, η `0xf80002603000`, είναι η αρχή του `hal.dll`, του module που είναι φορτωμένο ακριβώς πριν από τον πυρήνα (`0xf80002603000 + 0x49000 = 0xf8000264c000`). Το Volatility ψάχνει την υπογραφή αποσφαλμάτωσης του πυρήνα. Ξεκινώντας από το `hal.dll` έπεσε πάνω στον πυρήνα που ακολουθεί και κράτησε τη λάθος αρχή. Από εκεί και πέρα διάβασε κάθε δομή του πυρήνα σε λάθος θέση. Έτσι εξηγούνται οι μηδέν επεξεργαστές και η άδεια λίστα διεργασιών.

> 📚 **Γιατί μας ενδιαφέρει;** Τα αυτόματα εργαλεία κάνουν υποθέσεις, και μια υπόθεση που αποτυγχάνει δεν βγάζει πάντα σφάλμα. Εδώ το Volatility δεν παραπονέθηκε: ανέφερε πυρήνα και επέστρεψε άδειο πίνακα. Ελέγχετε πάντα αν τα πρώτα αποτελέσματα στέκουν (ένα Windows έχει διεργασίες, επεξεργαστή και λογική έκδοση). Όταν κάτι δεν ταιριάζει, επιβεβαιώστε το με plugin που δουλεύει με άλλον τρόπο, όπως κάναμε με το `psscan`.

Τη σωστή διεύθυνση τη δίνουμε στο Volatility με αρχείο ρυθμίσεων. Πρώτα αποθηκεύουμε τις ρυθμίσεις που έφτιαξε μόνο του:

```
vol -f sample.mem --save-config config.json windows.info
```

Το `config.json` γράφει τη διεύθυνση του πυρήνα ως δεκαδικό αριθμό, σε δύο κλειδιά (`kernel.offset` και `kernel.layer_name.kernel_virtual_offset`). Μετατρέπουμε τις δύο διευθύνσεις με την Python και αντικαθιστούμε τη λάθος με τη σωστή:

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

Από εδώ και πέρα κάθε εντολή παίρνει και το `-c config.json`. Το `windows.info` δείχνει τώρα τον πυρήνα στη `0xf8000264c000`, 4 επεξεργαστές και έκδοση `15.7601` (Windows 7 SP1, build `7601.17514`), και το `windows.pslist` δουλεύει:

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

Για κάθε διεργασία βλέπουμε το αναγνωριστικό της (PID), το αναγνωριστικό της γονικής (PPID), το όνομα, τη θέση της δομής της στη μνήμη, τον αριθμό νημάτων (threads) και χειριστηρίων (handles) και τις ώρες έναρξης και τερματισμού.

> 🔤 **Γιατί μετράνε τα PIDs;** Κάθε διεργασία στα Windows έχει μοναδικό PID και γνωστό γονιό. Αν μια διεργασία με όνομα κοινού προγράμματος (π.χ. `svchost.exe`) έχει λάθος γονιό ή τρέχει από ύποπτη διαδρομή, έχουμε κλασικό σημάδι μεταμφίεσης (masquerading): το malware δανείζεται το όνομα ενός γνωστού προγράμματος για να μην τραβήξει την προσοχή.

Το `windows.pstree` δείχνει τις ίδιες διεργασίες ως δέντρο. Κάθε `*` σημαίνει ένα επίπεδο κάτω από τον γονιό. Έτσι βλέπουμε αμέσως ποιος ξεκίνησε ποιον και εντοπίζουμε διεργασίες που μεταμφιέζονται σε νόμιμες:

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

> 💡 **Συμβουλή ανάγνωσης:** Τα κανονικά προγράμματα των Windows έχουν προβλέψιμους γονείς, π.χ. οι υπηρεσίες ξεκινούν από το `services.exe`. Μια γνωστή διεργασία με ασυνήθιστο γονιό, ή ένα άγνωστο πρόγραμμα κάτω από διεργασία του συστήματος, θέλει διερεύνηση.

> 💡 Για μεγάλους πίνακες βοηθούν δύο πράγματα. Το `vol -r csv ... > out.csv` γράφει την έξοδο σε CSV, που ανοίγει σε λογιστικό φύλλο. Το `| Select-String "όνομα"` (PowerShell) ή `| grep "όνομα"` (Linux) κρατά μόνο τις γραμμές που σας ενδιαφέρουν.

### Απαρίθμηση δικτυακών συνδέσεων

Τις συνδέσεις και τις θύρες σε αναμονή τη στιγμή του dump τις δίνει το `windows.netscan`:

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

Βλέπουμε πρωτόκολλο, τοπική και απομακρυσμένη διεύθυνση και θύρα, κατάσταση, διεργασία-ιδιοκτήτη και ώρα δημιουργίας, κάτι σαν το `netstat` σε ζωντανό σύστημα. Το `netscan` σαρώνει όπως το `psscan`, γι' αυτό βρίσκει και συνδέσεις που έχουν κλείσει. Η σύνδεση `CLOSED` προς το `204.79.197.203:443` ανήκει στο `dllhost.exe` με PID 472. Στο `windows.pslist` η διεργασία αυτή έχει ώρα τερματισμού 15:04:04: τελείωσε ενώ το DumpIt (ξεκίνησε στις 15:03:59) έγραφε ακόμα το dump, αλλά τα ίχνη της έμεναν στη μνήμη.

> 📚 **Τι ψάχνουμε εδώ;** Συνδέσεις σε ύποπτες θύρες, εξερχόμενες συνδέσεις προς άγνωστες διευθύνσεις και διεργασίες που δεν έχουν λόγο να μιλούν στο δίκτυο.

### Απαρίθμηση μεταβλητών περιβάλλοντος

Τις μεταβλητές περιβάλλοντος κάθε διεργασίας τις δίνει το `windows.envars`. Εκεί μπορεί να φανούν μεταβλητές που όρισε κάποιο malware:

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

Με `--pid <PID>` βλέπετε τις μεταβλητές μίας μόνο διεργασίας.

> 📚 **Γιατί μετράνε οι μεταβλητές περιβάλλοντος;** Κάθε διεργασία κληρονομεί το περιβάλλον του γονιού της και το κρατά όσο τρέχει. Εκεί μπορεί να βρείτε κλειδιά, διευθύνσεις ή ασυνήθιστες τιμές που άφησε ένα κακόβουλο πρόγραμμα ή που έβαλε ένας χρήστης για να κρύψει πληροφορίες.

### Άλλα plugins

Το `vol -h` δείχνει όλα τα plugins και το `vol <plugin> -h` τις επιλογές ενός plugin:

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

Ολόκληρη η λίστα, με περιγραφή για κάθε plugin, βρίσκεται στην [τεκμηρίωση του Volatility 3](https://volatility3.readthedocs.io/en/latest/). Αν διαβάσετε παλιότερους οδηγούς γραμμένους για το Volatility 2, ο πίνακας δείχνει την αντιστοιχία:

| Volatility 2 | Volatility 3 |
|---|---|
| `imageinfo`, `kdbgscan` | `windows.info` |
| `pslist`, `psscan`, `pstree` | `windows.pslist`, `windows.psscan`, `windows.pstree` |
| `cmdline`, `envars`, `dlllist` | `windows.cmdline`, `windows.envars`, `windows.dlllist` |
| `netscan` | `windows.netscan` |
| `filescan`, `dumpfiles` | `windows.filescan`, `windows.dumpfiles` |
| `memdump` | `windows.memmap --dump` |
| `cmdscan`, `consoles` | `windows.cmdscan`, `windows.consoles` (μόνο σε νεότερα Windows, στα Windows 7 αποτυγχάνουν) |
| `hashdump` | `windows.hashdump` |
| `clipboard`, `iehistory` | Δεν υπάρχουν. Ψάχνουμε το κείμενο στη μνήμη της διεργασίας ή σε όλο το dump (δείτε τις υποδείξεις των ασκήσεων) |

> 💡 **Από πού να ξεκινήσετε:** `windows.pslist` και `windows.pstree` (τι έτρεχε), `windows.cmdline` (πώς ξεκίνησε κάθε πρόγραμμα), `windows.netscan` (ποιος μιλούσε με ποιον) και `windows.dlllist` (ποιες βιβλιοθήκες φόρτωσε κάθε διεργασία). Περάστε σε πιο εξειδικευμένα plugins αφού δείτε αυτές τις λίστες.

## Συμπέρασμα

Για να κλείσουμε, η εξεταστική μνήμης είναι μια ισχυρή τεχνική στον τομέα του ψηφιακού εντοπισμού αδικημάτων. Αναλύοντας ένα memory dump, μπορούμε να εξαγάγουμε πολύτιμες πληροφορίες όπως εκτελούμενες διεργασίες, δικτυακές συνδέσεις, μεταβλητές περιβάλλοντος και πολλά άλλα, τα οποία μπορούν να βοηθήσουν στον εντοπισμό της ρίζας του προβλήματος (root cause) ενός περιστατικού και να μας βοηθήσουν να διατηρήσουμε μια προληπτική προσέγγιση έναντι πιθανών περιστατικών ασφαλείας στο μέλλον.

Τέλος, ενώ έχουμε καλύψει μόνο τα βασικά, υπάρχουν πολλές άλλες μεθοδολογίες που δεν συζητήθηκαν σε αυτό το εργαστήριο, τις οποίες σας παρακαλώ να εξερευνήσετε μόνοι σας. Προτείνω ιδιαίτερα να δείτε το βιβλίο [The Art of Memory Forensics](https://www.amazon.com/Art-Memory-Forensics-Detecting-Malware/dp/1118825098) ως σημείο εκκίνησης. Επιπλέον, αν χρειάζεστε να εξασκήσετε τις δεξιότητές σας στην εξεταστική μνήμης, μπορείτε να δείτε το [MemLabs](https://github.com/stuxnet999/MemLabs), μια συλλογή εκπαιδευτικών εργαστηρίων σε στιλ CTF.

# Ασκήσεις

Εργάζεστε ως ανώτερος ερευνητής ψηφιακού εντοπισμού αδικημάτων για μια υπηρεσία πληροφοριών που ειδικεύεται στην έρευνα εγκληματιών του κυβερνοχώρου. Πρόσφατα, έκαναν σημαντική πρόοδο σε μια υπόθεση κατά μιας ομάδας ransomware διαβόητης και κατόρθωσαν να συλλάξουν αρκετά μέλη της ομάδας, συμπεριλαμβανομένου του αρχηγού της. Στη διάρκεια της σύλληψης, η ερευνητική ομάδα απέκτησε memory dumps από τον υπολογιστή καθενός από τα μέλη της συμμορίας.

Υπάρχει υποψία ότι ο αρχηγός χρησιμοποιούσε Windows 7 εκείνη την περίοδο και είχε κρύψει ορισμένες μυστικές πληροφορίες σχετικές με τις λειτουργίες της ομάδας στον υπολογιστή του. Ως ανώτερο στέλεχος της ερευνητικής ομάδας, η υπηρεσία πληροφοριών σας έχει εμπιστευτεί το memory dump του υπολογιστή του αρχηγού και σας έχει αναθέσει την εύρεση των μυστικών πληροφοριών, οι οποίες ενδέχεται να βρίσκονται στις ακόλουθες θέσεις:

- Μπορεί να έχουν αντιγραφεί στο πρόχειρο (clipboard).
- Μπορεί να έχουν αναζητηθεί στο Internet.
- Μπορεί να έχουν αποθηκευτεί σε μια μεταβλητή περιβάλλοντος (environment variable).
- Μπορεί να έχουν εκτελεστεί ως εντολή (command).
- Μπορεί να έχουν σχεδιαστεί με το MSPaint.

Οι μυστικές πληροφορίες που αναζητάτε έχουν τη μορφή μιας flag με μορφή `flag{xxxx}`, όπου το `xxxx` αντιπροσωπεύει ένα σύνολο αλφαριθμητικών χαρακτήρων που αποτελούν τη flag. Υπάρχουν συνολικά 5 flags που πρέπει να βρείτε. Καλή επιτυχία!

> 💡 **Υποδείξεις για το Volatility 3.** Το dump της άσκησης έχει το ίδιο πρόβλημα με το `sample.mem`: το `windows.pslist` μένει άδειο μέχρι να δώσετε στο Volatility τη σωστή διεύθυνση του πυρήνα. Βρείτε τη με το `windows.modscan` και διορθώστε το `config.json` όπως παραπάνω (σε αυτό το dump οι αριθμοί είναι άλλοι). Κάθε υπόθεση θέλει διαφορετική προσέγγιση:
>
> - Μεταβλητή περιβάλλοντος: `windows.envars`.
> - Εντολή: το `windows.cmdline` δείχνει πώς ξεκίνησε κάθε πρόγραμμα, όχι τι πληκτρολογήθηκε μέσα στο `cmd.exe`. Τα `windows.consoles` και `windows.cmdscan` δεν υποστηρίζουν Windows 7, οπότε ψάξτε τη μνήμη της διεργασίας `cmd.exe` με `windows.vadregexscan --pid <PID> --pattern <regex>`. Η κονσόλα κρατά το κείμενο σε UTF-16, όπου κάθε χαρακτήρα ακολουθεί ένα μηδενικό byte: π.χ. το `--pattern "e\x00c\x00h\x00o\x00"` βρίσκει το `echo`.
> - Αναζήτηση στο Internet: το Volatility 3 δεν έχει plugin για το ιστορικό του browser. Ψάξτε τη μνήμη των διεργασιών του Internet Explorer με το `windows.vadregexscan`.
> - MSPaint: εξαγάγετε τη μνήμη του `mspaint.exe` με `windows.memmap --pid <PID> --dump` και ανοίξτε το `.dmp` στο GIMP ως *Raw image data*. Αλλάζετε πλάτος και offset μέχρι να φανεί η ζωγραφιά.
> - Πρόχειρο: το Volatility 3 δεν έχει plugin για το clipboard. Το περιεχόμενό του βρίσκεται στη μνήμη του πυρήνα, έξω από κάθε διεργασία, οπότε ψάξτε κείμενο σε όλο το dump: `strings` στο Linux (`strings -el` για UTF-16) ή το [Strings](https://learn.microsoft.com/sysinternals/downloads/strings) της Sysinternals στα Windows.

Το memory dump μπορεί να ληφθεί από το [https://drive.google.com/file/d/1Gm7huRq0aa1is1dv0LqJcABcRYlS-Sqn/view?usp=sharing](https://drive.google.com/file/d/1Gm7huRq0aa1is1dv0LqJcABcRYlS-Sqn/view?usp=sharing).
