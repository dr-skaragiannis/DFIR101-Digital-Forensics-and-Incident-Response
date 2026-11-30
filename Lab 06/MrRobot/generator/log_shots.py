"""Run the EV03 analysis commands (Get-WinEvent on the EVTX, grep/awk on the Linux logs) and render their real output."""
import os, subprocess, sys
from PIL import Image, ImageDraw, ImageFont

EV, OUT = os.path.abspath(sys.argv[1]), sys.argv[2]
BASH = r"C:\Program Files\Git\bin\bash.exe"


def render(name, title, lines, maxw=210):
    lines = [l[:maxw] for l in lines]
    fnt = ImageFont.truetype("consola.ttf", 15)
    w = min(1910, max(80, max(len(l) for l in lines) + 2) * 8 + 24)
    im = Image.new("RGB", (w, 40 + 19 * (len(lines) + 1)), (12, 12, 12))
    d = ImageDraw.Draw(im)
    d.rectangle((0, 0, w, 28), fill=(40, 40, 40))
    d.text((10, 6), title, font=fnt, fill=(220, 220, 220))
    for i, l in enumerate(lines):
        d.text((10, 38 + i * 19), l, font=fnt, fill=(90, 220, 120) if l.startswith(("PS>", "$ ")) else (215, 215, 215))
    im.save(os.path.join(OUT, name))
    print("saved", name)


def ps(cmd, shown):
    r = subprocess.run(["powershell", "-NoProfile", "-Command", "$ErrorActionPreference='Stop'; " + cmd], capture_output=True, text=True, timeout=180)
    return ["PS> " + shown] + (r.stdout + r.stderr).rstrip().splitlines()


def sh(cmd):
    r = subprocess.run([BASH, "-lc", f"cd '{EV.replace(os.sep, '/')}' && {cmd}"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
    return ["$ " + cmd] + (r.stdout + r.stderr).rstrip().splitlines()


SEC = os.path.join(EV, "CS30", "Security.evtx")
SYS = os.path.join(EV, "CS30", "System.evtx")
UTC = "@{n='TimeUTC';e={$_.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')}}"
render("L02_winevent_1102_log_cleared.png", "Get-WinEvent - Security.evtx: first record / 1102",
       ps(f"$e=Get-WinEvent -Path '{SEC}' -Oldest -MaxEvents 1; $e | Select {UTC},Id,RecordId | ft -auto | Out-String -Width 200; $e.Message",
          "$e = Get-WinEvent -Path .\\CS30\\Security.evtx -Oldest -MaxEvents 1; $e | select TimeUTC,Id,RecordId; $e.Message"))
render("L03_winevent_7045_services.png", "Get-WinEvent - System.evtx: 7045 service installs, 7031/7036, 1074",
       ps(f"Get-WinEvent -Path '{SYS}' -Oldest | ? {{ $_.Id -in 7045,7031,1074 -or ($_.Id -eq 7036 -and $_.Message -match 'WinHelper') }} | Select {UTC},Id,@{{n='Message';e={{($_.Message -replace '\\s+',' ').Substring(0,[Math]::Min(150,($_.Message -replace '\\s+',' ').Length))}}}} | ft -auto -wrap | Out-String -Width 220",
          "Get-WinEvent -Path .\\CS30\\System.evtx -Oldest | ? { $_.Id -in 7045,7031,1074 -or ($_.Id -eq 7036 -and $_.Message -match 'WinHelper') } | select TimeUTC,Id,Message"))
render("L04_winevent_4720_4732_backdoor_account.png", "Get-WinEvent - account creation / group change",
       ps(f"Get-WinEvent -Path '{SEC}' -FilterXPath '*[System[(EventID=4720 or EventID=4732)]]' -Oldest | % {{ '--- ' + $_.TimeCreated.ToUniversalTime().ToString('s') + 'Z  EventID ' + $_.Id; ($_.Message -split \"`n\" | ? {{ $_ -match 'Account Name|Security ID|Group Name|Group Domain|SAM Account' }}) -join \"`n\" }}",
          "Get-WinEvent -Path .\\CS30\\Security.evtx -FilterXPath '*[System[(EventID=4720 or EventID=4732)]]'"))
render("L05_winevent_4624_rdp_ealderson.png", "Get-WinEvent - RDP (LogonType 10) logons and special privileges",
       ps(f"Get-WinEvent -Path '{SEC}' -FilterXPath \"*[System[(EventID=4624 or EventID=4672 or EventID=4634)] and EventData[Data[@Name='TargetUserName']='ealderson' or Data[@Name='SubjectUserName']='ealderson' or Data[@Name='LogonType']='10']]\" -Oldest | % {{ $x=[xml]$_.ToXml(); $d=@{{}}; $x.Event.EventData.Data | % {{ $d[$_.Name]=$_.'#text' }}; '{{0}}Z  {{1}}  user={{2}}{{3}}\\{{4}}  type={{5}}  src={{6}}  ws={{7}}  logonId={{8}}' -f $_.TimeCreated.ToUniversalTime().ToString('s'), $_.Id, $d.TargetDomainName, $d.SubjectDomainName, ($d.TargetUserName + $d.SubjectUserName), $d.LogonType, $d.IpAddress, $d.WorkstationName, ($d.TargetLogonId + $d.SubjectLogonId) }}",
          "Get-WinEvent -Path .\\CS30\\Security.evtx -FilterXPath \"*[System[(EventID=4624 or EventID=4672 or EventID=4634)] and EventData[...'ealderson' or LogonType='10']]\" | <EventData fields>"))
render("L06_winevent_4688_4663_tampering.png", "Get-WinEvent - 4688 process creation (command line) + 4663 file writes by ALLSAFE\\ealderson",
       ps(f"Get-WinEvent -Path '{SEC}' -FilterXPath \"*[System[(EventID=4688 or EventID=4663)] and EventData[Data[@Name='SubjectUserName']='ealderson']]\" -Oldest | % {{ $x=[xml]$_.ToXml(); $d=@{{}}; $x.Event.EventData.Data | % {{ $d[$_.Name]=$_.'#text' }}; if($_.Id -eq 4688){{ '{{0}}Z  4688  {{1}}' -f $_.TimeCreated.ToUniversalTime().ToString('s'), $d.CommandLine }} else {{ '{{0}}Z  4663  WriteData  {{1}}  by {{2}}' -f $_.TimeCreated.ToUniversalTime().ToString('s'), $d.ObjectName, $d.ProcessName }} }}",
          "Get-WinEvent -Path .\\CS30\\Security.evtx -FilterXPath \"*[System[(EventID=4688 or EventID=4663)] and EventData[Data[@Name='SubjectUserName']='ealderson']]\""))
render("L07_cs30_conn_vs_firewall.png", "CS30 connection log (edited) vs perimeter firewall ecorp-fw01",
       sh("grep -n 'svchost32' CS30/cs30_conn.log") + [""] + sh("grep 'SRC=10.31.7.30 ' ecorp-fw01/kern.log | grep -v 'DPT=1433' | cut -c1-175") + [""] +
       sh("grep -c 'FW-IN-SYN-LIMIT' ecorp-fw01/kern.log"))
A = "ecorp-web01/var/log/apache2/access.log"
render("L08_apache_ddos_stats.png", "Apache access.log - DDoS profile",
       sh(f"awk '{{print substr($4,2,17)}}' {A} | sort | uniq -c | sort -rn | head -5") + [""] +
       sh(f"awk '$4 >= \"[14/Apr/2015:23:55\" || $4 ~ /15\\/Apr\\/2015:00:[0-3]/ {{print $1}}' {A} | sort -u | wc -l") + [""] +
       sh(f"awk '{{print $9}}' {A} | sort | uniq -c | sort -rn") + [""] +
       sh(f"grep '15/Apr/2015:00:' {A} | awk -F'\"' '{{print $6}}' | sort | uniq -c | sort -rn | head -4") + [""] +
       sh(f"head -1 ecorp-web01/var/log/apache2/error.log | cut -c1-170"))
render("L09_apache_sqlmap_sqli.png", "Apache access.log - SQL injection from 203.0.113.22 (sqlmap)",
       sh(f"grep 'sqlmap' {A} | awk '{{print $1}}' | sort | uniq -c") + [""] +
       sh(f"grep 'sqlmap' {A} | awk '{{print $4, $7, $9}}' | cut -c1-200") + [""] +
       sh("grep -h 'search.php on line' ecorp-web01/var/log/apache2/error.log | cut -c1-200"))
render("L10_mysql_general_log.png", "MySQL general log (mysql.log) - injected queries and dump",
       sh("grep -E 'UNION|admin_users|customer_accounts|ir_admin|media|Connect|Quit' ecorp-web01/var/log/mysql/mysql.log | cut -c1-205") + [""] +
       sh("cat ecorp-web01/var/log/mysql/error.log | head -3"))
render("L11_apache_webshell_commands.png", "Apache access.log - admin login, upload and webshell commands",
       sh(f"grep '{'203.0.113.22'}' {A} | grep -v sqlmap | awk '{{print $4, $6, $7, $9}}' | sed 's/%20/ /g;s/%27/\\x27/g;s/%7C/|/g;s/%3E/>/g;s/%21/!/g'"))
render("L12_authlog_ssh_backdoor.png", "auth.log - brute force, successful login, backdoor user",
       sh("grep 'Failed password' ecorp-web01/var/log/auth.log | wc -l") +
       sh("grep 'Failed password' ecorp-web01/var/log/auth.log | grep -oE 'from [0-9.]+' | sort | uniq -c | sort -rn | head -3") + [""] +
       sh("grep -E 'Accepted|useradd|sudo: +deploy|passwd\\[|disconnect' ecorp-web01/var/log/auth.log"))
render("L13_syslog_synflood_cron.png", "syslog + .bash_history - SYN flood and persistence",
       sh("grep -E 'SYN flooding|conntrack' ecorp-web01/var/log/syslog | head -4") + [""] +
       sh("grep -E 'crontab|RELOAD|ecorp-sync' ecorp-web01/var/log/syslog") + [""] + sh("cat ecorp-web01/home/deploy/.bash_history"))
render("L14_ip_correlation.png", "Cross-source correlation of 203.0.113.22 and 198.51.100.84",
       sh("grep -rlc '203.0.113.22' . | sort") + [""] + sh("grep -rc '198.51.100.84' . | grep -v ':0$'"))
