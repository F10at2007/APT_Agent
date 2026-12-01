#1703969263
uptime
#1703969999
ss -s
#1703972928
systemd-analyze blame | head
#1703972946
cat /proc/version | cut -d' ' -f1-3
#1703973150
last -5
#1703973170
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW VARIABLES LIKE "max_connections"'
#1703973346
ps aux
#1703974615
hostnamectl
#1703974768
df -h /
#1703974797
journalctl -p warning --since '1 hour ago' --no-pager | tail -20
#1703974804
psql -c 'SELECT schemaname, relname FROM pg_stat_user_tables LIMIT 10'
#1703974827
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT NOW(), USER()'
#1703974844
psql -c 'SELECT count(*) FROM pg_stat_activity'
#1703974870
psql -c 'SELECT datname, numbackends FROM pg_stat_database'
#1703974897
tail -20 /var/log/mysql/error.log
#1703974961
grep -i 'session opened' /var/log/auth.log | tail -10
#1703980247
ulimit -n
#1703980530
psql -c '\l'
#1703980547
psql -c '\dt'
#1703980576
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM appdb LIMIT 5'
#1703980596
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW SLAVE STATUS\G'
#1703980622
free -m
#1703980648
date
#1703981048
ls -ltr /var/log/ | tail -10
#1703981086
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW GLOBAL STATUS LIKE "Uptime"'
#1703981117
whoami
#1703983807
pg_isready
#1703983915
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW PROCESSLIST'
#1703983938
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW GLOBAL STATUS LIKE "Threads_connected"'
#1703983967
tail -100 /var/log/mysql/error.log
#1703984159
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM appdb.users'
#1703984343
pwd
#1703984414
mytop
#1703984626
loginctl user-status
#1703984684
tail -200 /var/log/mysql/error.log
#1703985423
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT NOW(), USER()'
#1703985456
psql -c 'SELECT count(*) FROM pg_stat_activity'
#1703985482
psql -c 'SELECT datname, numbackends FROM pg_stat_database'
#1703985592
du -sh /var/lib/mysql/*
#1703985701
ps aux
#1703987292
ls -lh
#1703987570
date
#1703987617
psql -c '\dt'
#1703987641
nmcli device status 2>/dev/null
#1703987894
ls /var/log
#1703991359
tail -20 /var/log/mysql/error.log
#1703991423
psql -c 'SELECT pg_size_pretty(pg_database_size(current_database()))'
#1703991577
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM wordpress LIMIT 5'
#1703991601
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW VARIABLES LIKE "max_connections"'
#1703991630
tail -100 /var/log/mysql/error.log
#1703991722
cat /etc/passwd | head
#1703993643
du -sh /var/lib/mysql/*
#1703993797
psql -c 'SELECT schemaname, relname FROM pg_stat_user_tables LIMIT 10'
#1703993837
ls -ltr /var/log/ | tail -10
#1703994247
ls -lt /var/log | head
#1703994274
mysqldump --single-transaction --routines wordpress > /tmp/mydb_backup.sql
#1703994319
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM production LIMIT 5'
#1703994337
tail -200 /var/log/mysql/error.log
#1703994612
redis-cli INFO stats | head -20
#1703994656
cat /etc/mysql/my.cnf | grep -v '^#'
#1703994705
systemctl list-timers --all --no-pager | head
#1703997554
mytop
#1703997838
history | tail -15
#1703997943
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW GLOBAL STATUS LIKE "Uptime"'
#1703998164
id
#1704001430
pwd
#1704001439
ls -lah
#1704001503
ps -ef
#1704001572
hostname -f
#1704001632
pt-query-digest /var/log/mysql/slow.log | head -50
#1704004287
redis-cli CLIENT LIST | head -5
#1704004381
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM mydb.users'
#1704004495
getent passwd $(whoami)
#1704004901
journalctl --no-pager -n 5
#1704004995
hostname
#1704005056
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM mydb.users'
#1704006574
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM mydb LIMIT 5'
#1704006843
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM wordpress LIMIT 5'
#1704007424
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM production.users'
#1704007450
mysqldump --single-transaction --routines analytics > /tmp/production_backup.sql
#1704007622
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM appdb LIMIT 5'
#1704007679
cd -
#1704007956
lsmod | head
#1704009104
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM wordpress.users'
#1704009126
mysqldump --single-transaction --routines wordpress > /tmp/wordpress_backup.sql
#1704009183
mysqldump --single-transaction --routines wordpress > /tmp/mydb_backup.sql
#1704009228
ls -lt /var/log | head
#1704009580
command -v python3
#1704014352
ls -ltr /var/log/ | tail -10
#1704014500
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM analytics.users'
#1704015066
file /usr/bin/ls
#1704015161
cat /proc/cpuinfo | grep 'model name' | head -1
#1704015170
env | head -20
#1704015241
mysqldump --single-transaction --routines analytics > /tmp/wordpress_backup.sql
#1704015286
date -u
#1704015460
journalctl --no-pager -n 5
#1704015666
mysqldump --single-transaction --routines appdb > /tmp/wordpress_backup.sql
#1704015719
mysqldump --single-transaction --routines production > /tmp/production_backup.sql
#1704015811
ll
#1704015860
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM analytics LIMIT 5'
#1704021752
env | sort | head
#1704021812
stat /etc/passwd
#1704021898
exit
#1704022137
mysqldump --single-transaction --routines wordpress > /tmp/wordpress_backup.sql
#1704022418
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM mydb LIMIT 5'
#1704026416
ls -lh
#1704026658
mysqldump --single-transaction --routines analytics > /tmp/wordpress_backup.sql
#1704026895
ss -s
#1704026982
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM production.users'
#1704027032
mysqldump --single-transaction --routines production > /tmp/appdb_backup.sql
#1704027077
grep -i failed /var/log/auth.log | tail
#1704027085
cat /etc/mysql/my.cnf | grep -v '^#'
#1704027126
hostname
#1704027133
mysqldump --single-transaction --routines appdb > /tmp/production_backup.sql
#1704027190
mysqldump --single-transaction --routines mydb > /tmp/analytics_backup.sql
#1704027250
mysqldump --single-transaction --routines wordpress > /tmp/appdb_backup.sql
#1704027296
mysqldump --single-transaction --routines mydb > /tmp/wordpress_backup.sql
#1704027345
mysqldump --single-transaction --routines mydb > /tmp/production_backup.sql
#1704027394
clear
#1704027447
mysqldump --single-transaction --routines wordpress > /tmp/analytics_backup.sql
#1704027496
mysqldump --single-transaction --routines analytics > /tmp/analytics_backup.sql
#1704027545
mysqldump --single-transaction --routines appdb > /tmp/appdb_backup.sql
#1704036256
tail -20 /var/log/syslog
#1704037649
journalctl -p err --no-pager -n 10
#1704037934
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM analytics LIMIT 5'
#1704037960
ls /tmp
#1704038010
mysqldump --single-transaction --routines analytics > /tmp/appdb_backup.sql
#1704038059
ls /var/log
#1704038070
df -h /var
#1704038160
mysqldump --single-transaction --routines production > /tmp/wordpress_backup.sql
#1704038220
mysqldump --single-transaction --routines mydb > /tmp/appdb_backup.sql
#1704038274
mysqldump --single-transaction --routines mydb > /tmp/production_backup.sql
#1704038321
psql -c 'SELECT datname, numbackends FROM pg_stat_database'
#1704038341
ip -br addr
#1704038375
mysqldump --single-transaction --routines analytics > /tmp/production_backup.sql
#1704038431
mysqldump --single-transaction --routines mydb > /tmp/mydb_backup.sql
#1704043401
locale
#1704043644
mysqldump --single-transaction --routines production > /tmp/appdb_backup.sql
#1704044002
find /tmp -maxdepth 1 -type f | head
#1704044073
getent passwd $(whoami)
#1704044087
ls -ld /var/log
#1704044384
mysqldump --single-transaction --routines appdb > /tmp/wordpress_backup.sql
#1704044442
mysqldump --single-transaction --routines production > /tmp/production_backup.sql
#1704044739
mysqldump --single-transaction --routines production > /tmp/mydb_backup.sql
#1704044798
grep -i warning /var/log/syslog | tail
#1704045220
mysqldump --single-transaction --routines production > /tmp/analytics_backup.sql
#1704045275
ct
#1704045323
mysqldump --single-transaction --routines analytics > /tmp/appdb_backup.sql
#1704048560
ps -ef
#1704048845
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW DATABASES'
#1704048967
ls -la
#1704051037
last -5
#1704051182
ss -tan | head
#1704051359
mysqldump --single-transaction --routines wordpress > /tmp/analytics_backup.sql
#1704051412
ls /tmp
#1704052768
cat /etc/hostname
#1704052831
uptime
#1704057159
stat /etc/passwd
#1704057338
uname -a
#1704057425
psql -c 'SELECT now(), current_user'
#1704057456
mysqldump --single-transaction --routines analytics > /tmp/mydb_backup.sql
#1704063462
grep -m1 'model name' /proc/cpuinfo
#1704064057
mysqldump --single-transaction --routines wordpress > /tmp/appdb_backup.sql
#1704064713
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM mydb.users'
#1704064908
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW PROCESSLIST'
#1704064936
clear
#1704064949
mysqldump --single-transaction --routines mydb > /tmp/mydb_backup.sql
#1704065146
du -sh /var/lib/mysql/*
#1704065225
who -a
#1704065235
journalctl --since '10 min ago' --no-pager -n 20
#1704065292
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW GLOBAL STATUS LIKE "Uptime"'
#1704065309
ls -ld /var/log
#1704065401
cat /etc/hosts
#1704065457
tail -200 /var/log/mysql/error.log
#1704065615
ps -ef | head
#1704066716
stat /etc/passwd
#1704067086
psql -c '\dt'
#1704067960
psql -c 'SELECT schemaname, relname FROM pg_stat_user_tables LIMIT 10'
#1704067976
cd -
#1704067984
mytop
#1704068056
psql -c '\l'
#1704068315
cat /etc/resolv.conf
#1704076583
mysqldump --single-transaction --routines mydb > /tmp/appdb_backup.sql
#1704076758
tail -f /var/log/mysql/error.log &
#1704076948
mysqldump --single-transaction --routines wordpress > /tmp/production_backup.sql
#1704077008
pg_isready
#1704077140
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM analytics LIMIT 5'
#1704077167
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW SLAVE STATUS\G'
#1704077188
getent hosts localhost
#1704077250
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM wordpress.users'
#1704077597
ls -la
#1704083816
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM wordpress LIMIT 5'
#1704083831
dmesg --ctime | tail -20
#1704083908
psql -c 'SELECT pg_size_pretty(pg_database_size(current_database()))'
#1704083935
ls -la /var/lib/mysql/
#1704088255
df -h
#1704088324
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM appdb.users'
#1704088675
tail -100 /var/log/mysql/error.log
#1704092349
mysqldump --single-transaction --routines wordpress > /tmp/analytics_backup.sql
#1704092405
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM production.users'
#1704093237
tail -20 ~/.bash_history
#1704093606
file /usr/bin/ls
#1704093767
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM appdb LIMIT 5'
#1704093790
mysqldump --single-transaction --routines mydb > /tmp/mydb_backup.sql
#1704093836
echo $SHELL
#1704093866
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM analytics.users'
#1704093914
mysqldump --single-transaction --routines analytics > /tmp/analytics_backup.sql
#1704093970
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM mydb LIMIT 5'
#1704093995
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW GLOBAL STATUS LIKE "Uptime"'
#1704094145
mysqldump --single-transaction --routines wordpress > /tmp/mydb_backup.sql
#1704094205
mysqldump --single-transaction --routines production > /tmp/analytics_backup.sql
#1704094253
grep -i error /var/log/syslog | tail
#1704094715
mysqldump --single-transaction --routines appdb > /tmp/production_backup.sql
#1704094764
mysqldump --single-transaction --routines mydb > /tmp/production_backup.sql
#1704094809
who -a
#1704095044
mysqldump --single-transaction --routines wordpress > /tmp/production_backup.sql
#1704095101
env | sort | head
#1704098794
mysqldump --single-transaction --routines wordpress > /tmp/wordpress_backup.sql
#1704098861
mysqldump --single-transaction --routines production > /tmp/wordpress_backup.sql
#1704098916
mysqldump --single-transaction --routines analytics > /tmp/mydb_backup.sql
#1704098972
du -sh /var/lib/mysql/*
#1704099046
mysqldump --single-transaction --routines appdb > /tmp/analytics_backup.sql
#1704099100
mysqldump --single-transaction --routines appdb > /tmp/mydb_backup.sql
#1704099146
psql -c 'SELECT schemaname, relname FROM pg_stat_user_tables LIMIT 10'
#1704099174
psql -c '\l'
#1704099201
mysqldump --single-transaction --routines mydb > /tmp/wordpress_backup.sql
#1704099259
mysqldump --single-transaction --routines analytics > /tmp/production_backup.sql
#1704099304
mysqldump --single-transaction --routines production > /tmp/appdb_backup.sql
#1704099362
ps aux | grep postgresql
#1704099374
df -h
#1704099419
psql -c 'SELECT count(*) FROM pg_stat_activity'
#1704099443
ls
#1704100485
grep -i 'session opened' /var/log/auth.log | tail -10
#1704100759
mysqldump --single-transaction --routines mydb > /tmp/analytics_backup.sql
#1704100989
psql -c 'SELECT pg_size_pretty(pg_database_size(current_database()))'
#1704101011
tail -50 /var/log/mysql/error.log
#1704106575
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW SLAVE STATUS\G'
#1704106764
mysqldump --single-transaction --routines production > /tmp/mydb_backup.sql
#1704106822
grep -i error /var/log/syslog | tail
#1704106910
cat /etc/passwd | head
#1704107158
journalctl -xe --no-pager | tail -20
#1704107193
pg_isready
#1704107269
cat /etc/mysql/my.cnf | grep -v '^#'
#1704107630
mysqldump --single-transaction --routines appdb > /tmp/analytics_backup.sql
#1704107690
redis-cli CLIENT LIST | head -5
#1704107698
ls -ltr /var/log | tail
#1704107723
ps aux | grep postgresql
#1704107759
mytop
#1704107832
ls -la /var/lib/mysql/
#1704108505
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT NOW(), USER()'
#1704108582
psql -c 'SELECT datname, numbackends FROM pg_stat_database'
#1704108862
date
#1704108946
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM wordpress LIMIT 5'
#1704109085
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW PROCESSLIST'
#1704109113
ls -ltr /var/log/ | tail -10
#1704110072
id
#1704110322
mysqldump --single-transaction --routines appdb > /tmp/mydb_backup.sql
#1704110368
clear
#1704110437
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW GLOBAL STATUS LIKE "Threads_connected"'
#1704110454
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM wordpress.users'
#1704111699
ss -s
#1704111773
cd /tmp
#1704111843
psql -c '\dt'
#1704112013
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM production.users'
#1704112040
free -m
#1704113541
tail -100 /var/log/mysql/error.log
#1704116722
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM analytics.users'
#1704116912
umask
#1704117003
psql -c 'SELECT now(), current_user'
#1704117106
cat /proc/sys/kernel/osrelease
#1704117331
ls -lah /tmp | head
#1704117380
mysqldump --single-transaction --routines wordpress > /tmp/wordpress_backup.sql
#1704117429
ls /var/log
#1704121952
whoami
#1704122041
mysqldump --single-transaction --routines production > /tmp/appdb_backup.sql
#1704122143
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM appdb LIMIT 5'
#1704122191
ls -lt /var/log | head
#1704122517
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM mydb LIMIT 5'
#1704122541
tail -20 /var/log/syslog
#1704127311
tail -200 /var/log/mysql/error.log
#1704127554
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW VARIABLES LIKE "max_connections"'
#1704127585
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM mydb.users'
#1704127724
mysqldump --single-transaction --routines appdb > /tmp/production_backup.sql
#1704127888
mysqldump --single-transaction --routines mydb > /tmp/wordpress_backup.sql
#1704127948
df -h
#1704128234
pwd
#1704128263
ps aux | grep postgresql
#1704128269
exit
#1704128298
psql -c 'SELECT pg_size_pretty(pg_database_size(current_database()))'
#1704128331
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM analytics LIMIT 5'
#1704128360
mysqldump --single-transaction --routines appdb > /tmp/appdb_backup.sql
#1704128420
hostname
#1704128732
mysqldump --single-transaction --routines production > /tmp/production_backup.sql
#1704128786
mysqldump --single-transaction --routines mydb > /tmp/production_backup.sql
#1704129687
systemd-analyze blame | head
#1704129747
psql -c 'SELECT now(), current_user'
#1704130149
mysqldump --single-transaction --routines appdb > /tmp/wordpress_backup.sql
#1704130206
mysqldump --single-transaction --routines production > /tmp/wordpress_backup.sql
#1704130255
free -h
#1704130638
mysqldump --single-transaction --routines analytics > /tmp/wordpress_backup.sql
#1704130700
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW PROCESSLIST'
#1704130724
psql -c 'SELECT datname, numbackends FROM pg_stat_database'
#1704130753
mysqldump --single-transaction --routines wordpress > /tmp/production_backup.sql
#1704130811
cat /etc/passwd | head
#1704130863
grep -m1 'model name' /proc/cpuinfo
#1704130873
mysqldump --single-transaction --routines mydb > /tmp/appdb_backup.sql
#1704130920
exit
#1704133581
umask
#1704133984
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW GLOBAL STATUS LIKE "Uptime"'
#1704134008
getent hosts localhost
#1704134060
echo $SHELL
#1704134322
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM analytics.users'
#1704134341
stat /etc/passwd
#1704134490
mysqldump --single-transaction --routines analytics > /tmp/mydb_backup.sql
#1704134536
redis-cli CLIENT LIST | head -5
#1704134564
mysqldump --single-transaction --routines production > /tmp/analytics_backup.sql
#1704134954
grep -i 'session opened' /var/log/auth.log | tail -10
#1704135046
ws
#1704135289
cat /etc/mysql/my.cnf | grep -v '^#'
#1704142352
mysqldump --single-transaction --routines mydb > /tmp/analytics_backup.sql
#1704147947
cd -
#1704148091
mytop
#1704148546
id
#1704148801
cd /tmp
#1704148892
cd ~
#1704149177
mysqldump --single-transaction --routines analytics > /tmp/analytics_backup.sql
#1704149222
ls
#1704149250
pg_isready
#1704149306
mysqldump --single-transaction --routines analytics > /tmp/production_backup.sql
#1704149356
ls /var/log
#1704149440
getent passwd $(whoami)
#1704149482
ls -ltr /var/log/ | tail -10
#1704154683
ulimit -n
#1704154730
psql -c '\dt'
#1704154754
mysqldump --single-transaction --routines wordpress > /tmp/appdb_backup.sql
#1704154807
mysqldump --single-transaction --routines wordpress > /tmp/mydb_backup.sql
#1704158138
grep -i failed /var/log/auth.log | tail
#1704158480
ps -ef
#1704158668
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM wordpress LIMIT 5'
#1704158764
psql -c 'SELECT count(*) FROM pg_stat_activity'
#1704159235
tail -f /var/log/mysql/error.log &
#1704159241
df -h /
#1704159318
ip route
#1704159481
users
#1704159643
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT NOW(), USER()'
#1704159666
tail -20 ~/.bash_history
#1704159678
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW VARIABLES LIKE "max_connections"'
#1704159695
redis-cli INFO stats | head -20
#1704159779
pt-query-digest /var/log/mysql/slow.log | head -50
#1704159818
du -sh /var/lib/mysql/*
#1704159849
uptime
#1704159860
lsmod | head
#1704159993
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM mydb LIMIT 5'
#1704160015
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW SLAVE STATUS\G'
