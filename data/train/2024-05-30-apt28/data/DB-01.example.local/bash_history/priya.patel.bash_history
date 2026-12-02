#1716999591
uptime
#1717000073
free -h
#1717000886
journalctl -p warning --since '1 hour ago' --no-pager | tail -20
#1717000894
psql -c 'SELECT pg_size_pretty(pg_database_size(current_database()))'
#1717000928
psql -c '\l'
#1717000952
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM production.users'
#1717000976
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM wordpress LIMIT 5'
#1717001003
redis-cli INFO stats | head -20
#1717002132
psql -c 'SELECT schemaname, relname FROM pg_stat_user_tables LIMIT 10'
#1717004750
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT NOW(), USER()'
#1717004850
psql -c 'SELECT count(*) FROM pg_stat_activity'
#1717005017
psql -c 'SELECT datname, numbackends FROM pg_stat_database'
#1717005049
tail -100 /var/log/mysql/error.log
#1717005061
ls -la /var/lib/mysql/
#1717005095
exit
#1717005163
ls -lah /tmp | head
#1717005220
ls -ltr /var/log | tail
#1717006303
timedatectl
#1717006378
ss -s
#1717006986
systemctl --failed --no-pager
#1717007162
pt-query-digest /var/log/mysql/slow.log | head -50
#1717007171
ps aux
#1717007243
ip -br addr
#1717007252
users
#1717007296
du -sh /var/lib/mysql/*
#1717007705
cat /etc/mysql/my.cnf | grep -v '^#'
#1717007770
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW VARIABLES LIKE "max_connections"'
#1717007787
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW GLOBAL STATUS LIKE "Threads_connected"'
#1717007810
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM analytics LIMIT 5'
#1717007830
tail -f /var/log/mysql/error.log &
#1717008491
cat /etc/resolv.conf
#1717008720
mysqldump --single-transaction --routines wordpress > /tmp/wordpress_backup.sql
#1717008889
psql -c 'SELECT now(), current_user'
#1717008954
uname -a
#1717011740
pg_isready
#1717011777
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW PROCESSLIST'
#1717011797
tail -20 /var/log/mysql/error.log
#1717011971
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW SLAVE STATUS\G'
#1717011992
psql -c 'SELECT schemaname, relname FROM pg_stat_user_tables LIMIT 10'
#1717012013
redis-cli INFO stats | head -20
#1717012380
cat /etc/hosts
#1717012452
psql -c '\dt'
#1717012477
stat /etc/passwd
#1717012521
tail -50 /var/log/mysql/error.log
#1717012530
ls /tmp
#1717012613
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT NOW(), USER()'
#1717012679
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW GLOBAL STATUS LIKE "Uptime"'
#1717012754
df -h
#1717012776
ip route get 8.8.8.8
#1717012852
ps -ef
#1717021411
hostnamectl
#1717021716
ss -s
#1717021791
systemctl --failed --no-pager
#1717021916
redis-cli CLIENT LIST | head -5
#1717021958
ulimit -n
#1717021985
ls -la /var/lib/mysql/
#1717022005
clear
#1717022126
users
#1717022187
ls -ld /var/log
#1717022340
mytop
#1717022366
hostname -f
#1717022440
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM wordpress LIMIT 5'
#1717022460
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM analytics.users'
#1717022476
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW GLOBAL STATUS LIKE "Threads_connected"'
#1717022493
du -sh /var/lib/mysql/*
#1717022809
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW PROCESSLIST'
#1717022837
tail -50 /var/log/mysql/error.log
#1717022859
cd /var/log
#1717026794
pg_isready
#1717026935
tail -20 /var/log/mysql/error.log
#1717027700
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW SLAVE STATUS\G'
#1717027723
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW GLOBAL STATUS LIKE "Uptime"'
#1717027745
tail -200 /var/log/mysql/error.log
#1717027805
tail -100 /var/log/mysql/error.log
#1717027924
cat /proc/cpuinfo | grep 'model name' | head -1
#1717028218
psql -c '\l'
#1717028233
w
#1717028324
psql -c 'SELECT now(), current_user'
#1717028356
nmcli device status 2>/dev/null
#1717028402
journalctl -p err --no-pager -n 10
#1717028813
psql -c 'SELECT pg_size_pretty(pg_database_size(current_database()))'
#1717028847
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM mydb LIMIT 5'
#1717033780
pt-query-digest /var/log/mysql/slow.log | head -50
#1717033981
cat /proc/version | cut -d' ' -f1-3
#1717034291
cat /etc/issue
#1717034414
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW DATABASES'
#1717039449
tail -200 /var/log/mysql/error.log
#1717039516
mysqldump --single-transaction --routines mydb > /tmp/mydb_backup.sql
#1717039670
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM analytics.users'
#1717039700
mysqldump --single-transaction --routines appdb > /tmp/production_backup.sql
#1717039747
mysqldump --single-transaction --routines appdb > /tmp/analytics_backup.sql
#1717044641
cd -
#1717044953
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM appdb.users'
#1717045058
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM production.users'
#1717045084
ls -la
#1717045169
ps -ef | head
#1717048588
ls -ltr /var/log | tail
#1717048708
ss -s
#1717049789
mysqldump --single-transaction --routines analytics > /tmp/production_backup.sql
#1717049843
journalctl --no-pager -n 5
#1717049970
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM production LIMIT 5'
#1717049987
mysqldump --single-transaction --routines production > /tmp/mydb_backup.sql
#1717050046
ss -tan | head
#1717050313
mysqldump --single-transaction --routines mydb > /tmp/mydb_backup.sql
#1717050358
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM analytics LIMIT 5'
#1717050381
journalctl --since '10 min ago' --no-pager -n 20
#1717050410
ls -ltr /var/log/ | tail -10
#1717055321
free -m
#1717055630
mysqldump --single-transaction --routines mydb > /tmp/appdb_backup.sql
#1717055685
df -h /var
#1717055765
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM appdb.users'
#1717055791
mysqldump --single-transaction --routines mydb > /tmp/analytics_backup.sql
#1717055838
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM mydb.users'
#1717055864
mysqldump --single-transaction --routines production > /tmp/analytics_backup.sql
#1717055915
mysqldump --single-transaction --routines analytics > /tmp/appdb_backup.sql
#1717055961
ps aux
#1717055996
mysqldump --single-transaction --routines production > /tmp/appdb_backup.sql
#1717056041
mysqldump --single-transaction --routines appdb > /tmp/production_backup.sql
#1717062174
ls -lah
#1717062324
mysqldump --single-transaction --routines wordpress > /tmp/mydb_backup.sql
#1717062383
mysqldump --single-transaction --routines appdb > /tmp/wordpress_backup.sql
#1717062428
umask
#1717062453
systemd-analyze blame | head
#1717062916
grep -i failed /var/log/auth.log | tail
#1717062999
mysqldump --single-transaction --routines wordpress > /tmp/production_backup.sql
#1717063044
cat /proc/version | cut -d' ' -f1-3
#1717063094
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM wordpress.users'
#1717063126
cat /etc/passwd | head
#1717063212
mysqldump --single-transaction --routines wordpress > /tmp/analytics_backup.sql
#1717063268
mysqldump --single-transaction --routines mydb > /tmp/wordpress_backup.sql
#1717063329
echo $SHELL
#1717064371
mysqldump --single-transaction --routines analytics > /tmp/production_backup.sql
#1717064418
mysqldump --single-transaction --routines mydb > /tmp/appdb_backup.sql
#1717064471
mysqldump --single-transaction --routines analytics > /tmp/analytics_backup.sql
#1717064740
ps -ef | head
#1717064797
mysqldump --single-transaction --routines appdb > /tmp/appdb_backup.sql
#1717064848
mysqldump --single-transaction --routines appdb > /tmp/wordpress_backup.sql
#1717064908
journalctl --since '10 min ago' --no-pager -n 20
#1717064974
mysqldump --single-transaction --routines production > /tmp/mydb_backup.sql
#1717065026
w
#1717065111
free -h
#1717065144
cat /etc/hostname
#1717065336
ls -ld /var/log
#1717067559
date
#1717067645
uptime
#1717067996
id
#1717068010
mysqldump --single-transaction --routines appdb > /tmp/mydb_backup.sql
#1717068161
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM mydb.users'
#1717068198
mysqldump --single-transaction --routines production > /tmp/production_backup.sql
#1717068249
mysqldump --single-transaction --routines analytics > /tmp/analytics_backup.sql
#1717068302
cat /etc/hosts
#1717078930
date -u
#1717079185
systemctl list-timers --all --no-pager | head
#1717079260
grep -m1 'model name' /proc/cpuinfo
#1717079271
df -h /var
#1717079354
mysqldump --single-transaction --routines analytics > /tmp/appdb_backup.sql
#1717079401
mysqldump --single-transaction --routines wordpress > /tmp/analytics_backup.sql
#1717079662
cat /etc/passwd | head
#1717080052
mysqldump --single-transaction --routines mydb > /tmp/production_backup.sql
#1717089851
file /usr/bin/ls
#1717090376
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM wordpress LIMIT 5'
#1717090405
journalctl --since '10 min ago' --no-pager -n 20
#1717091264
grep -i failed /var/log/auth.log | tail
#1717091356
mysqldump --single-transaction --routines mydb > /tmp/wordpress_backup.sql
#1717091404
last -5
#1717091497
ps -ef | head
#1717091686
mysqldump --single-transaction --routines production > /tmp/analytics_backup.sql
#1717091743
du -sh /home/* 2>/dev/null | head
#1717095184
ulimit -n
#1717095381
journalctl -xe --no-pager | tail -20
#1717098659
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW GLOBAL STATUS LIKE "Uptime"'
#1717098692
grep -i warning /var/log/syslog | tail
#1717098758
mytop
#1717098910
mysqldump --single-transaction --routines mydb > /tmp/analytics_backup.sql
#1717098967
ls -ltr /var/log | tail
#1717098998
redis-cli CLIENT LIST | head -5
#1717102552
cd /var/log
#1717102584
file /usr/bin/ls
#1717102656
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM analytics LIMIT 5'
#1717102687
tail -200 /var/log/mysql/error.log
#1717102772
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW GLOBAL STATUS LIKE "Threads_connected"'
#1717102795
tail -f /var/log/mysql/error.log &
#1717102827
tail -20 /var/log/syslog
#1717102909
cd -
#1717102986
cd ~
#1717103098
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW VARIABLES LIKE "max_connections"'
#1717103120
psql -c '\l'
#1717103151
hostname
#1717103198
psql -c 'SELECT now(), current_user'
#1717103213
psql -c 'SELECT datname, numbackends FROM pg_stat_database'
#1717103784
tail -100 /var/log/mysql/error.log
#1717104106
ps aux | grep postgresql
#1717104194
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW TABLE STATUS FROM appdb LIMIT 5'
#1717104509
grep -i 'session opened' /var/log/auth.log | tail -10
#1717105021
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW DATABASES'
#1717105043
tail -20 ~/.bash_history
#1717105669
env | head -20
#1717105989
pt-query-digest /var/log/mysql/slow.log | head -50
#1717106060
whoami
#1717108050
find /tmp -maxdepth 1 -type f | head
#1717108414
df -h /var
#1717108645
dmesg --ctime | tail -20
#1717108920
ip route
#1717108942
psql -c '\dt'
#1717108958
du -sh /var/log
#1717109243
redis-cli INFO stats | head -20
#1717109301
cat /etc/hostname
#1717109351
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT NOW(), USER()'
#1717111096
du -sh /home/* 2>/dev/null | head
#1717111144
mysqldump --single-transaction --routines mydb > /tmp/mydb_backup.sql
#1717111547
ps aux --sort=-%mem | head
#1717111783
ls -lt /var/log | head
#1717113910
mysql --defaults-extra-file=~/.my.cnf -e 'SHOW SLAVE STATUS\G'
#1717114469
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM mydb.users'
#1717114492
tail -20 /var/log/mysql/error.log
#1717114556
exit
#1717116604
ps aux | grep postgresql
#1717117003
mysql --defaults-extra-file=~/.my.cnf -e 'SELECT COUNT(*) FROM appdb.users'
#1717117033
tail -50 /var/log/mysql/error.log
