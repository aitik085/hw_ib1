## Домашнее задание к занятию "`Уязвимости и атаки на информационные системы`" - `Айткожоев Бактыбек`
### Задание 1
Скачайте и установите виртуальную машину Metasploitable: https://sourceforge.net/projects/metasploitable/.
Это типовая ОС для экспериментов в области информационной безопасности, с которой следует начать при анализе уязвимостей.
Просканируйте эту виртуальную машину, используя nmap.
Попробуйте найти уязвимости, которым подвержена эта виртуальная машина.
Сами уязвимости можно поискать на сайте https://www.exploit-db.com/.
Для этого нужно в поиске ввести название сетевой службы, обнаруженной на атакуемой машине, и выбрать подходящие по версии уязвимости.

#### Ответьте на следующие вопросы:
#### Какие сетевые службы в ней разрешены?
```
nmap -sV -O 10.0.2.2
Starting Nmap 7.95 ( https://nmap.org ) at 2025-11-19 00:25 EST
WARNING: Service 10.0.2.2:9001 had already soft-matched rtsp, but now soft-matched sip; ignoring second value
Nmap scan report for 10.0.2.2
Host is up (0.0011s latency).
Not shown: 992 filtered tcp ports (no-response)
PORT      STATE SERVICE       VERSION
80/tcp    open  http          Microsoft IIS httpd 10.0
135/tcp   open  msrpc         Microsoft Windows RPC
445/tcp   open  microsoft-ds?
1433/tcp  open  ms-sql-s      Microsoft SQL Server 2014 12.00.2269
2382/tcp  open  ms-olap3?
3389/tcp  open  ms-wbt-server Microsoft Terminal Services
9001/tcp  open  ssl/rtsp
50000/tcp open  ibm-db2?
1 service unrecognized despite returning data. If you know the service/version, please submit the following fingerprint at https://nmap.org/cgi-bin/submit.cgi?new-service :
SF-Port9001-TCP:V=7.95%T=SSL%I=7%D=11/19%Time=691D54ED%P=x86_64-pc-linux-g
SF:nu%r(GenericLines,2F,"HTTP/1\.1\x20400\x20Bad\x20Request\r\nConnection:
SF:\x20Close\r\n\r\n")%r(GetRequest,91,"HTTP/1\.0\x20500\x20Internal\x20Se
SF:rver\x20Error\r\nDate:\x20Wed,\x2019\x20Nov\x202025\x2005:26:05\x20GMT\
SF:r\nConnection:\x20Close\r\nAccess-Control-Allow-Origin:\x20\*\r\nConten
SF:t-Length:\x200\r\n\r\n")%r(HTTPOptions,87,"HTTP/1\.0\x20400\x20Bad\x20R
SF:equest\r\nDate:\x20Wed,\x2019\x20Nov\x202025\x2005:26:05\x20GMT\r\nConn
SF:ection:\x20Close\r\nAccess-Control-Allow-Origin:\x20\*\r\nContent-Lengt
SF:h:\x200\r\n\r\n")%r(RTSPRequest,87,"RTSP/1\.0\x20400\x20Bad\x20Request\
SF:r\nDate:\x20Wed,\x2019\x20Nov\x202025\x2005:26:05\x20GMT\r\nConnection:
SF:\x20Close\r\nAccess-Control-Allow-Origin:\x20\*\r\nContent-Length:\x200
SF:\r\n\r\n")%r(FourOhFourRequest,87,"HTTP/1\.0\x20400\x20Bad\x20Request\r
SF:\nDate:\x20Wed,\x2019\x20Nov\x202025\x2005:26:05\x20GMT\r\nConnection:\
SF:x20Close\r\nAccess-Control-Allow-Origin:\x20\*\r\nContent-Length:\x200\
SF:r\n\r\n")%r(SIPOptions,86,"SIP/2\.0\x20400\x20Bad\x20Request\r\nDate:\x
SF:20Wed,\x2019\x20Nov\x202025\x2005:26:05\x20GMT\r\nConnection:\x20Close\
SF:r\nAccess-Control-Allow-Origin:\x20\*\r\nContent-Length:\x200\r\n\r\n");
MAC Address: 52:55:0A:00:02:02 (Unknown)
Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port
Device type: VoIP adapter|general purpose|bridge
Running (JUST GUESSING): AT&T embedded (99%), QEMU (95%), Oracle Virtualbox (94%), Slirp (94%)
OS CPE: cpe:/a:qemu:qemu cpe:/a:oracle:vm_virtualbox cpe:/a:danny_gasparovski:slirp
Aggressive OS guesses: AT&T BGW210 voice gateway (99%), QEMU user mode network gateway (95%), Oracle Virtualbox Slirp NAT bridge (94%)
No exact OS matches for host (test conditions non-ideal).
Network Distance: 1 hop
Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows

OS and Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 211.39 seconds

Порт	Протокол	     Служба (SERVICE)	Версия (VERSION)	Функция / Назначение
80	    TCP	HTTP	     Microsoft IIS httpd 10.0	Веб-сервер (предоставление веб-страниц). IIS 10.0 является стандартным компонентом современных Windows Server.
135	    TCP	msrpc	     Microsoft Windows RPC	Удаленный вызов процедур (Remote Procedure Call). Используется для взаимодействия между различными процессами и службами Windows.
445	    TCP	microsoft-ds? Не определена	SMB/CIFS (Server Message Block). Используется для общего доступа к файлам и принтерам в сетях Windows.
1433	TCP	ms-sql-s	Microsoft SQL Server 2014 12.00.2269	Сервер баз данных SQL Server. Используется для обработки и хранения данных.
2382	TCP	ms-olap3?	Не определена	Вероятно, MS Analysis Services (OLAP) — компонент SQL Server для аналитики и бизнес-анализа.
3389	TCP	ms-wbt-server	Microsoft Terminal Services	Служба Удаленного рабочего стола (RDP). Позволяет пользователям удаленно управлять рабочим столом сервера.
9001	TCP	ssl/rtsp	Не определена	Зашифрованный (SSL) трафик, возможно, RTSP (для потоковой передачи медиа) или SIP (для VoIP).
50000	TCP	ibm-db2?	Не определена	Порт по умолчанию для IBM DB2, но может использоваться и другой, менее распространенной службой.
```
#### Какие уязвимости были вами обнаружены? (список со ссылками: достаточно трёх уязвимостей)
Критические службы для аудита безопасности поскольку они часто являются целью атак:
#### 1. Microsoft SQL Server 2014 (1433/tcp) [Microsoft SQL Server - Payload Execution (via SQL Injection) (Metasploit)](https://www.exploit-db.com/exploits/16394) 
#### 2. Microsoft IIS httpd 10.0 (80/tcp) [Microsoft IIS - WebDAV Write Access Code Execution (Metasploit)](https://www.exploit-db.com/exploits/16471) 
#### 3. Удаленный рабочий стол (RDP) (3389/tcp) [Microsoft Windows Remote Desktop - 'BlueKeep' Denial of Service (Metasploit)](https://www.exploit-db.com/exploits/47120) 

### Задание 2
Проведите сканирование Metasploitable в режимах SYN, FIN, Xmas, UDP.
Запишите сеансы сканирования в Wireshark.
Ответьте на следующие вопросы:
Чем отличаются эти режимы сканирования с точки зрения сетевого трафика?
Как отвечает сервер?

1. 👻 TCP SYN Scan (Режим -sS)
Самый быстрый и "скрытый" метод, поскольку он использует неполное (полуоткрытое) TCP-рукопожатие.
Покажет, какие порты находятся в состоянии open (открыт), closed (закрыт) или filtered (фильтруется).
```
─$ nmap -sS 10.0.2.2
Starting Nmap 7.95 ( https://nmap.org ) at 2025-11-19 03:20 EST
Nmap scan report for 10.0.2.2
Host is up (0.0037s latency).
Not shown: 992 filtered tcp ports (no-response)
PORT      STATE SERVICE
80/tcp    open  http
135/tcp   open  msrpc
445/tcp   open  microsoft-ds
1433/tcp  open  ms-sql-s
2382/tcp  open  ms-olap3
3389/tcp  open  ms-wbt-server
9001/tcp  open  tor-orport
50000/tcp open  ibm-db2
MAC Address: 52:55:0A:00:02:02 (Unknown)
```
Отправляется пакет SYN (Synchronize) без последующего ACK. Сервер отвечает пакетом SYN/ACK. Nmap сразу отправляет RST (Reset), прерывая соединение.	Сервер отвечает пакетом RST/ACK.	

2. 🎣 TCP FIN Scan (FIN-сканирование)
FIN-сканирование отправляет пакеты только с флагом FIN (Finish). Оно используется для обхода простых брандмауэров, которые проверяют только SYN-пакеты.
Открытые/фильтруемые порты: Не отвечают.
Закрытые порты: Отправляют ответный пакет с флагами RST (Reset).
```
nmap -sF 10.0.2.2
Starting Nmap 7.95 ( https://nmap.org ) at 2025-11-19 03:23 EST
Nmap scan report for 10.0.2.2
Host is up (0.00017s latency).
All 1000 scanned ports on 10.0.2.2 are in ignored states.
Not shown: 1000 closed tcp ports (reset)
MAC Address: 52:55:0A:00:02:02 (Unknown)
```
Отправляется пакет только с флагом FIN.	Ответ на открытый порт	Сервер не отвечает (игнорирует пакет). Открыт (open) или фильтруется (filtered).
Ответ на закрытый порт	Сервер отвечает пакетом RST/ACK. Закрыт (closed).
Отличия	Трафик содержит только одиночные пакеты FIN. Различие между открытым и фильтруемым портом не всегда очевидно, так как в обоих случаях нет ответа.

3. 🎄 TCP Xmas Scan (Xmas-сканирование)
Xmas-сканирование отправляет пакеты с установленными флагами FIN, PSH (Push) и URG (Urgent), "рождественская елка", так как все "огоньки" горят. 
```
nmap -sX 10.0.2.2
Starting Nmap 7.95 ( https://nmap.org ) at 2025-11-19 03:26 EST
Nmap scan report for 10.0.2.2
Host is up (0.00018s latency).
All 1000 scanned ports on 10.0.2.2 are in ignored states.
Not shown: 1000 closed tcp ports (reset)
MAC Address: 52:55:0A:00:02:02 (Unknown)
```
Результаты так же, как и при FIN-сканировании:
Открытые/фильтруемые порты: Не отвечают.
Закрытые порты: Отправляют RST.
Отправляется пакет с флагами FIN, PSH, URG (все "зажжены").	
Ответ на открытый порт	Сервер не отвечает (игнорирует пакет).	Открыт (open) или фильтруется (filtered).
Ответ на закрытый порт	Сервер отвечает пакетом RST/ACK.	Закрыт (closed).
Трафик отличается от FIN-сканирования наличием дополнительных флагов PSH и URG. 

4. 💧 UDP Scan (Сканирование UDP)
UDP является протоколом без установления соединения и сканируются по другому.
```
nmap -sU 10.0.2.2
Starting Nmap 7.95 ( https://nmap.org ) at 2025-11-19 03:26 EST
Stats: 0:02:04 elapsed; 0 hosts completed (1 up), 1 undergoing UDP Scan
UDP Scan Timing: About 64.52% done; ETC: 03:29 (0:01:08 remaining)
Nmap scan report for 10.0.2.2
Host is up (0.00073s latency).
Not shown: 988 closed udp ports (port-unreach)
PORT     STATE         SERVICE
67/udp   open|filtered dhcps
69/udp   open          tftp
123/udp  open|filtered ntp
137/udp  open|filtered netbios-ns
500/udp  open|filtered isakmp
1434/udp open|filtered ms-sql-m
1900/udp open|filtered upnp
3389/udp open|filtered ms-wbt-server
4500/udp open|filtered nat-t-ike
5050/udp open|filtered mmcc
5353/udp open|filtered zeroconf
5355/udp open|filtered llmnr
MAC Address: 52:55:0A:00:02:02 (Unknown)

Nmap done: 1 IP address (1 host up) scanned in 200.89 seconds
```
Открытые порты отвечают специфическим для службы пакетом. Закрытые порты отправляют сообщение ICMP Port Unreachable (порт недоступен).
Отправляется пустой (или с небольшой полезной нагрузкой) пакет UDP.	
Ответ на открытый порт - Сервер отвечает UDP-пакетом с данными (например, DNS-ответом, если это порт 53).
Ответ на закрытый порт - Сервер отвечает пакетом ICMP Port Unreachable (порт недоступен).

---
 