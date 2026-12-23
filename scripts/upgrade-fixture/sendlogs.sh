#!/bin/bash
# Send a batch of representative switch logs to 127.0.0.1:514: Huawei / Cisco / H3C, UDP + TCP
for i in $(seq 1 20); do
 echo -n "<187>Dec  9 23:2$((i%10)):0$((i%10)) SW-Core-01 %%01IFNET/4/IF_STATE(l)[$i]:Interface GigabitEthernet0/0/$i has turned into DOWN state." > /dev/udp/127.0.0.1/514
 echo -n "<189>Dec  9 23:2$((i%10)):1$((i%10)) SW-Acc-0$((i%5)) %%01SHELL/5/CMDRECORD(s)[$i]:Recorded command information. (Task=VT0, Ip=10.0.0.$i, User=admin, Command=\"display interface brief\")" > /dev/udp/127.0.0.1/514
 echo -n "<185>$i: *Dec  9 23:2$((i%10)):2$((i%10)): %BGP-5-ADJCHANGE: neighbor 10.1.1.$i Down BGP Notification sent" > /dev/udp/127.0.0.1/514
 echo -n "<188>Dec  9 23:2$((i%10)):3$((i%10)) H3C-Agg-01 %%10SSHS/6/SSHS_LOG(l): User admin login failed from 10.2.2.$i." > /dev/udp/127.0.0.1/514
done
exec 3<>/dev/tcp/127.0.0.1/514
for i in 1 2 3; do printf '<187>Dec  9 23:30:0%s SW-TCP-0%s %%01IFNET/4/IF_STATE(l)[1]:Interface GigabitEthernet0/0/%s has turned into DOWN state.\n' $i $i $i >&3; done
exec 3>&-
