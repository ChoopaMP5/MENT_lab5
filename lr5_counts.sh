F=lr5_v27.pcap

echo "=== 1. SYN без ACK від кожного джерела ==="
tshark -r $F -Y "tcp.flags.syn==1 && tcp.flags.ack==0" -T fields -e ip.src | sort | uniq -c | sort -rn | head

echo "=== 2. Пік HTTP-запитів ззовні за 1 с ==="
tshark -r $F -q -z io,stat,1,"http.request && !(ip.src==10.67.237.0/24)" | sort -k6 -n | tail -1

echo "=== 3. Зведення сповіщень Suricata ==="
jq -r 'select(.event_type=="alert") | .alert.signature' out/eve.json | sort | uniq -c | sort -rn
