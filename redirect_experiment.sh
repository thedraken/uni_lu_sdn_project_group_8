#!/bin/bash
#Brings up ONOS and runs the redirect scenario, then collects the results
#Run from ~/group_8 after the oar is built, like setup_script.sh

set -o pipefail
OAR="onos_group_8-1.0-SNAPSHOT.oar"
RESULTS="results/redirect"
CAP_LIMIT_KB=51200        #cap the pcap at ~50 MB so a small VM does not fill up
mkdir -p "$RESULTS" pcap

die() { echo "ERROR: $*" >&2; exit 1; }

#Find a python that can import mininet (the default python3 may be a custom build)
PYBIN=""
for p in /usr/bin/python3 /usr/bin/python3.13 /usr/bin/python3.12 /usr/bin/python3.11 /usr/bin/python3.10 python3; do
  if command -v "$p" >/dev/null 2>&1 && "$p" -c "import mininet" 2>/dev/null; then
    PYBIN="$p"; break
  fi
done
[ -n "$PYBIN" ] || die "no python with mininet found"
echo "Using python: $PYBIN"
[ -f "$OAR" ] || die "oar not found: $OAR (build it first with generate_monitor_oar.sh)"

#Start the docker network and ONOS
docker network create --subnet=10.0.0.0/24 onos-net 2>/dev/null || true
docker rm -f onos 2>/dev/null || true
docker run -d --name onos --net onos-net \
  -p 6653:6653 -p 8181:8181 -p 8101:8101 \
  onosproject/onos:2.7.0 || die "could not start ONOS container"

sudo "$PYBIN" /usr/bin/mn -c

echo "Waiting for ONOS REST API"
ONOS_READY=false
for attempt in $(seq 1 24); do
    CODE=$(docker exec onos curl -s -o /dev/null -w "%{http_code}" \
        -u onos:rocks http://localhost:8181/onos/v1/applications 2>/dev/null)
    if [ "$CODE" = "200" ]; then ONOS_READY=true; break; fi
    echo "ONOS not ready ($attempt/24)"; sleep 5
done
[ "$ONOS_READY" = "true" ] || die "ONOS did not start"
sleep 5

#Activate the needed apps and install our monitor
for app in openflow ovsdb drivers fwd; do
  docker exec onos /root/onos/bin/onos-app localhost activate "org.onosproject.$app" \
    || die "could not activate $app"
done
docker cp "$OAR" onos:/root/monitor.oar || die "could not copy oar"
docker exec onos /root/onos/bin/onos-app localhost install! /root/monitor.oar \
  || die "could not install monitor oar"
sleep 5

#Write the monitor log
MONITOR_LOG="$RESULTS/onos_monitor.log"
docker exec onos sh -c 'echo $$ > /tmp/mon.pid; exec tail -n 0 -F /root/onos/apache-karaf-*/data/log/karaf.log' \
  | grep --line-buffered -E "ANOMALY|RECOVERED|SUMMARY|LINK_|DEVICE_|isolated|reinstated" > "$MONITOR_LOG" &

#Capture only the SDN and control traffic, with a size cap
sudo rm -f /tmp/redirect_tshark.pid
sudo bash -c "
  echo \$\$ > /tmp/redirect_tshark.pid
  exec tshark -i any -s 256 -a filesize:$CAP_LIMIT_KB \
    -f 'net 10.0.0.0/8 or port 6653 or port 6633 or ether proto 0x88cc' \
    -w /tmp/redirect_capture.pcap
" > /tmp/redirect_tshark.log 2>&1 &
TSHARK_PID=$!
sleep 5

#Baseline first, then the attack
export REDIRECT_RESULTS="$RESULTS/baseline"
echo "=== BASELINE run ==="
sudo -E "$PYBIN" redirect_main.py baseline || die "baseline run failed"

export REDIRECT_RESULTS="$RESULTS/attack"
echo "=== ATTACK run ==="
sudo -E "$PYBIN" redirect_main.py || die "attack run failed"

#Record the commit so the results can be traced to the code
git rev-parse HEAD > "$RESULTS/commit.txt" 2>/dev/null || true

#Stop the capture
sleep 3
if [ -f /tmp/redirect_tshark.pid ]; then
  sudo kill -INT "$(cat /tmp/redirect_tshark.pid)" 2>/dev/null || true
fi
wait "$TSHARK_PID" 2>/dev/null || true
sudo rm -f /tmp/redirect_tshark.pid
[ -f /tmp/redirect_capture.pcap ] && sudo mv /tmp/redirect_capture.pcap pcap/redirect_capture.pcap

#Stop the monitor tail
docker exec onos sh -c 'if [ -f /tmp/mon.pid ]; then kill "$(cat /tmp/mon.pid)" 2>/dev/null || true; fi' 2>/dev/null || true

echo
echo "Done. Results in $RESULTS/"
