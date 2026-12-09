#!/bin/bash
# Demo script for the Attack-Path Optimiser v0.5.0 FINAL (re-checked, outputs regenerated fresh).
# Recorded with asciinema (see demo/attack-path-optimiser-v05-final-demo.cast).
# Everything below runs the REAL tool on the REAL lab data —
# no output here is fabricated.
#
# Record with:
#   python3 -m venv demo/venv && demo/venv/bin/pip install -q ".[pdf]"
#   asciinema rec --cols 120 --rows 40 -c "bash demo/demo-v05-final-script.sh" \
#       demo/attack-path-optimiser-v05-final-demo.cast
# Render with:
#   python3 demo/render_cast.py demo/attack-path-optimiser-v05-final-demo.cast \
#       demo/attack-path-optimiser-v05-final-demo.mp4
cd "$(dirname "$0")/.." || exit 1
export TERM="${TERM:-xterm}"
export PYTHONUNBUFFERED=1
source demo/venv/bin/activate
clear
echo "==============================================================="
echo "  apo 0.5.0 — Attack-Path Optimiser"
echo "  Seven commands · one tool · every command writes HTML + PDF (FINAL — re-checked)"
echo "  Connection-based choke points · measured reachability (99% CI)"
echo "==============================================================="
echo
sleep 4
echo "$ apo --help"
sleep 2
apo --help
sleep 7
echo
echo "$ apo scan --input samples/kev/nmap-sample.xml --client \"Demo Client\""
sleep 2
apo scan --input samples/kev/nmap-sample.xml --client "Demo Client" \
    --out-dir output/demo-scan --no-serve --no-open
sleep 4
echo
echo "$ apo aggressive   # ONE command: scan + audit + enrich + ssvc + analyze + benchmark"
sleep 2
apo aggressive --mc-cap 8000 --out-dir output/demo-aggressive --no-serve --no-open
sleep 5
echo
echo "$ apo analyze --ad samples/bloodhound --cloud samples/cloud/aws-iam.json --nessus samples/lab-nessus.csv --data data --config lab/config.json --shared-cost"
sleep 2
apo analyze --ad samples/bloodhound --cloud samples/cloud/aws-iam.json \
    --nessus samples/lab-nessus.csv --data data --config lab/config.json \
    --shared-cost --mc-cap 8000 --out-dir output/demo-analyze --no-serve --no-open \
    > /tmp/demo-analyze.log 2>&1
tail -32 /tmp/demo-analyze.log
sleep 5
echo
echo "$ apo enrich --input samples/kev/defectdojo-sample.csv --format defectdojo"
sleep 2
apo enrich --input samples/kev/defectdojo-sample.csv --format defectdojo \
    --out-dir output/demo-enrich --no-serve --no-open
sleep 4
echo
echo "$ apo audit --input samples/kev/nmap-sample.xml --client \"Demo Client\""
sleep 2
apo audit --input samples/kev/nmap-sample.xml --client "Demo Client" \
    --out-dir output/demo-audit --no-serve --no-open
sleep 4
echo
echo "$ apo ssvc --input samples/kev/nessus-sample.csv --format nessus"
sleep 2
apo ssvc --input samples/kev/nessus-sample.csv --format nessus \
    --out-dir output/demo-ssvc --no-serve --no-open
sleep 4
echo
echo "$ apo benchmark --shared-cost"
sleep 2
apo benchmark --base . --shared-cost --mc-cap 8000 \
    --out-dir output/demo-benchmark --no-serve --no-open \
    > /tmp/demo-benchmark.log 2>&1
tail -28 /tmp/demo-benchmark.log
sleep 5
echo
echo "Seven commands, seven reports. Now the localhost link:"
echo
echo "$ apo scan --input samples/kev/nmap-sample.xml --client \"Demo Client\"   # serves the PDF"
sleep 2
PYTHONUNBUFFERED=1 apo scan --input samples/kev/nmap-sample.xml \
    --client "Demo Client" --no-open --serve-seconds 10 \
    --out-dir output/demo-serve > /tmp/demo-serve.log 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 12); do
    LINK=$(grep -o "http://127.0.0.1:[0-9]*/scan.pdf" /tmp/demo-serve.log | head -1)
    [ -n "$LINK" ] && break
    sleep 1
done
echo "Report link: $LINK"
curl -s -o /tmp/demo-served.pdf -w "Serving the PDF: HTTP %{http_code}, %{size_download} bytes\n" "$LINK"
head -c 8 /tmp/demo-served.pdf
echo "  <- the served file starts with the PDF magic bytes"
wait $SERVER_PID
echo
echo "Done. Seven commands — scan, aggressive, analyze, enrich, audit, ssvc, benchmark."
echo "Every command wrote its HTML + PDF. Install: pip install .[pdf]  —  then the command is apo."
sleep 3
